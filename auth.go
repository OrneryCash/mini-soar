package main

// Authentication — the human half of the two-credential split in
// design-security-fixes.md §1. The machine half (the /webhook shared secret) is
// webhookAuth below. A session never satisfies /webhook and a webhook secret
// never satisfies the UI: that is a property of routes(), not a path allow-list.
//
// What is here: PBKDF2 password hashes, the fail-closed startup gate, in-memory
// sessions with idle/absolute timeouts, the login form and throttle, logout, the
// webhook secret + source allow-list, and the Wazuh retry dedupe.

import (
	"bufio"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pbkdf2Scheme   = "pbkdf2"
	pbkdf2HashName = "sha256"
	// OWASP's PBKDF2-HMAC-SHA256 figure. One hash per login on a trusted box;
	// raised only if a login is ever measured as slow on the clinic hardware.
	pbkdf2Iterations = 600000
	pbkdf2KeyLen     = 32
	pbkdf2SaltLen    = 16

	sessionCookieName = "minisoar_session"

	// Five failures per IP per window, then 429. The fixed delay below makes
	// even the first five expensive enough that a LAN-speed brute force is not
	// viable against a passphrase.
	loginMaxFailures = 5
	loginWindow      = 15 * time.Minute
	loginDelay       = 300 * time.Millisecond

	// Wazuh's integratord retries the same alert (default <timeout>10s,
	// <retries>3), so the same body arrives up to four times.
	webhookDedupeWindow = 2 * time.Minute
)

// Variables, not constants: the session-timeout test shortens them.
var (
	sessionIdleTimeout     = 30 * time.Minute
	sessionAbsoluteTimeout = 12 * time.Hour
)

// ---------------------------------------------------------------- passwords

// hashPassword produces the self-describing form
// pbkdf2$sha256$<iterations>$<b64salt>$<b64key>, so a later argon2id migration
// can recognise old hashes and rehash on next login.
func hashPassword(password string) (string, error) {
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, pbkdf2KeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s$%s$%d$%s$%s", pbkdf2Scheme, pbkdf2HashName, pbkdf2Iterations,
		base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(key)), nil
}

// parsePasswordHash validates the stored form and returns its parameters.
func parsePasswordHash(stored string) (iterations int, salt, key []byte, err error) {
	parts := strings.Split(stored, "$")
	if len(parts) != 5 {
		return 0, nil, nil, fmt.Errorf("ต้องมี 5 ส่วนคั่นด้วย $")
	}
	if parts[0] != pbkdf2Scheme || parts[1] != pbkdf2HashName {
		return 0, nil, nil, fmt.Errorf("อัลกอริทึมต้องเป็น %s$%s", pbkdf2Scheme, pbkdf2HashName)
	}
	iterations, err = strconv.Atoi(parts[2])
	if err != nil || iterations < 1 {
		return 0, nil, nil, fmt.Errorf("จำนวนรอบไม่ถูกต้อง")
	}
	salt, err = base64.StdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) == 0 {
		return 0, nil, nil, fmt.Errorf("salt ไม่ถูกต้อง")
	}
	key, err = base64.StdEncoding.DecodeString(parts[4])
	if err != nil || len(key) == 0 {
		return 0, nil, nil, fmt.Errorf("key ไม่ถูกต้อง")
	}
	return iterations, salt, key, nil
}

func verifyPassword(stored, password string) bool {
	iterations, salt, want, err := parsePasswordHash(stored)
	if err != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// equalizeUnknownUser spends the same PBKDF2 work for an unknown username, so
// response time does not tell an attacker whether the account exists.
var (
	dummyHashOnce sync.Once
	dummyHash     string
)

func equalizeUnknownUser(password string) {
	dummyHashOnce.Do(func() { dummyHash, _ = hashPassword("minisoar-dummy-password") })
	_ = verifyPassword(dummyHash, password)
}

// ---------------------------------------------------------------- startup gate

func insecureDevEnabled(cfg *Config) bool {
	return cfg.Auth.InsecureDev != nil && *cfg.Auth.InsecureDev
}

func isLoopbackHost(host string) bool {
	if strings.TrimSpace(host) == "" || strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validateStartupAuth is the fail-closed gate main() runs before binding a port.
// "Auth when configured" is the defect this fix closes, so an empty user map
// with no explicit dev hatch is a refusal to start, not a warning.
func validateStartupAuth(cfg *Config) error {
	if insecureDevEnabled(cfg) && !isLoopbackHost(cfg.Server.Host) {
		return fmt.Errorf("auth.insecure_dev ใช้ได้เฉพาะเมื่อ bind 127.0.0.1 (ตอนนี้ %q) — ปิด insecure_dev หรือเปลี่ยน host เป็น 127.0.0.1", cfg.Server.Host)
	}
	if len(cfg.Auth.Users) == 0 {
		if insecureDevEnabled(cfg) {
			return nil
		}
		return fmt.Errorf("ยังไม่มีผู้ใช้สำหรับเข้าสู่ระบบ (auth.users ว่าง) — สร้างรหัสผ่านด้วย ./minisoar -hash-password แล้ววางผลลัพธ์ใน config.local.yaml (หรือเปิด auth.insecure_dev เฉพาะเครื่องทดสอบ)")
	}
	for name, hash := range cfg.Auth.Users {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("auth.users มีชื่อผู้ใช้ที่เป็นค่าว่าง")
		}
		if _, _, _, err := parsePasswordHash(hash); err != nil {
			return fmt.Errorf("รหัสผ่านของผู้ใช้ %q อยู่ในรูปแบบที่ไม่ถูกต้อง (%v) — สร้างใหม่ด้วย ./minisoar -hash-password", name, err)
		}
	}
	return nil
}

// listenHost resolves the bind address. Unset means loopback — never the whole
// LAN by accident — and insecure_dev is forced to loopback whatever the config
// says (validateStartupAuth has already refused any non-loopback combination).
func listenHost(cfg *Config) string {
	if insecureDevEnabled(cfg) {
		return "127.0.0.1"
	}
	if h := strings.TrimSpace(cfg.Server.Host); h != "" {
		return h
	}
	return "127.0.0.1"
}

// ---------------------------------------------------------------- sessions

type sessionState struct {
	User     string
	Created  time.Time
	LastSeen time.Time
}

var (
	sessMu   sync.Mutex
	sessions = map[string]*sessionState{}
)

func createSession(user string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	now := time.Now()
	sessMu.Lock()
	sessions[token] = &sessionState{User: user, Created: now, LastSeen: now}
	sessMu.Unlock()
	return token, nil
}

func destroySession(token string) {
	sessMu.Lock()
	delete(sessions, token)
	sessMu.Unlock()
}

// isBackgroundPoll reports the dashboard's periodic reads. The 3-second refresh
// must not extend the idle clock, or a tab left open all day would turn the
// 30-minute idle timeout into a 12-hour one.
func isBackgroundPoll(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	return strings.HasPrefix(r.URL.Path, "/api/")
}

// sessionFor returns the live session for this request, enforcing both clocks.
// The idle clock is only refreshed by non-poll requests.
func sessionFor(r *http.Request) (*sessionState, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil, false
	}
	now := time.Now()
	sessMu.Lock()
	defer sessMu.Unlock()
	s := sessions[c.Value]
	if s == nil {
		return nil, false
	}
	if now.Sub(s.Created) > sessionAbsoluteTimeout || now.Sub(s.LastSeen) > sessionIdleTimeout {
		delete(sessions, c.Value)
		return nil, false
	}
	if !isBackgroundPoll(r) {
		s.LastSeen = now
	}
	cp := *s
	return &cp, true
}

// requestIsTLS also honours a TLS-terminating proxy (Caddy), which is the
// planned deployment shape.
func requestIsTLS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsTLS(r),
		MaxAge:   int(sessionAbsoluteTimeout.Seconds()),
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
}

// actorKey carries the authenticated username to handlers that write audit rows.
type actorKey struct{}

func actorFrom(r *http.Request) string {
	if v, ok := r.Context().Value(actorKey{}).(string); ok {
		return v
	}
	return ""
}

// ---------------------------------------------------------------- login

type loginData struct {
	Error string
	Next  string
}

var loginPageTmpl = "login"

// isPublicUIPath is the complete list of UI paths reachable without a session:
// static assets and the login form. Everything else, /api/* included, needs one.
func isPublicUIPath(r *http.Request) bool {
	p := r.URL.Path
	if strings.HasPrefix(p, "/static/") {
		return true
	}
	if p == "/login" {
		return r.Method == http.MethodGet || r.Method == http.MethodPost
	}
	return false
}

func sessionAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if insecureDevEnabled(&CONFIG) {
			// Course-demo hatch: no credentials at all. validateStartupAuth
			// refuses any non-loopback bind with this flag on, so it cannot be
			// reached from a LAN.
			r = r.WithContext(context.WithValue(r.Context(), actorKey{}, "insecure_dev"))
			next.ServeHTTP(w, r)
			return
		}
		if isPublicUIPath(r) {
			next.ServeHTTP(w, r)
			return
		}
		if sess, ok := sessionFor(r); ok {
			r = r.WithContext(context.WithValue(r.Context(), actorKey{}, sess.User))
			next.ServeHTTP(w, r)
			return
		}
		// The dashboard polls /api/* every 3 s. A 302 to an HTML page is not
		// JSON, so the refresh loop would fail silently: answer 401 JSON.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
	})
}

// safeNext keeps the post-login redirect on this site.
func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		return "/"
	}
	return next
}

type loginBucket struct {
	Failures int
	First    time.Time
}

var (
	loginMu    sync.Mutex
	loginFails = map[string]*loginBucket{}
)

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func loginBlocked(ip string) bool {
	loginMu.Lock()
	defer loginMu.Unlock()
	b := loginFails[ip]
	if b == nil {
		return false
	}
	if time.Since(b.First) > loginWindow {
		delete(loginFails, ip)
		return false
	}
	return b.Failures >= loginMaxFailures
}

func noteLoginFailure(ip string) {
	loginMu.Lock()
	defer loginMu.Unlock()
	b := loginFails[ip]
	if b == nil || time.Since(b.First) > loginWindow {
		loginFails[ip] = &loginBucket{Failures: 1, First: time.Now()}
		return
	}
	b.Failures++
}

func clearLoginFailures(ip string) {
	loginMu.Lock()
	delete(loginFails, ip)
	loginMu.Unlock()
}

func handleLoginPage(w http.ResponseWriter, r *http.Request) {
	renderLogin(w, http.StatusOK, loginData{Next: safeNext(r.URL.Query().Get("next"))})
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		handleLoginPage(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		renderLogin(w, http.StatusBadRequest, loginData{Error: "คำขอไม่ถูกต้อง", Next: "/"})
		return
	}
	ip := clientIP(r)
	next := safeNext(r.FormValue("next"))
	user := strings.TrimSpace(r.FormValue("username"))
	pass := r.FormValue("password")

	if loginBlocked(ip) {
		renderLogin(w, http.StatusTooManyRequests, loginData{
			Error: "พยายามเข้าสู่ระบบผิดหลายครั้งเกินไป — กรุณารอสักครู่แล้วลองใหม่", Next: next})
		return
	}
	// Fixed delay on every attempt: online guessing costs real time even before
	// the per-IP counter trips.
	time.Sleep(loginDelay)

	stored, known := CONFIG.Auth.Users[user]
	if !known {
		equalizeUnknownUser(pass)
	} else if user == "" || !verifyPassword(stored, pass) {
		known = false
	}
	if !known || user == "" {
		noteLoginFailure(ip)
		auditLogin(user, "failed")
		// Same message for unknown user and wrong password: no enumeration.
		renderLogin(w, http.StatusUnauthorized, loginData{Error: "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง", Next: next})
		return
	}

	clearLoginFailures(ip)
	token, err := createSession(user)
	if err != nil {
		log.Printf("login: create session: %v", err)
		renderLogin(w, http.StatusInternalServerError, loginData{Error: "สร้างเซสชันไม่สำเร็จ", Next: next})
		return
	}
	setSessionCookie(w, r, token)
	auditLogin(user, "ok")
	http.Redirect(w, r, next, http.StatusFound)
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if c, err := r.Cookie(sessionCookieName); err == nil {
		destroySession(c.Value)
	}
	clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusFound)
}

// auditLogin writes the row an incident review looks for first. Never the
// password, only the claimed username and whether it worked.
func auditLogin(user, status string) {
	who := user
	if strings.TrimSpace(who) == "" {
		who = "(unknown)"
	}
	_, _ = auditInsert("actions", map[string]interface{}{
		"ts": nowISO(), "alert_id": 0, "playbook": "auth", "action": "login",
		"detail": "login " + status, "status": status, "actor": who,
	})
}

// ---------------------------------------------------------------- webhook auth

// webhookAuth is the machine credential: constant-time shared secret, fail
// closed when the secret is unset, optional source-CIDR allow-list (empty = off).
func webhookAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !webhookSourceAllowed(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "source address not allowed"})
			return
		}
		secret := CONFIG.WebhookSecret
		if secret == "" {
			// The old code skipped the check when the secret was empty: that is
			// the same defect as no auth at all, one indirection down.
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "webhook secret is not configured"})
			return
		}
		got := r.Header.Get("X-Mini-SOAR-Secret")
		if subtle.ConstantTimeCompare([]byte(got), []byte(secret)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

var webhookNets []*net.IPNet

// loadWebhookCIDRs parses webhook_allow_cidrs once at startup (and per test).
// A malformed entry is a startup error, not a silently ignored one.
func loadWebhookCIDRs(cfg *Config) error {
	webhookNets = nil
	for _, raw := range cfg.WebhookAllowCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "/") {
			if ip := net.ParseIP(raw); ip != nil {
				if ip.To4() != nil {
					raw += "/32"
				} else {
					raw += "/128"
				}
			}
		}
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			return fmt.Errorf("webhook_allow_cidrs: %q ไม่ถูกต้อง: %v", raw, err)
		}
		webhookNets = append(webhookNets, n)
	}
	return nil
}

func webhookSourceAllowed(r *http.Request) bool {
	if len(webhookNets) == 0 {
		return true
	}
	ip := net.ParseIP(clientIP(r))
	if ip == nil {
		return false
	}
	for _, n := range webhookNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- dedupe

var (
	dedupeMu   sync.Mutex
	dedupeSeen = map[string]time.Time{}
)

// seenRecently records this body's digest and reports whether it was already
// processed inside the window. A retry answers duplicate:true and is not run
// through processAlert again.
func seenRecently(digest string) bool {
	now := time.Now()
	dedupeMu.Lock()
	defer dedupeMu.Unlock()
	for k, t := range dedupeSeen {
		if now.Sub(t) > webhookDedupeWindow {
			delete(dedupeSeen, k)
		}
	}
	if t, ok := dedupeSeen[digest]; ok && now.Sub(t) <= webhookDedupeWindow {
		return true
	}
	dedupeSeen[digest] = now
	return false
}

// ---------------------------------------------------------------- CLI helpers

// runHashPassword reads the password from stdin and prints the config line. No
// echo control without an extra dependency; the prompt says so.
func runHashPassword(user string) {
	fmt.Fprintln(os.Stderr, "อ่านรหัสผ่านจาก stdin (จะแสดงบนหน้าจอ) — พิมพ์แล้วกด Enter:")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		fmt.Fprintln(os.Stderr, "อ่านรหัสผ่านไม่ได้:", err)
		os.Exit(2)
	}
	password := strings.TrimRight(line, "\r\n")
	if password == "" {
		fmt.Fprintln(os.Stderr, "รหัสผ่านว่าง — ยกเลิก")
		os.Exit(2)
	}
	hash, err := hashPassword(password)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hash ไม่สำเร็จ:", err)
		os.Exit(2)
	}
	name := strings.TrimSpace(user)
	if name == "" {
		name = "admin"
	}
	fmt.Printf("# วางใน config.local.yaml (ไฟล์นี้ gitignored — config.yaml ถูก track)\n")
	fmt.Printf("auth:\n  users:\n    %q: %q\n", name, hash)
}

var webhookSecretLineRe = regexp.MustCompile(`(?m)^\s*webhook_secret\s*:`)

// runGenWebhookSecret generates a 32-byte secret, appends it to config.local.yaml
// (0600) and prints the connection examples. It refuses to overwrite an existing
// secret rather than silently rotating one the sender still uses.
func runGenWebhookSecret(cfg *Config) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		fmt.Fprintln(os.Stderr, "สร้าง secret ไม่สำเร็จ:", err)
		os.Exit(2)
	}
	secret := base64.RawURLEncoding.EncodeToString(b)
	path := filepath.Join(BASE, "config.local.yaml")
	if data, err := os.ReadFile(path); err == nil && webhookSecretLineRe.Match(data) {
		fmt.Fprintf(os.Stderr, "%s มี webhook_secret อยู่แล้ว — ลบบรรทัดเดิมก่อนถ้าต้องการสร้างใหม่\n", path)
		os.Exit(2)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "เขียน config.local.yaml ไม่สำเร็จ:", err)
		os.Exit(2)
	}
	fmt.Fprintf(f, "\n# webhook shared secret — สร้างโดย ./minisoar -gen-webhook-secret\nwebhook_secret: %q\n", secret)
	f.Close()
	_ = os.Chmod(path, 0o600)

	host := fmt.Sprintf("%s:%d", listenHost(cfg), cfg.Server.Port)
	if cfg.Server.Port == 0 {
		host = fmt.Sprintf("%s:8080", listenHost(cfg))
	}
	fmt.Print(webhookSecretText(path, host, secret))
}

// webhookSecretText is the printed half, kept separate so a test can assert the
// order of the examples without capturing stdout.
//
// The generic HTTP example comes first on purpose: Wazuh is one supported sender,
// not the product's identity.
func webhookSecretText(path, host, secret string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# เขียนลง %s แล้ว (สิทธิ์ 0600) — ทุก SIEM ส่ง header นี้:\n", path)
	fmt.Fprintf(&b, "#   X-Mini-SOAR-Secret: %s\n", secret)
	b.WriteString("#\n# ตัวอย่างทั่วไป (curl):\n")
	fmt.Fprintf(&b, "#   curl -X POST http://%s/webhook \\\n", host)
	b.WriteString("#     -H 'Content-Type: application/json' \\\n")
	fmt.Fprintf(&b, "#     -H 'X-Mini-SOAR-Secret: %s' \\\n", secret)
	b.WriteString("#     -d '{\"title\":\"example alert\",\"severity\":8,\"host\":\"end-host1\",\"src_ip\":\"203.0.113.10\"}'\n")
	b.WriteString("#\n# ตัวอย่างที่ 1 — Wazuh (ossec.conf):\n")
	fmt.Fprintf(&b, "<integration>\n  <name>custom-minisoar</name>\n  <hook_url>http://%s/webhook</hook_url>\n  <alert_format>json</alert_format>\n  <options>X-Mini-SOAR-Secret=%s</options>\n</integration>\n", host, secret)
	b.WriteString("# ตัวอย่างที่ 2 — SIEM อื่น: ส่ง JSON เข้า /webhook พร้อม header เดียวกัน (ดู fields.go สำหรับชื่อฟิลด์ที่รองรับ)\n")
	return b.String()
}
