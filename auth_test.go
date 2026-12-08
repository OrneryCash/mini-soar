package main

// Auth regression tests, exercised through routes() — the same table the
// process serves, not the handlers directly. Design §1.7.

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testPassword = "correct-horse-battery-staple"

// testPasswordHash keeps the suite fast: the stored form carries its iteration
// count, so verifyPassword exercises the same path. hashPassword's real 600k
// cost is covered by TestPasswordHashRoundTrip.
func testPasswordHash(t *testing.T, password string) string {
	t.Helper()
	salt := []byte("0123456789abcdef")
	key, err := pbkdf2.Key(sha256.New, password, salt, 1000, 32)
	if err != nil {
		t.Fatalf("pbkdf2: %v", err)
	}
	return fmt.Sprintf("pbkdf2$sha256$%d$%s$%s", 1000,
		base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(key))
}

type testEnv struct {
	handler http.Handler
	dir     string
}

// newTestEnv builds a scratch BASE (templates + playbooks copied in), a
// throwaway SQLite database and the real routing table. The repo's own
// playbooks/, data/ and evidence/ are never touched.
func newTestEnv(t *testing.T, mutate func(*Config)) *testEnv {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(filepath.Join(dir, "templates"), os.DirFS("templates")); err != nil {
		t.Fatalf("copy templates: %v", err)
	}
	if err := os.CopyFS(filepath.Join(dir, "playbooks"), os.DirFS("playbooks")); err != nil {
		t.Fatalf("copy playbooks: %v", err)
	}

	oldBase, oldConfig, oldPages, oldLoginPage, oldDB := BASE, CONFIG, pages, loginPage, db
	oldResponder := activeResponder
	t.Cleanup(func() {
		if db != nil && db != oldDB {
			db.Close()
		}
		BASE, CONFIG, pages, loginPage, db = oldBase, oldConfig, oldPages, oldLoginPage, oldDB
		activeResponder = oldResponder
		sessionIdleTimeout = 30 * time.Minute
		sessionAbsoluteTimeout = 12 * time.Hour
	})

	// A test that never picks a responder must not inherit a real one.
	activeResponder = simulatedResponder{}

	BASE = dir
	CONFIG = Config{}
	CONFIG.Server.Host = "127.0.0.1"
	CONFIG.PlaybooksDir = "playbooks"
	CONFIG.DataDir = "data"
	CONFIG.EvidenceDir = "evidence"
	CONFIG.BlockDefault = 600
	CONFIG.Firewall = "simulated"
	CONFIG.ApprovalMode = "hold"
	CONFIG.Line.APIBase = "http://127.0.0.1:1" // never the real LINE
	off := false
	CONFIG.Line.Enabled = &off
	CONFIG.Auth.Users = map[string]string{"admin": testPasswordHash(t, testPassword)}
	CONFIG.DBPath = filepath.Join(dir, "data", "t.db")
	if mutate != nil {
		mutate(&CONFIG)
	}
	if err := initDB(); err != nil {
		t.Fatalf("initDB: %v", err)
	}
	if err := loadWebhookCIDRs(&CONFIG); err != nil {
		t.Fatalf("loadWebhookCIDRs: %v", err)
	}
	loadPages()
	resetAuthState()
	return &testEnv{handler: routes(), dir: dir}
}

func resetAuthState() {
	sessMu.Lock()
	sessions = map[string]*sessionState{}
	sessMu.Unlock()
	loginMu.Lock()
	loginFails = map[string]*loginBucket{}
	loginMu.Unlock()
	dedupeMu.Lock()
	dedupeSeen = map[string]time.Time{}
	dedupeMu.Unlock()
}

// login performs the real form login and returns the session cookie.
func login(t *testing.T, h http.Handler) *http.Cookie {
	t.Helper()
	form := url.Values{"username": {"admin"}, "password": {testPassword}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusFound {
		t.Fatalf("login status = %d, want 302 (body %q)", rr.Code, rr.Body.String())
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c
		}
	}
	t.Fatal("login set no session cookie")
	return nil
}

func do(h http.Handler, method, target string, body string, cookie *http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, target, nil)
	} else {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	return rr
}

func countRows(t *testing.T, query string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// --- 1. unauthenticated HTML redirects -------------------------------------

func TestUnauthenticatedHTMLRedirectsToLogin(t *testing.T) {
	env := newTestEnv(t, nil)
	rr := do(env.handler, http.MethodGet, "/", "", nil, nil)
	if rr.Code != http.StatusFound {
		t.Fatalf("GET / status = %d, want 302 to /login", rr.Code)
	}
	if loc := rr.Header().Get("Location"); !strings.HasPrefix(loc, "/login?next=") {
		t.Fatalf("Location = %q, want /login?next=...", loc)
	}
}

// --- 2. unauthenticated API answers 401 and changes nothing -----------------

func TestUnauthenticatedAPIIs401(t *testing.T) {
	env := newTestEnv(t, nil)

	rr := do(env.handler, http.MethodGet, "/api/playbooks", "", nil, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/playbooks status = %d, want 401", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("GET /api/playbooks Content-Type = %q, want JSON", ct)
	}

	rr = do(env.handler, http.MethodPost, "/api/settings/block_ip", "mode=real", nil,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/settings/block_ip status = %d, want 401", rr.Code)
	}
	if got := actionMode("block_ip"); got != modeSimulate {
		t.Fatalf("actionMode(block_ip) = %q after an anonymous POST, want %q", got, modeSimulate)
	}
}

// --- 3. webhook fails closed when the secret is unset -----------------------

func TestWebhookFailsClosedWithoutSecret(t *testing.T) {
	env := newTestEnv(t, func(c *Config) { c.WebhookSecret = "" })
	rr := do(env.handler, http.MethodPost, "/webhook", `{"title":"x","severity":1}`, nil, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("POST /webhook with no configured secret = %d, want 401 (body %q)", rr.Code, rr.Body.String())
	}
	if n := countRows(t, "SELECT count(*) FROM alerts"); n != 0 {
		t.Fatalf("alerts = %d, want 0 (the request must not be processed)", n)
	}
}

// --- 4. a valid secret still works, and a session is not a credential -------

func TestWebhookSecretAccepted(t *testing.T) {
	env := newTestEnv(t, func(c *Config) { c.WebhookSecret = "s3cret-value" })

	rr := do(env.handler, http.MethodPost, "/webhook", `{"title":"accepted","severity":1}`, nil,
		map[string]string{"X-Mini-SOAR-Secret": "s3cret-value"})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /webhook with the correct secret = %d, want 200 (body %q)", rr.Code, rr.Body.String())
	}
	if n := countRows(t, "SELECT count(*) FROM alerts"); n != 1 {
		t.Fatalf("alerts = %d, want 1", n)
	}

	// Disjoint credentials: a logged-in browser cannot inject alerts.
	cookie := login(t, env.handler)
	rr = do(env.handler, http.MethodPost, "/webhook", `{"title":"via session","severity":1}`, cookie, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("POST /webhook with a session cookie = %d, want 401", rr.Code)
	}
}

// --- 5. login grants access ------------------------------------------------

func TestLoginGrantsAccess(t *testing.T) {
	env := newTestEnv(t, nil)

	rr := do(env.handler, http.MethodGet, "/", "", nil, nil)
	if rr.Code != http.StatusFound {
		t.Fatalf("GET / without a cookie = %d, want 302", rr.Code)
	}

	cookie := login(t, env.handler)
	page := do(env.handler, http.MethodGet, "/", "", cookie, nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET / with the session cookie = %d, want 200", page.Code)
	}
	api := do(env.handler, http.MethodGet, "/api/stats", "", cookie, nil)
	if api.Code != http.StatusOK {
		t.Fatalf("GET /api/stats with the session cookie = %d, want 200", api.Code)
	}

	rr = do(env.handler, http.MethodPost, "/login", "username=admin&password=wrong", nil,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("POST /login with a wrong password = %d, want 401", rr.Code)
	}
}

// --- 6. cross-origin browser POST is rejected ------------------------------

func TestCrossOriginPostRejected(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie := login(t, env.handler)

	// The cookie must be valid first, otherwise 403 would prove nothing.
	if rr := do(env.handler, http.MethodGet, "/", "", cookie, nil); rr.Code != http.StatusOK {
		t.Fatalf("session not valid before the CSRF test: GET / = %d", rr.Code)
	}

	// Origin must be sent: with neither Origin nor Sec-Fetch-Site the request is
	// (documented) treated as non-browser and allowed — the test would pass for
	// the wrong reason.
	rr := do(env.handler, http.MethodPost, "/api/settings/block_ip", "mode=real", cookie,
		map[string]string{
			"Content-Type": "application/x-www-form-urlencoded",
			"Origin":       "http://evil.example",
		})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST = %d, want 403 (body %q)", rr.Code, rr.Body.String())
	}
	if got := actionMode("block_ip"); got != modeSimulate {
		t.Fatalf("actionMode(block_ip) = %q after a cross-origin POST, want %q", got, modeSimulate)
	}

	// Same-origin still works: the guard must not break the app.
	rr = do(env.handler, http.MethodPost, "/api/settings/block_ip", "mode=real", cookie,
		map[string]string{
			"Content-Type": "application/x-www-form-urlencoded",
			"Origin":       "http://example.com",
		})
	if rr.Code != http.StatusOK {
		t.Fatalf("same-origin POST = %d, want 200 (body %q)", rr.Code, rr.Body.String())
	}
}

// --- 7. login throttle -----------------------------------------------------

func TestLoginThrottled(t *testing.T) {
	env := newTestEnv(t, nil)
	form := "username=admin&password=wrong"
	codes := []int{}
	for i := 0; i < 6; i++ {
		rr := do(env.handler, http.MethodPost, "/login", form, nil,
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
		codes = append(codes, rr.Code)
	}
	for i := 0; i < loginMaxFailures; i++ {
		if codes[i] != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401 (all codes: %v)", i+1, codes[i], codes)
		}
	}
	if codes[loginMaxFailures] != http.StatusTooManyRequests {
		t.Fatalf("attempt %d = %d, want 429 (all codes: %v)", loginMaxFailures+1, codes[loginMaxFailures], codes)
	}
}

// --- 8. webhook retry dedupe ----------------------------------------------

func TestWebhookDedupesRetry(t *testing.T) {
	env := newTestEnv(t, func(c *Config) { c.WebhookSecret = "s3cret-value" })
	body := `{"title":"retried alert","severity":1,"source":"wazuh"}`
	hdr := map[string]string{"X-Mini-SOAR-Secret": "s3cret-value"}

	first := do(env.handler, http.MethodPost, "/webhook", body, nil, hdr)
	if first.Code != http.StatusOK {
		t.Fatalf("first POST = %d, want 200", first.Code)
	}
	second := do(env.handler, http.MethodPost, "/webhook", body, nil, hdr)
	if second.Code != http.StatusOK {
		t.Fatalf("retry POST = %d, want 200", second.Code)
	}
	if !strings.Contains(second.Body.String(), `"duplicate":true`) {
		t.Fatalf("retry body = %q, want duplicate:true", second.Body.String())
	}
	if n := countRows(t, "SELECT count(*) FROM alerts"); n != 1 {
		t.Fatalf("alerts = %d after one body sent twice, want 1", n)
	}
}

// --- 9. insecure_dev is bounded (the ruling requires the refusal, not a log) --

func TestInsecureDevRefusesNonLoopbackBind(t *testing.T) {
	on := true
	cfg := &Config{}
	cfg.Auth.InsecureDev = &on
	cfg.Auth.Users = map[string]string{}

	cfg.Server.Host = "0.0.0.0"
	err := validateStartupAuth(cfg)
	if err == nil {
		t.Fatal("validateStartupAuth accepted insecure_dev with host 0.0.0.0")
	}
	if !strings.Contains(err.Error(), "insecure_dev") {
		t.Fatalf("error %q does not name insecure_dev", err)
	}
	if got := listenHost(cfg); got != "127.0.0.1" {
		t.Fatalf("listenHost = %q under insecure_dev, want 127.0.0.1", got)
	}

	cfg.Server.Host = "127.0.0.1"
	if err := validateStartupAuth(cfg); err != nil {
		t.Fatalf("insecure_dev on loopback was refused: %v", err)
	}

	// And the normal fail-closed path: no users, no dev hatch.
	cfg2 := &Config{}
	cfg2.Server.Host = "127.0.0.1"
	err = validateStartupAuth(cfg2)
	if err == nil {
		t.Fatal("validateStartupAuth accepted an empty auth.users map")
	}
	if !strings.Contains(err.Error(), "-hash-password") {
		t.Fatalf("error %q does not name -hash-password", err)
	}
}

func TestInsecureDevBypassesLogin(t *testing.T) {
	on := true
	env := newTestEnv(t, func(c *Config) {
		c.Auth.Users = nil
		c.Auth.InsecureDev = &on
	})
	if rr := do(env.handler, http.MethodGet, "/", "", nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("GET / under insecure_dev = %d, want 200 (the hatch must not demand a login it cannot grant)", rr.Code)
	}
	if rr := do(env.handler, http.MethodGet, "/api/stats", "", nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("GET /api/stats under insecure_dev = %d, want 200", rr.Code)
	}
}

// --- extras that make the above honest ------------------------------------

func TestPasswordHashRoundTrip(t *testing.T) {
	hash, err := hashPassword("a real passphrase")
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "pbkdf2$sha256$600000$") {
		t.Fatalf("stored form = %q, want the self-describing pbkdf2$sha256$600000$ prefix", hash)
	}
	if !verifyPassword(hash, "a real passphrase") {
		t.Fatal("verifyPassword rejected the correct password")
	}
	if verifyPassword(hash, "a real passphras") {
		t.Fatal("verifyPassword accepted a wrong password")
	}
}

func TestSessionCookieFlags(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie := login(t, env.handler)
	if !cookie.HttpOnly {
		t.Error("session cookie is not HttpOnly")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("SameSite = %v, want Lax", cookie.SameSite)
	}
	if cookie.Path != "/" {
		t.Errorf("Path = %q, want /", cookie.Path)
	}
	if cookie.Secure {
		t.Error("cookie is Secure on plain HTTP; it would not be sent at all")
	}

	// Behind a TLS terminator the cookie must be Secure.
	form := url.Values{"username": {"admin"}, "password": {testPassword}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-Proto", "https")
	rr := httptest.NewRecorder()
	env.handler.ServeHTTP(rr, req)
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookieName && !c.Secure {
			t.Error("cookie is not Secure when X-Forwarded-Proto is https")
		}
	}
}

func TestLogoutEndsSession(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie := login(t, env.handler)
	if rr := do(env.handler, http.MethodGet, "/", "", cookie, nil); rr.Code != http.StatusOK {
		t.Fatalf("GET / before logout = %d, want 200", rr.Code)
	}
	rr := do(env.handler, http.MethodPost, "/logout", "", cookie, nil)
	if rr.Code != http.StatusFound {
		t.Fatalf("POST /logout = %d, want 302", rr.Code)
	}
	if rr := do(env.handler, http.MethodGet, "/", "", cookie, nil); rr.Code != http.StatusFound {
		t.Fatalf("GET / with the logged-out cookie = %d, want 302", rr.Code)
	}
}

func TestDashboardPollDoesNotExtendIdle(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie := login(t, env.handler)

	// Move the session close to its idle limit, then poll: the poll must leave
	// LastSeen alone. Deterministic, unlike sleeping through a real timeout.
	sessMu.Lock()
	sessions[cookie.Value].LastSeen = time.Now().Add(-sessionIdleTimeout + time.Minute)
	before := sessions[cookie.Value].LastSeen
	sessMu.Unlock()

	if rr := do(env.handler, http.MethodGet, "/api/stats", "", cookie, nil); rr.Code != http.StatusOK {
		t.Fatalf("poll = %d, want 200", rr.Code)
	}
	sessMu.Lock()
	afterPoll := sessions[cookie.Value].LastSeen
	sessMu.Unlock()
	if !afterPoll.Equal(before) {
		t.Fatalf("dashboard poll refreshed the idle clock (%v -> %v)", before, afterPoll)
	}

	// A page navigation is a real authenticated action and must refresh it.
	if rr := do(env.handler, http.MethodGet, "/", "", cookie, nil); rr.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", rr.Code)
	}
	sessMu.Lock()
	afterPage := sessions[cookie.Value].LastSeen
	sessMu.Unlock()
	if !afterPage.After(before) {
		t.Fatalf("page GET did not refresh the idle clock (%v -> %v)", before, afterPage)
	}
}

func TestLoginAuditRows(t *testing.T) {
	env := newTestEnv(t, nil)
	do(env.handler, http.MethodPost, "/login", "username=admin&password=wrong", nil,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	login(t, env.handler)

	var okCount, failCount int
	_ = db.QueryRow("SELECT count(*) FROM actions WHERE action='login' AND status='ok' AND actor='admin'").Scan(&okCount)
	_ = db.QueryRow("SELECT count(*) FROM actions WHERE action='login' AND status='failed' AND actor='admin'").Scan(&failCount)
	if okCount != 1 || failCount != 1 {
		t.Fatalf("login audit rows: ok=%d failed=%d, want 1 and 1", okCount, failCount)
	}
}

func TestApprovalRecordsActor(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie := login(t, env.handler)

	if _, err := db.Exec("INSERT INTO alerts (ts, source, title, severity, raw) VALUES (?,?,?,?,?)",
		nowISO(), "wazuh", "actor test", 9, "{}"); err != nil {
		t.Fatalf("insert alert: %v", err)
	}
	res, err := db.Exec("INSERT INTO approvals (ts, alert_id, playbook, action, params, summary, status) VALUES (?,?,?,?,?,?,?)",
		nowISO(), 1, "t6-bec", "isolate_host", `{"host_field":"host"}`, "แยกโฮสต์ HIS-01", "pending")
	if err != nil {
		t.Fatalf("insert approval: %v", err)
	}
	id, _ := res.LastInsertId()

	rr := do(env.handler, http.MethodPost, fmt.Sprintf("/api/approvals/%d/approve", id), "", cookie, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("approve = %d, want 200 (body %q)", rr.Code, rr.Body.String())
	}
	var actor, status string
	if err := db.QueryRow("SELECT ifnull(actor,''), status FROM approvals WHERE id=?", id).Scan(&actor, &status); err != nil {
		t.Fatalf("read approval: %v", err)
	}
	if actor != "admin" {
		t.Fatalf("approval actor = %q, want admin", actor)
	}
	if status != "approved" {
		t.Fatalf("approval status = %q, want approved", status)
	}

	// The set_mode audit row carries the actor too.
	if rr := do(env.handler, http.MethodPost, "/api/settings/isolate_host", "mode=real", cookie,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}); rr.Code != http.StatusOK {
		t.Fatalf("set_mode = %d, want 200", rr.Code)
	}
	var setModeActor string
	_ = db.QueryRow("SELECT ifnull(actor,'') FROM actions WHERE action='set_mode' ORDER BY id DESC LIMIT 1").Scan(&setModeActor)
	if setModeActor != "admin" {
		t.Fatalf("set_mode actor = %q, want admin", setModeActor)
	}
}

func TestWebhookCIDRAllowlist(t *testing.T) {
	env := newTestEnv(t, func(c *Config) {
		c.WebhookSecret = "s3cret-value"
		c.WebhookAllowCIDRs = []string{"10.0.0.0/8"}
	})
	body := `{"title":"cidr","severity":1}`
	hdr := map[string]string{"X-Mini-SOAR-Secret": "s3cret-value"}

	r := httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(body))
	r.Header.Set("X-Mini-SOAR-Secret", hdr["X-Mini-SOAR-Secret"])
	r.RemoteAddr = "192.0.2.9:4000"
	rr := httptest.NewRecorder()
	env.handler.ServeHTTP(rr, r)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("webhook from outside the allow-list = %d, want 403", rr.Code)
	}

	r = httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(body))
	r.Header.Set("X-Mini-SOAR-Secret", hdr["X-Mini-SOAR-Secret"])
	r.RemoteAddr = "10.1.2.3:4000"
	rr = httptest.NewRecorder()
	env.handler.ServeHTTP(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("webhook from inside the allow-list = %d, want 200 (body %q)", rr.Code, rr.Body.String())
	}
}

func TestLoginRedirectStaysOnSite(t *testing.T) {
	for _, bad := range []string{"//evil.example/", "http://evil.example/", "/\\evil"} {
		if got := safeNext(bad); got != "/" {
			t.Errorf("safeNext(%q) = %q, want /", bad, got)
		}
	}
	if got := safeNext("/approvals"); got != "/approvals" {
		t.Errorf("safeNext(/approvals) = %q", got)
	}
}
