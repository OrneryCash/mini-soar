package app

import (
	"encoding/json"
	"flag"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var pages map[string]*template.Template

// loginPage is rendered on its own: it must not depend on the authenticated
// shell (nav links, the 3-second badge poll) in base.html.
var loginPage *template.Template

func loadPages() {
	funcs := template.FuncMap{
		"json": func(v interface{}) template.JS {
			b, _ := json.Marshal(v)
			return template.JS(b)
		},
	}
	pages = map[string]*template.Template{}
	for _, p := range []string{"dashboard", "playbooks", "approvals", "audit", "line", "settings"} {
		t, err := template.New("base.html").Funcs(funcs).ParseFiles(
			filepath.Join(BASE, "templates", "base.html"),
			filepath.Join(BASE, "templates", p+".html"))
		if err != nil {
			log.Fatalf("template %s: %v", p, err)
		}
		pages[p] = t
	}
	var err error
	loginPage, err = template.ParseFiles(filepath.Join(BASE, "templates", "login.html"))
	if err != nil {
		log.Fatalf("template login: %v", err)
	}
}

func render(w http.ResponseWriter, page string, data interface{}) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pages[page].ExecuteTemplate(w, "base.html", data); err != nil {
		log.Printf("render %s: %v", page, err)
	}
}

func renderLogin(w http.ResponseWriter, status int, data loginData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := loginPage.Execute(w, data); err != nil {
		log.Printf("render login: %v", err)
	}
}

func mustInt(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}

func queryInt(r *http.Request, key string, def int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// routes builds the routing table. Two muxes, two disjoint credentials:
//
//	POST /webhook  → hookMux → webhookAuth    (machine secret, no session)
//	everything else → uiMux  → sessionAuth → CrossOriginProtection
//
// A browser session can never satisfy /webhook and a webhook secret can never
// reach /api/*; that is enforced by the shape of the table, not by remembering
// to exclude a path. Extracted from main() so tests can exercise it without
// binding a port.
func routes() http.Handler {
	hookMux := http.NewServeMux()
	hookMux.HandleFunc("POST /webhook", handleWebhook)

	uiMux := http.NewServeMux()
	uiMux.HandleFunc("GET /login", handleLoginPage)
	uiMux.HandleFunc("POST /login", handleLogin)
	uiMux.HandleFunc("POST /logout", handleLogout)
	uiMux.HandleFunc("GET /{$}", handleDashboard)
	uiMux.HandleFunc("GET /playbooks", handlePlaybooksPage)
	uiMux.HandleFunc("GET /approvals", handleApprovalsPage)
	uiMux.HandleFunc("GET /audit", handleAuditPage)
	uiMux.HandleFunc("GET /line", handleLinePage)
	uiMux.HandleFunc("GET /settings", handleSettingsPage)
	uiMux.HandleFunc("POST /api/settings/{action}", handleAPISetMode)
	uiMux.HandleFunc("POST /api/playbooks/{name}/toggle", handleToggle)
	uiMux.HandleFunc("GET /api/playbooks", handleAPIList)
	uiMux.HandleFunc("GET /api/playbooks/{name}", handleAPIGet)
	uiMux.HandleFunc("PUT /api/playbooks/{name}", handleAPIPut)
	uiMux.HandleFunc("POST /api/playbooks", handleAPICreate)
	uiMux.HandleFunc("POST /api/playbooks/{name}/test", handleAPITest)
	uiMux.HandleFunc("POST /api/playbooks/{name}/revert", handleAPIRevert)
	uiMux.HandleFunc("DELETE /api/playbooks/{name}", handleAPIDelete)
	uiMux.HandleFunc("POST /api/approvals/{id}/approve", handleApprove)
	uiMux.HandleFunc("POST /api/approvals/{id}/deny", handleDeny)
	uiMux.HandleFunc("GET /api/alerts", handleAPIAlerts)
	uiMux.HandleFunc("GET /api/actions", handleAPIActions)
	uiMux.HandleFunc("GET /api/approvals", handleAPIApprovals)
	uiMux.HandleFunc("GET /api/stats", handleAPIStats)
	uiMux.HandleFunc("POST /api/line/test", handleLineTest)
	uiMux.HandleFunc("POST /api/line/send", handleLineSendTest)
	uiMux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir(filepath.Join(BASE, "static")))))

	// CSRF: rejects unsafe cross-origin browser requests (Sec-Fetch-Site, else
	// Origin vs Host). UI mux only — /webhook is outside it and must never need
	// a browser origin. No AddInsecureBypassPattern anywhere.
	crossOrigin := http.NewCrossOriginProtection()

	top := http.NewServeMux()
	top.Handle("POST /webhook", webhookAuth(hookMux))
	top.Handle("/", sessionAuth(crossOrigin.Handler(uiMux)))
	return top
}

// ---------------------------------------------------------------- main

func Main() {
	exe, _ := os.Executable()
	BASE = filepath.Dir(exe)
	// Allow running from the source dir too.
	if _, err := os.Stat(filepath.Join(BASE, "config.yaml")); err != nil {
		if wd, err := os.Getwd(); err == nil {
			BASE = wd
		}
	}

	hashPasswordFlag := flag.Bool("hash-password", false, "อ่านรหัสผ่านจาก stdin แล้วพิมพ์บรรทัด auth.users สำหรับ config.local.yaml")
	userFlag := flag.String("user", "admin", "ชื่อผู้ใช้ที่ผูกกับรหัสผ่านสำหรับ -hash-password")
	genSecretFlag := flag.Bool("gen-webhook-secret", false, "สร้าง webhook secret ลง config.local.yaml (0600) และพิมพ์ตัวอย่างการเชื่อมต่อ")
	flag.Parse()

	if *hashPasswordFlag {
		runHashPassword(*userFlag)
		return
	}

	var cfgErr error
	CONFIG, cfgErr = loadConfig()
	if cfgErr != nil {
		log.Fatalf("%v", cfgErr)
	}

	if *genSecretFlag {
		runGenWebhookSecret(&CONFIG)
		return
	}

	// Which real executor this process uses. Absent `responder` derives from
	// wazuh.api_url, which is what keeps the deployed VM's behaviour unchanged.
	if err := selectResponder(&CONFIG); err != nil {
		log.Fatalf("config: %v", err)
	}

	// Fail closed before anything binds a port. An empty auth.users map is a
	// refusal to start, not "auth when configured".
	if err := loadWebhookCIDRs(&CONFIG); err != nil {
		log.Fatalf("config: %v", err)
	}
	if err := validateStartupAuth(&CONFIG); err != nil {
		log.Fatalf("%v", err)
	}
	if insecureDevEnabled(&CONFIG) {
		log.Printf("⚠️ auth.insecure_dev=true — ไม่ต้องใช้รหัสผ่าน, bind 127.0.0.1 เท่านั้น; ห้ามใช้บนเครื่องจริง")
	}
	if CONFIG.WebhookSecret == "" {
		log.Printf("⚠️ webhook_secret ว่าง — /webhook จะตอบ 401 ทุกคำขอ (สร้างด้วย ./minisoar -gen-webhook-secret)")
	}

	if err := initDB(); err != nil {
		log.Fatalf("db: %v", err)
	}
	loadPages()

	port := CONFIG.Server.Port
	if port == 0 {
		port = 8080
	}
	addr := net.JoinHostPort(listenHost(&CONFIG), strconv.Itoa(port))
	log.Printf("Better Call SOAR (Go) listening on %s  (base=%s)", addr, BASE)
	log.Fatal(http.ListenAndServe(addr, routes()))
}
