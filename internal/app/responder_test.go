package app

import (
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// useResponder installs an adapter for one test and restores the previous one.
func useResponder(t *testing.T, name string) {
	t.Helper()
	old := activeResponder
	activeResponder = responderFor(name)
	t.Cleanup(func() { activeResponder = old })
}

// --- the compatibility guarantee -------------------------------------------

// The deployed VM has no `responder` key and a wazuh.* block. This table is the
// promise that it keeps behaving exactly as before.
func TestResponderDerivation(t *testing.T) {
	cases := []struct {
		name       string
		cfg        Config
		want       string
		wantSource string
		wantErr    bool
	}{
		{"absent key, wazuh configured", Config{Wazuh: WazuhConfig{APIURL: "https://10.10.221.18:55000"}}, "wazuh", "derived from wazuh.api_url", false},
		{"absent key, nothing configured", Config{}, "simulated", "default", false},
		{"explicit wazuh", Config{Responder: "wazuh", Wazuh: WazuhConfig{APIURL: "https://m:55000"}}, "wazuh", "explicit", false},
		{"explicit wazuh without url refuses", Config{Responder: "wazuh"}, "", "", true},
		{"explicit simulated beats a wazuh url", Config{Responder: "simulated", Wazuh: WazuhConfig{APIURL: "https://m"}}, "simulated", "explicit", false},
		{"explicit ansible", Config{Responder: "ansible"}, "ansible", "explicit", false},
		{"whitespace and case are normalised", Config{Responder: "  AnSiBlE "}, "ansible", "explicit", false},
		{"unknown value refuses", Config{Responder: "docker"}, "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, source, err := responderChoice(&tc.cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("responderChoice accepted %q", tc.cfg.Responder)
				}
				return
			}
			if err != nil {
				t.Fatalf("responderChoice: %v", err)
			}
			if got != tc.want {
				t.Errorf("responder = %q, want %q", got, tc.want)
			}
			if source != tc.wantSource {
				t.Errorf("source = %q, want %q", source, tc.wantSource)
			}
		})
	}
}

// An unknown value is a startup refusal that names the accepted values, so the
// operator does not have to read the source to fix a typo.
func TestUnknownResponderNamesAllowedValues(t *testing.T) {
	_, _, err := responderChoice(&Config{Responder: "docker"})
	if err == nil {
		t.Fatal("responderChoice accepted an unknown value")
	}
	for _, want := range []string{"simulated", "wazuh", "ansible"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %q: %v", want, err)
		}
	}
}

// The tracked file must never carry a responder line: a value there would be
// inherited by every deployment, including the VM that relies on derivation.
func TestTrackedConfigHasNoResponderKey(t *testing.T) {
	b, err := os.ReadFile("config.yaml")
	if err != nil {
		t.Fatalf("read config.yaml: %v", err)
	}
	re := regexp.MustCompile(`(?m)^\s*responder\s*:`)
	if loc := re.Find(b); loc != nil {
		t.Fatalf("config.yaml contains a responder key (%q) — derivation would stop working for the deployed VM", loc)
	}
}

// --- the defects the design named ------------------------------------------

func TestSettingsDoesNotClaimWazuhWhenSimulated(t *testing.T) {
	newTestEnv(t, nil) // resets the responder to simulated
	for _, st := range actionStates() {
		if st.Name != "block_ip" && st.Name != "isolate_host" {
			continue
		}
		if strings.Contains(st.Backend, "Wazuh") || strings.Contains(st.Detail, "Wazuh") {
			t.Errorf("%s is described as Wazuh while the responder is simulated: %q / %q", st.Name, st.Backend, st.Detail)
		}
	}
}

func TestSettingsPageShowsSelectedResponder(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie := login(t, env.handler)
	rr := do(env.handler, http.MethodGet, "/settings", "", cookie, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /settings = %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "สถานะผู้ตอบสนอง") || !strings.Contains(body, "จำลอง (ยังไม่ได้ตั้งค่าผู้ตอบสนอง)") {
		t.Error("settings page does not name the simulated responder")
	}
	if strings.Contains(body, "Wazuh Active Response") {
		t.Error("settings page still shows Wazuh Active Response while simulated")
	}
}

func TestBlocksRowRecordsResponderNotFirewallSetting(t *testing.T) {
	testDB(t)
	useResponder(t, "simulated")
	CONFIG.Firewall = "iptables" // must have no effect on the row
	CONFIG.BlockDefault = 600

	res := actionBlockIP(map[string]interface{}{"host": "end-host2", "src_ip": "203.0.113.123"}, "src_ip", 600, 1, "t3-bruteforce")
	if got := str(res["status"]); got != "simulated" {
		t.Fatalf("status = %q, want simulated", got)
	}
	var responder string
	var backend sql.NullString
	if err := db.QueryRow("SELECT COALESCE(responder,''), backend FROM blocks ORDER BY id DESC LIMIT 1").
		Scan(&responder, &backend); err != nil {
		t.Fatalf("read blocks row: %v", err)
	}
	if responder != "simulated" {
		t.Errorf("blocks.responder = %q, want simulated", responder)
	}
	if backend.Valid {
		t.Errorf("blocks.backend = %q, want NULL on a new row (legacy column)", backend.String)
	}
}

func TestHealthNeverSaysWazuhForAnotherResponder(t *testing.T) {
	useResponder(t, "simulated")
	ok, msg := activeResponder.Health()
	if !ok {
		t.Error("simulated responder reports itself unhealthy")
	}
	if strings.Contains(msg, "Wazuh") {
		t.Errorf("simulated health mentions Wazuh: %q", msg)
	}
}

func TestWebhookSecretOutputIsGenericFirst(t *testing.T) {
	text := webhookSecretText("/tmp/config.local.yaml", "127.0.0.1:8080", "s3cret")
	curl := strings.Index(text, "curl")
	wazuh := strings.Index(text, "<integration>")
	if curl < 0 {
		t.Fatal("no generic HTTP example in the output")
	}
	if wazuh < 0 {
		t.Fatal("no Wazuh example in the output")
	}
	if curl > wazuh {
		t.Error("the Wazuh example comes before the generic one")
	}
	if !strings.Contains(text, "X-Mini-SOAR-Secret: s3cret") {
		t.Error("the header is missing from the output")
	}
	if !strings.Contains(text, "ตัวอย่างที่ 2") {
		t.Error("the other-SIEM note is missing")
	}
}

// --- guards ----------------------------------------------------------------

func TestFirewallBackendDeprecation(t *testing.T) {
	if got := deprecationWarnings(&Config{Firewall: "iptables"}); len(got) != 1 {
		t.Errorf("deprecationWarnings(iptables) = %v, want one warning", got)
	}
	if got := deprecationWarnings(&Config{Firewall: "simulated"}); len(got) != 0 {
		t.Errorf("deprecationWarnings(simulated) = %v, want none (the default)", got)
	}
}

func TestAnsibleHealth(t *testing.T) {
	useResponder(t, "ansible")

	CONFIG.Ansible = AnsibleConfig{Binary: "/nonexistent/ansible-playbook"}
	if ok, msg := activeResponder.Health(); ok || !strings.Contains(msg, "ไม่พบ") {
		t.Errorf("missing binary: ok=%v msg=%q", ok, msg)
	}

	dir := t.TempDir()
	inv := filepath.Join(dir, "hosts.yml")
	if err := os.WriteFile(inv, []byte("all:\n  hosts: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, msg := activeResponder.Health(); ok {
		t.Errorf("inventory missing from config should not be healthy: %q", msg)
	}

	CONFIG.Ansible = AnsibleConfig{Binary: "sh", Inventory: inv, PlaybookDir: dir}
	if ok, msg := activeResponder.Health(); !ok {
		t.Errorf("configured ansible responder is unhealthy: %q", msg)
	}
}

func TestSelectResponderInstallsAdapter(t *testing.T) {
	old := CONFIG
	t.Cleanup(func() { CONFIG = old })

	CONFIG = Config{Wazuh: WazuhConfig{APIURL: "https://10.10.221.18:55000"}}
	if err := selectResponder(&CONFIG); err != nil {
		t.Fatalf("selectResponder: %v", err)
	}
	if activeResponder.Name() != "wazuh" {
		t.Errorf("active responder = %q, want wazuh from derivation", activeResponder.Name())
	}

	CONFIG.Responder = "docker"
	if err := selectResponder(&CONFIG); err == nil {
		t.Error("selectResponder accepted an unknown responder")
	}
}

// The Ansible executor is wired: real mode runs the playbook, and a missing
// playbook fails closed with its path — never a silent fall-through to Wazuh.
func TestAnsibleRealActionRunsPlaybook(t *testing.T) {
	testDB(t)
	useResponder(t, "ansible")
	bin, inv, pb := fakeAnsible(t)
	CONFIG.Ansible = AnsibleConfig{Binary: bin, Inventory: inv, PlaybookDir: pb}
	setActionMode("block_ip", modeReal)

	res := actionBlockIP(map[string]interface{}{"host": "end-host1", "src_ip": "203.0.113.123"}, "src_ip", 600, 1, "t3-bruteforce")
	if got := str(res["status"]); got != "executed" {
		t.Fatalf("status = %q, want executed (detail %q)", got, str(res["detail"]))
	}
	if d := str(res["detail"]); !strings.Contains(d, "via ansible") {
		t.Errorf("detail should name the ansible executor, got %q", d)
	}
}

func TestAnsibleRealActionFailsClosedWithoutPlaybook(t *testing.T) {
	testDB(t)
	useResponder(t, "ansible")
	bin, inv, pb := fakeAnsible(t)
	if err := os.Remove(filepath.Join(pb, "block.yml")); err != nil {
		t.Fatal(err)
	}
	CONFIG.Ansible = AnsibleConfig{Binary: bin, Inventory: inv, PlaybookDir: pb}
	setActionMode("block_ip", modeReal)

	res := actionBlockIP(map[string]interface{}{"host": "end-host1", "src_ip": "203.0.113.123"}, "src_ip", 600, 1, "t3-bruteforce")
	if got := str(res["status"]); got != "error" {
		t.Fatalf("status = %q, want error", got)
	}
	if d := str(res["detail"]); !strings.Contains(d, "block.yml") {
		t.Errorf("detail should name the missing playbook, got %q", d)
	}
}
