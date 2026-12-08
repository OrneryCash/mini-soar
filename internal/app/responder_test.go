package app

import (
	"os"
	"path/filepath"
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

// --- responder selection -----------------------------------------------

// The responder is only ever chosen explicitly now; a host with no `responder`
// key stays on simulated, and the removed wazuh value must be rejected.
func TestResponderChoice(t *testing.T) {
	cases := []struct {
		name       string
		cfg        Config
		want       string
		wantSource string
		wantErr    bool
	}{
		{"absent key", Config{}, "simulated", "default", false},
		{"explicit simulated", Config{Responder: "simulated"}, "simulated", "explicit", false},
		{"explicit ansible", Config{Responder: "ansible"}, "ansible", "explicit", false},
		{"whitespace and case are normalised", Config{Responder: "  AnSiBlE "}, "ansible", "explicit", false},
		{"wazuh was removed", Config{Responder: "wazuh"}, "", "", true},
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
			if got != tc.want || source != tc.wantSource {
				t.Fatalf("got %q/%q, want %q/%q", got, source, tc.want, tc.wantSource)
			}
		})
	}
}

func TestSelectResponderInstallsAdapter(t *testing.T) {
	old := CONFIG
	t.Cleanup(func() { CONFIG = old })

	CONFIG = Config{Responder: "ansible"}
	if err := selectResponder(&CONFIG); err != nil {
		t.Fatalf("selectResponder: %v", err)
	}
	if activeResponder.Name() != "ansible" {
		t.Errorf("active responder = %q, want ansible", activeResponder.Name())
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
