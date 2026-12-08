package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeAnsible(t *testing.T) (bin, inventory, playbookDir string) {
	t.Helper()
	dir := t.TempDir()
	bin = filepath.Join(dir, "ansible-playbook")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o755); err != nil {
		t.Fatalf("write fake ansible: %v", err)
	}
	playbookDir = filepath.Join(dir, "playbooks")
	if err := os.MkdirAll(playbookDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(playbookDir, "block.yml"), []byte("---\n"), 0o644); err != nil {
		t.Fatalf("write playbook: %v", err)
	}
	inventory = filepath.Join(dir, "hosts.yml")
	if err := os.WriteFile(inventory, []byte("all:\n  hosts: {}\n"), 0o644); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	return bin, inventory, playbookDir
}

func withAnsibleConfig(t *testing.T, cfg AnsibleConfig) {
	t.Helper()
	old := CONFIG.Ansible
	CONFIG.Ansible = cfg
	t.Cleanup(func() { CONFIG.Ansible = old })
}

func TestAnsibleBlockCallsThePlaybook(t *testing.T) {
	bin, inv, pb := fakeAnsible(t)
	withAnsibleConfig(t, AnsibleConfig{Binary: bin, Inventory: inv, PlaybookDir: pb})

	gotBin, args, err := ansibleBlockArgs("end-host1", "203.0.113.9", 600)
	if err != nil {
		t.Fatalf("ansibleBlockArgs: %v", err)
	}
	if gotBin != bin {
		t.Fatalf("binary = %q, want %q", gotBin, bin)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"-i " + inv, filepath.Join(pb, "block.yml"), "--limit end-host1", "ip=203.0.113.9", "duration=600"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("playbook call missing %q:\n%s", want, joined)
		}
	}
}

func TestAnsibleBlockValidatesInput(t *testing.T) {
	bin, inv, pb := fakeAnsible(t)
	withAnsibleConfig(t, AnsibleConfig{Binary: bin, Inventory: inv, PlaybookDir: pb})

	if _, err := ansibleBlock("end-host1", "1.2.3.4; id", 600); err == nil {
		t.Fatal("shell metacharacters were accepted")
	}
	if _, err := ansibleBlock("end-host1", "2001:db8::1", 600); err == nil {
		t.Fatal("IPv6 was accepted")
	}
	if _, err := ansibleBlock("end-host1", "203.0.113.9", 10); err == nil {
		t.Fatal("a 10s TTL was accepted")
	}
	if _, err := ansibleBlock("bad host", "203.0.113.9", 600); err == nil {
		t.Fatal("an invalid inventory name was accepted")
	}
}

func TestAnsibleBlockFailsWithoutPlaybook(t *testing.T) {
	bin, inv, pb := fakeAnsible(t)
	if err := os.Remove(filepath.Join(pb, "block.yml")); err != nil {
		t.Fatal(err)
	}
	withAnsibleConfig(t, AnsibleConfig{Binary: bin, Inventory: inv, PlaybookDir: pb})
	if _, err := ansibleBlock("end-host1", "203.0.113.9", 600); err == nil {
		t.Fatal("a missing playbook was not reported")
	}
}

// TestAnsibleBlockLive is opt-in: it runs the real playbook against the lab
// inventory and leaves a real block that expires by itself.
func TestAnsibleBlockLive(t *testing.T) {
	if os.Getenv("MINISOAR_ANSIBLE_LIVE") != "1" {
		t.Skip("set MINISOAR_ANSIBLE_LIVE=1 (and the INVENTORY/PLAYBOOKS paths) to run")
	}
	withAnsibleConfig(t, AnsibleConfig{
		Inventory:   os.Getenv("MINISOAR_ANSIBLE_INVENTORY"),
		PlaybookDir: os.Getenv("MINISOAR_ANSIBLE_PLAYBOOKS"),
		TimeoutSecs: 120,
	})
	out, err := ansibleBlock("end-host1", "203.0.113.16", 60)
	if err != nil {
		t.Fatalf("live ansibleBlock: %v", err)
	}
	t.Logf("playbook said: %s", out)
}
