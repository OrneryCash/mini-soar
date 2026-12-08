package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The alert Verify used: it matches t7-account-takeover (pattern includes
// "impossible travel"), whose block_ip step is human-gated.
const takeoverAlert = `{"title":"Impossible travel detected","severity":12,"src_ip":"192.0.2.88","host":"end-host1","source":"custom","timestamp":"2026-12-01T11:00:00Z"}`

// runBlockIPApproval drives the real path — alert → playbook → approval → action —
// and returns the two stored statuses that must agree.
func runBlockIPApproval(t *testing.T) (blocksStatus, actionsStatus string) {
	t.Helper()
	var alert map[string]interface{}
	if err := json.Unmarshal([]byte(takeoverAlert), &alert); err != nil {
		t.Fatalf("decode alert: %v", err)
	}
	processAlert(alert)

	var id int64
	if err := db.QueryRow(
		"SELECT id FROM approvals WHERE action='block_ip' AND status='pending' ORDER BY id DESC LIMIT 1").Scan(&id); err != nil {
		t.Fatalf("no block_ip approval was queued: %v", err)
	}
	res := approve(id, true, "tester")
	if got := str(res["status"]); got != "approved" {
		t.Fatalf("approve returned %q (%v)", got, res)
	}

	if err := db.QueryRow("SELECT COALESCE(status,'') FROM blocks ORDER BY id DESC LIMIT 1").Scan(&blocksStatus); err != nil {
		t.Fatalf("read blocks.status: %v", err)
	}
	if err := db.QueryRow(
		"SELECT COALESCE(status,'') FROM actions WHERE action='block_ip' ORDER BY id DESC LIMIT 1").Scan(&actionsStatus); err != nil {
		t.Fatalf("read actions.status: %v", err)
	}
	var detail string
	if err := db.QueryRow(
		"SELECT COALESCE(detail,'') FROM actions WHERE action='block_ip' ORDER BY id DESC LIMIT 1").Scan(&detail); err != nil {
		t.Fatalf("read actions.detail: %v", err)
	}
	t.Logf("blocks.status=%q  actions(action=block_ip).status=%q  detail=%s", blocksStatus, actionsStatus, detail)
	return blocksStatus, actionsStatus
}

// The fail-closed Ansible path: the detail says the executor is not wired, so the
// machine-readable column must not say "executed".
func TestFailedBlockActionsStatusAgreesWithBlocks(t *testing.T) {
	newTestEnv(t, nil)
	useResponder(t, "ansible")
	dir := t.TempDir()
	inv := filepath.Join(dir, "hosts.yml")
	if err := os.WriteFile(inv, []byte("all:\n  hosts: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	CONFIG.Ansible = AnsibleConfig{Binary: "sh", Inventory: inv, PlaybookDir: dir}
	setActionMode("block_ip", modeReal)

	blocksStatus, actionsStatus := runBlockIPApproval(t)
	if blocksStatus != "error" {
		t.Errorf("blocks.status = %q, want error", blocksStatus)
	}
	if actionsStatus != "error" {
		t.Errorf("actions.status = %q, want error — the row contradicts its own detail", actionsStatus)
	}
	if actionsStatus != blocksStatus {
		t.Errorf("audit disagrees: blocks=%q actions=%q", blocksStatus, actionsStatus)
	}
}

// The same path in simulate mode: the row must record what was returned, not the
// column's default.
func TestSimulatedBlockActionsStatusIsSimulated(t *testing.T) {
	newTestEnv(t, nil)
	// block_ip is not armed, and the responder stays simulated.

	blocksStatus, actionsStatus := runBlockIPApproval(t)
	if blocksStatus != "simulated" {
		t.Errorf("blocks.status = %q, want simulated", blocksStatus)
	}
	if actionsStatus != "simulated" {
		t.Errorf("actions.status = %q, want simulated (default column value is executed)", actionsStatus)
	}
}
