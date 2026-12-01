package main

// Fix 7 — the audit step claims a row it never wrote. Design §5.

import (
	"strings"
	"testing"
)

func TestAuditStepWritesRow(t *testing.T) {
	newTestEnv(t, nil)

	book := &Playbook{
		Name: "audit-step-test", Enabled: true, Gate: "auto",
		When:  When{Pattern: "audit-me"},
		Steps: []Step{{Action: "audit", Params: map[string]interface{}{}}},
	}
	if err := writeBook("audit-step-test", book); err != nil {
		t.Fatalf("writeBook: %v", err)
	}

	res := processAlert(map[string]interface{}{
		"title": "audit-me now", "severity": 5, "source": "wazuh",
	})
	alertID, _ := res["alert_id"].(int64)
	if alertID == 0 {
		if f, ok := res["alert_id"].(float64); ok {
			alertID = int64(f)
		}
	}
	if alertID == 0 {
		t.Fatalf("processAlert returned no alert id: %#v", res)
	}

	var n int
	if err := db.QueryRow("SELECT count(*) FROM actions WHERE action='audit'").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("actions rows with action='audit' = %d, want exactly 1", n)
	}

	var detail, status, playbook string
	if err := db.QueryRow("SELECT ifnull(detail,''), ifnull(status,''), ifnull(playbook,'') FROM actions WHERE action='audit' LIMIT 1").
		Scan(&detail, &status, &playbook); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if status != "ok" {
		t.Errorf("audit row status = %q, want ok", status)
	}
	if playbook != "audit-step-test" {
		t.Errorf("audit row playbook = %q, want audit-step-test", playbook)
	}
	if !strings.Contains(detail, "audit-step-test") || !strings.Contains(detail, "#") {
		t.Errorf("audit row detail = %q, want the playbook name and the alert id", detail)
	}
}
