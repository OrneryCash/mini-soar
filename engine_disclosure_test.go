package main

// Fix 6 — the ⏳ approval line must not print what the disclosure gate withheld.
// Design §5; research-pdpa-audit.md question A. The test reproduces the engine's
// real call shape: notify gets a template, the approval request gets raw fields.

import (
	"strings"
	"testing"
	"time"
)

func TestApprovalLineWithholdsTargetAtMinimal(t *testing.T) {
	ts, cap := newStub(200)
	defer ts.Close()
	restore := withLineConfig(ts.URL) // disclosure: minimal
	defer restore()
	testDB(t)

	book := &Playbook{
		Name: "approval-disclosure", Enabled: true, Gate: "human",
		When: When{Pattern: "brute"},
		Steps: []Step{
			{Action: "notify", Params: map[string]interface{}{"template": "แจ้งเตือน {title}"}},
			{Action: "block_ip", Params: map[string]interface{}{"ip_field": "src_ip", "duration": 600}, Gate: "human"},
		},
	}
	alert := map[string]interface{}{
		"title": "SSH brute force", "severity": 10,
		"src_ip": "203.0.113.44", "host": "nurse-pc-2", "source": "wazuh",
	}
	fields := extractFields(alert)

	runPlaybook(book, alert, fields, 42)
	if n := lineAgg.FlushAll(); n != 1 {
		t.Fatalf("flushed %d messages, want 1", n)
	}
	if cap.count() != 1 {
		t.Fatalf("captured %d pushes, want 1", cap.count())
	}
	text := textOf(cap.bodies[0])

	// The defect: the raw source IP that the gate withheld in the template slot
	// was printed verbatim two lines later.
	if strings.Contains(text, "203.0.113.44") {
		t.Fatalf("disclosure=minimal leaked the raw source IP: %q", text)
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "ขออนุมัติ") && strings.Contains(line, "nurse-pc-2") {
			t.Fatalf("the ⏳ line names the host at disclosure=minimal: %q", line)
		}
	}

	// The information the approver needs survives: action, alert id, pointer.
	if !strings.Contains(text, "ขออนุมัติ") || !strings.Contains(text, "บล็อกไอพี") {
		t.Fatalf("the ⏳ line lost the action: %q", text)
	}
	if !strings.Contains(text, "เหตุการณ์: #42") {
		t.Fatalf("the ⏳ line lost the alert id: %q", text)
	}
	if !strings.Contains(text, "รออนุมัติ") {
		t.Fatalf("the ⏳ line does not point at the approvals page: %q", text)
	}

	// Control: at standard the message is allowed to carry the IP, and does.
	CONFIG.Line.Disclosure = "standard"
	lineAgg = &lineAggregator{items: map[string]*aggItem{}, window: 600 * time.Second, flush: deliverAggregate}
	runPlaybook(book, alert, fields, 43)
	if n := lineAgg.FlushAll(); n != 1 {
		t.Fatalf("standard: flushed %d messages, want 1", n)
	}
	if cap.count() != 2 {
		t.Fatalf("standard: captured %d pushes, want 2", cap.count())
	}
	standard := textOf(cap.bodies[1])
	if !strings.Contains(standard, "203.0.113.44") {
		t.Fatalf("disclosure=standard should carry the source IP, got %q", standard)
	}
}
