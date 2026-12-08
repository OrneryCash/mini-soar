package main

import (
	"encoding/json"
	"testing"
)

// Second-pass field matrix (review-siem-agnostic §7, F6–F11). Each case posts a
// vendor-shaped alert through the real webhook, then asserts what was stored. The
// alerts table has no host/src_ip/rule_id columns, so those three are asserted on
// extractFields — the same function the engine matches and acts on.

func fieldsOf(t *testing.T, body string) map[string]interface{} {
	t.Helper()
	var alert map[string]interface{}
	if err := json.Unmarshal([]byte(body), &alert); err != nil {
		t.Fatalf("decode alert: %v", err)
	}
	return extractFields(alert)
}

// F6 — Wazuh agentless/forwarded logs carry the host only in predecoder.hostname.
func TestMatrixWazuhAgentlessHost(t *testing.T) {
	body := `{
		"timestamp":"2026-12-02T08:00:00+00:00",
		"rule":{"id":"5710","level":5,"description":"sshd: Attempt to login using a non-existent user"},
		"predecoder":{"program_name":"sshd","timestamp":"2026-12-02T08:00:00+00:00","hostname":"agentless-host"},
		"data":{"srcip":"18.18.18.18"}
	}`
	env := newIngestEnv(t)
	postAlert(t, env.handler, body)

	siem, title, _, severity := lastAlert(t)
	if siem != "wazuh" {
		t.Errorf("siem = %q, want wazuh: agentless logs carry predecoder, not agent", siem)
	}
	if title == "" || severity != 5 {
		t.Errorf("stored row: siem=%q title=%q severity=%d", siem, title, severity)
	}
	fields := fieldsOf(t, body)
	if got := str(fields["host"]); got != "agentless-host" {
		t.Errorf("host = %q, want predecoder.hostname (agentless Wazuh has no agent.name)", got)
	}
	if got := str(fields["src_ip"]); got != "18.18.18.18" {
		t.Errorf("src_ip = %q", got)
	}
}

// F7 — Defender for Cloud's properties.* shape, including the nested entity list.
func TestMatrixDefenderProperties(t *testing.T) {
	body := `{
		"properties":{
			"alertDisplayName":"Suspicious process on VM",
			"severity":"High",
			"timeGeneratedUtc":"2026-12-02T08:10:00Z",
			"systemAlertId":"dcc-2026-0007",
			"compromisedEntity":"vm-defender-01",
			"entities":[
				{"type":"ip","address":"198.51.100.5"},
				{"type":"host","hostName":"vm-defender-02"}
			]
		}
	}`
	env := newIngestEnv(t)
	postAlert(t, env.handler, body)

	siem, title, _, severity := lastAlert(t)
	if title != "Suspicious process on VM" {
		t.Errorf("title = %q, want properties.alertDisplayName", title)
	}
	if severity != 12 {
		t.Errorf("severity = %d, want 12 (properties.severity=High)", severity)
	}
	if siem != "defender" {
		t.Errorf("siem = %q, want defender", siem)
	}
	fields := fieldsOf(t, body)
	if got := str(fields["host"]); got != "vm-defender-01" {
		t.Errorf("host = %q, want properties.compromisedEntity", got)
	}
	if got := str(fields["rule_id"]); got != "dcc-2026-0007" {
		t.Errorf("rule_id = %q, want properties.systemAlertId", got)
	}
	if got := str(fields["src_ip"]); got != "198.51.100.5" {
		t.Errorf("src_ip = %q, want the nested properties.entities ip", got)
	}
	if got := str(fields["timestamp"]); got != "2026-12-02T08:10:00Z" {
		t.Errorf("timestamp = %q, want properties.timeGeneratedUtc", got)
	}
}

// F8 — Sentinel SecurityAlert uses AlertSeverity and DisplayName.
func TestMatrixSentinelAlertSeverity(t *testing.T) {
	body := `{
		"AlertName":"Impossible travel",
		"AlertSeverity":"Medium",
		"TimeGenerated":"2026-12-02T08:20:00Z",
		"SystemAlertId":"sa-2026-0008",
		"Entities":[{"type":"host","hostName":"sentinel-host","Address":""}]
	}`
	env := newIngestEnv(t)
	postAlert(t, env.handler, body)

	_, title, _, severity := lastAlert(t)
	if title == "" {
		t.Errorf("title is empty (AlertName)")
	}
	if severity != 8 {
		t.Errorf("severity = %d, want 8 from AlertSeverity=Medium", severity)
	}

	// DisplayName is the documented synonym when AlertName is absent.
	displayBody := `{"DisplayName":"Defender XDR alert","AlertSeverity":"High","TimeGenerated":"2026-12-02T08:21:00Z"}`
	env2 := newIngestEnv(t)
	postAlert(t, env2.handler, displayBody)
	_, dTitle, _, dSeverity := lastAlert(t)
	if dTitle != "Defender XDR alert" {
		t.Errorf("title = %q, want DisplayName", dTitle)
	}
	if dSeverity != 12 {
		t.Errorf("severity = %d, want 12", dSeverity)
	}
}

// F9 — Splunk notables use rule_name/src/dest; HEC puts the subject in event.message.
func TestMatrixSplunkNotableFields(t *testing.T) {
	body := `{
		"_time":"2026-12-02T08:30:00Z",
		"rule_name":"Splunk ES: credential stuffing",
		"severity":12,
		"src":"203.0.113.9",
		"dest":"10.0.0.9",
		"host":"web-01"
	}`
	env := newIngestEnv(t)
	postAlert(t, env.handler, body)

	_, title, _, severity := lastAlert(t)
	if title != "Splunk ES: credential stuffing" {
		t.Errorf("title = %q, want rule_name", title)
	}
	if severity != 12 {
		t.Errorf("severity = %d, want 12", severity)
	}
	fields := fieldsOf(t, body)
	if got := str(fields["src_ip"]); got != "203.0.113.9" {
		t.Errorf("src_ip = %q, want src", got)
	}
	if got := str(fields["dst_ip"]); got != "10.0.0.9" {
		t.Errorf("dst_ip = %q, want dest", got)
	}

	// Bare HEC: the documented envelope has no _time and no signature.
	hec := `{"time":1764664200,"host":"hec-host","event":{"message":"Something happened","severity":"INFO"}}`
	env2 := newIngestEnv(t)
	postAlert(t, env2.handler, hec)
	_, hecTitle, _, _ := lastAlert(t)
	if hecTitle != "Something happened" {
		t.Errorf("HEC title = %q, want event.message", hecTitle)
	}
}

// F10 — Elastic's detection-rule name must beat the copied ECS rule.* fields.
func TestMatrixElasticTitlePrecedence(t *testing.T) {
	body := `{
		"@timestamp":"2026-12-02T08:40:00Z",
		"source":{"ip":"203.0.113.77"},
		"rule":{"name":"Source document rule","description":"Source document description","rule_id":"src-1"},
		"kibana":{"alert":{"severity":"high","rule":{"name":"Encoded PowerShell command line detected","rule_id":"d6f4-elastic-1"}}}
	}`
	env := newIngestEnv(t)
	postAlert(t, env.handler, body)

	siem, title, _, severity := lastAlert(t)
	if siem != "elastic" {
		t.Errorf("siem = %q, want elastic", siem)
	}
	if title != "Encoded PowerShell command line detected" {
		t.Errorf("title = %q, want kibana.alert.rule.name (rule.* is the source document's)", title)
	}
	if severity != 12 {
		t.Errorf("severity = %d, want 12 from kibana.alert.severity=high", severity)
	}
	fields := fieldsOf(t, body)
	if got := str(fields["rule_id"]); got != "d6f4-elastic-1" {
		t.Errorf("rule_id = %q, want kibana.alert.rule.rule_id", got)
	}
}

// F11 — event.code is a Windows event id, never a rule id.
func TestMatrixEventCodeIsNotRuleID(t *testing.T) {
	env := newIngestEnv(t)
	body := `{"title":"Windows logon","severity":4,"event":{"code":"4624","severity":4},"@timestamp":"2026-12-02T08:50:00Z"}`
	postAlert(t, env.handler, body)
	fields := fieldsOf(t, body)
	if got := str(fields["rule_id"]); got != "" {
		t.Errorf("rule_id = %q, want empty: event.code is ECS's event id (4624), not a rule id", got)
	}
	// And rule.id still wins where a real rule id exists.
	withRuleID := `{"rule":{"id":"5710","description":"x"},"agent":{"name":"h"},"event":{"code":"4624"}}`
	if got := str(fieldsOf(t, withRuleID)["rule_id"]); got != "5710" {
		t.Errorf("rule_id = %q, want rule.id 5710 (the removal must not break Wazuh)", got)
	}
}

// The two new markers must not steal an existing label. This is the regression
// that matters: the five shapes keep exactly the label they had before.
func TestFiveOriginalLabelsUnchanged(t *testing.T) {
	cases := []struct{ name, want, body string }{
		{"wazuh with agent", "wazuh", `{
			"timestamp":"2026-12-01T10:00:00+00:00",
			"rule":{"id":"5551","level":10,"description":"sshd: brute force attempt"},
			"agent":{"name":"end-host1"},"data":{"srcip":"203.0.113.44"}}`},
		{"splunk", "splunk", `{
			"_time":"2026-12-01T10:05:00Z",
			"event":{"signature":"Splunk ES: credential stuffing","severity":12,"src_ip":"203.0.113.66"},
			"host":{"name":"web-01"}}`},
		{"elastic", "elastic", `{
			"@timestamp":"2026-12-01T10:10:00Z","source":{"ip":"203.0.113.77"},
			"rule":{"name":"PowerShell Encoded Command","description":"Encoded PowerShell command line detected"},
			"agent":{"name":"elastic-agent-01"},
			"kibana":{"alert":{"severity":"high","rule":{"name":"Encoded PowerShell command line detected"}}}}`},
		{"sentinel", "sentinel", `{
			"provider":"Microsoft Sentinel","TimeGenerated":"2026-12-01T10:15:00Z",
			"properties":{"alertDisplayName":"Impossible travel","severity":"High"},
			"entities":[{"type":"host","hostName":"his-server-02"}]}`},
		{"generic", "generic", `{"title":"Generic probe: unusual login","severity":5,"source":"custom"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newIngestEnv(t)
			postAlert(t, env.handler, tc.body)
			siem, _, _, _ := lastAlert(t)
			if siem != tc.want {
				t.Errorf("siem = %q, want %q (a new marker stole the label)", siem, tc.want)
			}
		})
	}
}
