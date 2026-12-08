package main

import (
	"net/http"
	"testing"
)

// Stage 1 asks for the five alert shapes SOAR Verify posted, replayed through the
// real webhook and read back from the alerts table. These tests exist to be red on
// the pre-fix tree: only Wazuh was interpreted correctly at HEAD.

const testWebhookSecret = "siem-agnostic-test-secret"

func postAlert(t *testing.T, h http.Handler, body string) {
	t.Helper()
	rr := do(h, http.MethodPost, "/webhook", body, nil,
		map[string]string{"X-Mini-SOAR-Secret": testWebhookSecret})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /webhook = %d, want 200 (body %q)", rr.Code, rr.Body.String())
	}
}

// lastAlert returns the stored row the webhook produced.
func lastAlert(t *testing.T) (siem, title, source string, severity int) {
	t.Helper()
	err := db.QueryRow(
		`SELECT COALESCE(siem,''), COALESCE(title,''), COALESCE(source,''), COALESCE(severity,0)
		   FROM alerts ORDER BY id DESC LIMIT 1`).
		Scan(&siem, &title, &source, &severity)
	if err != nil {
		t.Fatalf("read last alert row: %v", err)
	}
	return siem, title, source, severity
}

func newIngestEnv(t *testing.T) *testEnv {
	return newTestEnv(t, func(c *Config) { c.WebhookSecret = testWebhookSecret })
}

// --- 1. Wazuh ---------------------------------------------------------------

func TestIngestWazuhShape(t *testing.T) {
	env := newIngestEnv(t)
	postAlert(t, env.handler, `{
		"timestamp":"2026-12-01T10:00:00+00:00",
		"rule":{"id":"5551","level":10,"description":"sshd: brute force attempt"},
		"agent":{"name":"end-host1"},
		"data":{"srcip":"203.0.113.44"}
	}`)
	siem, title, source, severity := lastAlert(t)
	if siem != "wazuh" {
		t.Errorf("siem = %q, want wazuh", siem)
	}
	if title != "sshd: brute force attempt" {
		t.Errorf("title = %q, want the rule description", title)
	}
	if severity != 10 {
		t.Errorf("severity = %d, want 10", severity)
	}
	if source != "end-host1" {
		t.Errorf("source = %q, want end-host1", source)
	}
	fields := extractFields(map[string]interface{}{
		"timestamp": "2026-12-01T10:00:00+00:00",
		"rule":      map[string]interface{}{"id": "5551", "level": float64(10), "description": "sshd: brute force attempt"},
		"agent":     map[string]interface{}{"name": "end-host1"},
	})
	if fields["timestamp"] != "2026-12-01T10:00:00+00:00" {
		t.Errorf("timestamp = %v, want the payload timestamp", fields["timestamp"])
	}
}

// --- 2. Splunk --------------------------------------------------------------

func TestIngestSplunkShape(t *testing.T) {
	env := newIngestEnv(t)
	postAlert(t, env.handler, `{
		"_time":"2026-12-01T10:05:00Z",
		"event":{"signature":"Splunk ES: credential stuffing","severity":12,"src_ip":"203.0.113.66"},
		"host":{"name":"web-01"}
	}`)
	siem, title, source, severity := lastAlert(t)
	if siem != "splunk" {
		t.Errorf("siem = %q, want splunk", siem)
	}
	if title != "Splunk ES: credential stuffing" {
		t.Errorf("title = %q", title)
	}
	if severity == 0 {
		t.Errorf("severity = 0, want non-zero")
	}
	if source != "web-01" {
		t.Errorf("source = %q, want web-01", source)
	}
}

// --- 3. Elastic ECS ---------------------------------------------------------

// This is the F1 payload: a normal ECS detection alert carries both the Wazuh
// marker (rule.description + agent object) and the Elastic marker (@timestamp +
// source.ip), so at HEAD it was stored as siem=wazuh.
const elasticECSAlert = `{
	"@timestamp":"2026-12-01T10:10:00Z",
	"source":{"ip":"203.0.113.77"},
	"rule":{"name":"PowerShell Encoded Command","description":"Encoded PowerShell command line detected","rule_id":"d6f4-elastic-1"},
	"agent":{"name":"elastic-agent-01","type":"filebeat"},
	"kibana":{"alert":{"severity":"high","rule":{"name":"Encoded PowerShell command line detected","rule_id":"d6f4-elastic-1"}}}
}`

func TestIngestElasticShape(t *testing.T) {
	env := newIngestEnv(t)
	postAlert(t, env.handler, elasticECSAlert)
	siem, title, source, severity := lastAlert(t)
	if siem != "elastic" {
		t.Errorf("siem = %q, want elastic (an ECS alert must not be mislabelled wazuh)", siem)
	}
	if title == "" {
		t.Errorf("title is empty")
	}
	if severity == 0 {
		t.Errorf("severity = 0, want non-zero (kibana.alert.severity)")
	}
	if source != "elastic-agent-01" {
		t.Errorf("source = %q, want elastic-agent-01", source)
	}
}

func TestIngestElasticIsolationVariants(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"without agent", `{
			"@timestamp":"2026-12-01T10:11:00Z",
			"source":{"ip":"203.0.113.78"},
			"rule":{"name":"PowerShell Encoded Command","description":"Encoded PowerShell command line detected"}
		}`},
		{"without rule.description", `{
			"@timestamp":"2026-12-01T10:12:00Z",
			"source":{"ip":"203.0.113.79"},
			"rule":{"name":"Elastic: PowerShell encoded command"},
			"agent":{"name":"elastic-agent-02"}
		}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newIngestEnv(t)
			postAlert(t, env.handler, tc.body)
			siem, title, _, _ := lastAlert(t)
			if siem != "elastic" {
				t.Errorf("siem = %q, want elastic", siem)
			}
			if title == "" {
				t.Errorf("title is empty")
			}
		})
	}
}

// --- 4. Sentinel ------------------------------------------------------------

func TestIngestSentinelShape(t *testing.T) {
	env := newIngestEnv(t)
	postAlert(t, env.handler, `{
		"provider":"Microsoft Sentinel",
		"TimeGenerated":"2026-12-01T10:15:00Z",
		"SystemAlertId":"sa-2026-0001",
		"properties":{"alertDisplayName":"Suspicious sign-in from an unfamiliar location","severity":"High"},
		"entities":[
			{"type":"host","hostName":"his-server-02"},
			{"type":"ip","address":"198.51.100.9"}
		]
	}`)
	siem, title, source, severity := lastAlert(t)
	if siem != "sentinel" {
		t.Errorf("siem = %q, want sentinel", siem)
	}
	if title != "Suspicious sign-in from an unfamiliar location" {
		t.Errorf("title = %q, want properties.alertDisplayName", title)
	}
	if severity == 0 {
		t.Errorf("severity = 0, want non-zero (properties.severity)")
	}
	// The source resolver's documented fallback is the provider; the entity host is
	// used for the host field, not for the source label.
	if source != "Microsoft Sentinel" {
		t.Errorf("source = %q, want Microsoft Sentinel", source)
	}
}

// --- 5. Generic -------------------------------------------------------------

func TestIngestGenericShape(t *testing.T) {
	env := newIngestEnv(t)
	postAlert(t, env.handler, `{
		"title":"Generic probe: unusual login",
		"severity":5,
		"source":"custom",
		"host":"app-01",
		"timestamp":"2026-12-01T10:20:00Z"
	}`)
	siem, title, source, severity := lastAlert(t)
	if siem != "generic" {
		t.Errorf("siem = %q, want generic", siem)
	}
	if title != "Generic probe: unusual login" {
		t.Errorf("title = %q", title)
	}
	if severity != 5 {
		t.Errorf("severity = %d, want 5", severity)
	}
	if source != "custom" {
		t.Errorf("source = %q, want the top-level source string", source)
	}
}
