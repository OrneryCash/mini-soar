package main

import (
	"encoding/json"
	"strconv"
	"strings"
)

func detectSIEM(a map[string]interface{}) string {
	if str(a["provider"]) == "Microsoft Sentinel" {
		return "sentinel"
	}
	if _, ok := a["entities"].([]interface{}); ok {
		return "sentinel"
	}
	if _, ok := a["Entities"].([]interface{}); ok {
		return "sentinel"
	}
	if _, ok := a["_time"]; ok {
		if ev, ok := a["event"].(map[string]interface{}); ok {
			if _, ok := ev["signature"]; ok {
				return "splunk"
			}
		}
	}
	// Elastic's marker is checked before Wazuh's on purpose: a normal ECS detection
	// alert carries rule.description and an agent object too, so the Wazuh branch
	// would otherwise claim it (the F1 defect Verify reproduced).
	if _, ok := a["@timestamp"]; ok {
		if s, ok := a["source"].(map[string]interface{}); ok {
			if _, ok := s["ip"]; ok {
				return "elastic"
			}
		}
	}
	if r, ok := a["rule"].(map[string]interface{}); ok && str(r["description"]) != "" {
		// Agentless/forwarded Wazuh logs carry no agent object; predecoder is a
		// Wazuh-only key, so accepting it cannot claim another vendor's alert.
		_, hasAgent := a["agent"].(map[string]interface{})
		_, hasPredecoder := a["predecoder"].(map[string]interface{})
		if hasAgent || hasPredecoder {
			return "wazuh"
		}
	}
	// Defender for Cloud's ARM alerts schema. Deliberately after the four vendor
	// branches: a Sentinel payload also carries properties.*, and must stay sentinel.
	if p, ok := a["properties"].(map[string]interface{}); ok && str(p["alertDisplayName"]) != "" {
		return "defender"
	}
	return "generic"
}

func getPath(obj interface{}, path string) interface{} {
	cur := obj
	for _, part := range strings.Split(path, ".") {
		switch t := cur.(type) {
		case map[string]interface{}:
			v, ok := t[part]
			if !ok {
				return nil
			}
			cur = v
		case []interface{}:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(t) {
				return nil
			}
			cur = t[i]
		default:
			return nil
		}
	}
	return cur
}

// str renders any JSON value as Python's str() would for our purposes.
func str(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		if t {
			return "true"
		}
		return "false"
	case []interface{}:
		parts := make([]string, 0, len(t))
		for _, x := range t {
			parts = append(parts, str(x))
		}
		return strings.Join(parts, ",")
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

var aliases = map[string][]string{
	"src_ip": {"data.srcip", "data.src_ip", "src_ip", "srcip", "source.ip", "source_ip", "data.source_ip", "data.src", "predecoder.srcip", "event.src_ip", "src"},
	"dst_ip": {"data.dstip", "data.dst_ip", "dst_ip", "dstip", "destination.ip", "destination_ip", "dest_ip", "data.dst", "predecoder.dstip", "event.dest_ip", "dest"},
	"user":   {"data.user", "user.name", "username", "data.username", "user", "predecoder.user", "data.srcuser", "data.dstuser", "predecoder.dstuser", "event.user"},
	"host":   {"agent.name", "host.name", "hostname", "data.host", "host", "agent.hostname", "data.hostname", "predecoder.hostname", "event.hostname", "properties.compromisedEntity"},
	"hash":   {"data.hash", "file.hash.sha256", "file.hash.md5", "data.md5", "data.sha256", "hash", "sha256", "md5"},
	"url":    {"data.url", "url.full", "url.domain", "url", "data.full_url", "data.reference"},
	// event.code is ECS's identification code for the event (a Windows 4624), not a
	// rule id — it must not be allowed to answer "which rule fired" (F11).
	"rule_id":    {"rule.id", "rule_id", "kibana.alert.rule.rule_id", "SystemAlertId", "properties.systemAlertId"},
	"rule_group": {"rule.groups", "rule.group", "event.category", "rule.category", "rule_group", "predecoder.program_name"},
	// Title, severity and time are vendor-shaped too. Keeping them in this table is
	// what makes ingest agnostic: each one is resolved from the union of all paths,
	// never from a fixed top-level key (the F2/F4 defect).
	//
	// kibana.alert.rule.name comes first because Elastic states that rule.* are "not
	// related to the detection rule that generated the alert" — they are copied from
	// the source document, so they must not beat the detection rule's own name (F10).
	"title": {"title", "kibana.alert.rule.name", "rule.description", "rule.name",
		"event.signature", "rule_name", "AlertName", "DisplayName",
		"properties.alertDisplayName", "event.message",
		// legacy fall-backs, kept so an existing generic sender does not lose its subject
		"signature", "name", "message"},
	// kibana.alert.severity is Elastic's low/medium/high/critical and must beat
	// rule.level, which is the source document's numeric level (F10).
	"severity": {"severity", "level", "kibana.alert.severity", "rule.level", "event.severity",
		"AlertSeverity", "Severity", "properties.severity"},
	"time": {"timestamp", "@timestamp", "_time", "time", "TimeGenerated",
		"properties.timeGeneratedUtc", "event.ingested"},
	// The technique. Per-SIEM JSON paths live here, in one place — which is what lets a
	// playbook name a technique and stay portable across SIEMs.
	"mitre": {"rule.mitre.id", "mitre.id", "mitre.technique.id", "threat.technique.id",
		"event.mitre.id", "data.mitre.id", "mitre_technique_id", "labels.mitre_id"},
}

func extractFields(a map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{}
	pick := func(canon string) string {
		for _, p := range aliases[canon] {
			v := getPath(a, p)
			if v != nil && str(v) != "" {
				return str(v)
			}
		}
		return ""
	}
	for canon := range aliases {
		if v := pick(canon); v != "" {
			out[canon] = v
		}
	}
	// title, severity and time come from the alias table above — one pick() path for
	// every vendor, with the label (siem) reduced to telemetry.
	out["title"] = pick("title")
	out["severity"] = toSeverity(pick("severity"))

	src := str(getPath(a, "agent.name"))
	if src == "" {
		src = str(getPath(a, "host.name"))
	}
	if src == "" {
		src = str(getPath(a, "event.module"))
	}
	if src == "" {
		src = str(a["sourcetype"])
	}
	if src == "" {
		src = str(a["provider"])
	}
	if src == "" {
		// A generic sender names itself in a top-level string; only a string counts,
		// because Elastic's "source" is an object.
		if s, ok := a["source"].(string); ok {
			src = s
		}
	}
	if src == "" {
		src = "unknown"
	}
	out["source"] = src

	ts := pick("time")
	if ts == "" {
		ts = nowISO()
	}
	out["timestamp"] = ts
	extractSentinelEntities(a, out)
	out["siem"] = detectSIEM(a)
	return out
}

func toSeverity(sev interface{}) int {
	if sev == nil {
		return 0
	}
	switch t := sev.(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		return int(t)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return n
		}
		return sevNames[strings.ToLower(strings.TrimSpace(t))]
	}
	return 0
}

// entityArray finds an entity list in any documented shape: Sentinel's LA column
// is `Entities`, its wire payload may be lowercase `entities`, and Defender for
// Cloud nests it under `properties.entities`. A dotted alias cannot reach into an
// array element, so this walks the list instead.
func entityArray(a map[string]interface{}) []interface{} {
	for _, p := range []string{"entities", "Entities", "properties.entities", "properties.Entities"} {
		if list, ok := getPath(a, p).([]interface{}); ok && len(list) > 0 {
			return list
		}
	}
	return nil
}

func extractSentinelEntities(a map[string]interface{}, out map[string]interface{}) {
	ents := entityArray(a)
	for _, e := range ents {
		m, ok := e.(map[string]interface{})
		if !ok {
			continue
		}
		etype := strings.ToLower(str(m["type"]))
		switch etype {
		case "ip":
			if _, has := out["src_ip"]; !has && firstStr(m, "address", "Address") != "" {
				out["src_ip"] = firstStr(m, "address", "Address")
			}
		case "host":
			if _, has := out["host"]; !has && firstStr(m, "hostName", "HostName") != "" {
				out["host"] = firstStr(m, "hostName", "HostName")
			}
		case "account":
			if _, has := out["user"]; !has && str(m["name"]) != "" {
				out["user"] = str(m["name"])
			}
		}
	}
}

func firstStr(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v := str(m[k]); v != "" {
			return v
		}
	}
	return ""
}

// ------------------------------------------------------------------ actions
