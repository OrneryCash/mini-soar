package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// bookActions returns the playbook's distinct actions, in order — used for the
// "การดำเนินการ" line of the notification.
func bookActions(book *Playbook) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range book.Steps {
		if !seen[s.Action] {
			seen[s.Action] = true
			out = append(out, s.Action)
		}
	}
	return out
}

func runPlaybook(book *Playbook, alert map[string]interface{}, fields map[string]interface{}, alertID int64) []map[string]interface{} {
	results := []map[string]interface{}{}
	gateDefault := book.Gate
	if gateDefault == "" {
		gateDefault = "auto"
	}
	name := book.Name
	if name == "" {
		name = "unnamed"
	}
	acts := bookActions(book)
	for _, step := range book.Steps {
		gate := gateDefault
		if step.Gate != "" {
			gate = step.Gate
		}
		switch step.Action {
		case "notify":
			results = append(results, actionNotify(fields, strParam(step.Params, "template", ""), acts, alertID, name))
		case "preserve_evidence":
			results = append(results, actionEvidence(fields, alert, alertID, name))
		case "block_ip":
			if gate == "human" {
				aid := queueApproval("block_ip", step.Params, fields, alertID, name)
				notifyApproval(fields, approvalNote("block_ip", fields), acts, alertID, name, alertID)
				results = append(results, map[string]interface{}{"status": "pending_approval", "approval_id": aid,
					"detail": "block_ip queued for approval (" + name + ")"})
			} else {
				results = append(results, actionBlockIP(fields, strParam(step.Params, "ip_field", "src_ip"),
					numParam(step.Params, "duration", 0), alertID, name))
			}
		case "isolate_host":
			if gate == "human" {
				aid := queueApproval("isolate_host", step.Params, fields, alertID, name)
				notifyApproval(fields, approvalNote("isolate_host", fields), acts, alertID, name, alertID)
				results = append(results, map[string]interface{}{"status": "pending_approval", "approval_id": aid,
					"detail": "isolate_host queued for approval (" + name + ")"})
			} else {
				results = append(results, actionIsolateHost(fields, strParam(step.Params, "host_field", "host"), alertID, name))
			}
		case "audit":
			// The step used to answer "audit row written" and write nothing. A
			// step reports the row it actually inserted, or the failure.
			detail := fmt.Sprintf("audit step: playbook %s, alert #%d", name, alertID)
			id, err := auditInsert("actions", map[string]interface{}{
				"ts": nowISO(), "alert_id": alertID, "playbook": name,
				"action": "audit", "detail": detail, "status": "ok",
			})
			if err != nil {
				results = append(results, map[string]interface{}{"status": "error",
					"detail": "audit row not written: " + err.Error()})
			} else {
				results = append(results, map[string]interface{}{"status": "ok",
					"detail": fmt.Sprintf("audit row #%d written (%s)", id, detail)})
			}
		}
	}
	return results
}

func processAlert(alert map[string]interface{}) map[string]interface{} {
	checkExpiredApprovals()
	fields := extractFields(alert)
	raw, _ := json.Marshal(alert)
	alertID, _ := auditInsert("alerts", map[string]interface{}{
		"ts": nowISO(), "source": str(fields["source"]), "title": str(fields["title"]),
		"severity": numParam(fields, "severity", 0), "siem": str(fields["siem"]),
		"raw": string(raw), "matched_playbooks": "",
	})
	matched := []string{}
	for _, book := range loadPlaybooks() {
		if !book.Enabled {
			continue
		}
		if matchPlaybook(book, fields) {
			matched = append(matched, book.Name)
			runPlaybook(book, alert, fields, alertID)
		}
	}
	if len(matched) > 0 {
		_, _ = db.Exec("UPDATE alerts SET matched_playbooks = ? WHERE id = ?", strings.Join(matched, ","), alertID)
	}
	return map[string]interface{}{"accepted": true, "alert_id": alertID, "matched_playbooks": matched}
}
