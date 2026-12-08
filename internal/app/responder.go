package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// responder describes the thing that performs a REAL action. It is deliberately
// about description and availability only: the executor (how a command actually
// reaches an endpoint) belongs to design-ansible-responder.md and is a later stage.
//
// Every string here is user-facing Thai, because the settings page renders it.
type responder interface {
	Name() string                                    // machine value: simulated | wazuh | ansible
	Label() string                                   // heading on the settings page
	About() string                                   // one paragraph: what real mode does
	Describe(action string) (backend, detail string) // the table row for block_ip / isolate_host
	Health() (ok bool, msg string)                   // status tag; may probe the network
	Available() (bool, string)                       // cheap gate used before a real action runs
}

// activeResponder is chosen once at startup by selectResponder. It defaults to
// simulated so a process that never ran main (unit tests, tools) cannot touch a real
// network by accident.
var activeResponder responder = simulatedResponder{}

func responderFor(name string) responder {
	switch name {
	case "wazuh":
		return wazuhResponder{}
	case "ansible":
		return ansibleResponder{}
	case "ssh":
		return sshResponder{}
	default:
		return simulatedResponder{}
	}
}

// responderName is what the audit row records.
func responderName() string { return activeResponder.Name() }

// responderAvailable is the cheap gate a real action consults before running.
func responderAvailable() bool {
	ok, _ := activeResponder.Available()
	return ok
}

// ---------------------------------------------------------------- simulated

type simulatedResponder struct{}

func (simulatedResponder) Name() string { return "simulated" }
func (simulatedResponder) Label() string {
	return "จำลอง (ยังไม่ได้ตั้งค่าผู้ตอบสนอง)"
}
func (simulatedResponder) About() string {
	return "ยังไม่ได้ตั้งค่าผู้ตอบสนอง — โหมดของจริงจะไม่ทำงานจนกว่าจะตั้งค่า responder"
}
func (simulatedResponder) Describe(action string) (string, string) {
	return "จำลอง", "บันทึกว่าจะทำอะไร แต่ไม่แตะระบบจริง"
}
func (simulatedResponder) Health() (bool, string) {
	return true, "โหมดจำลองเท่านั้น — ไม่ได้เลือกผู้ตอบสนอง"
}
func (simulatedResponder) Available() (bool, string) { return true, "" }

// ---------------------------------------------------------------- wazuh

type wazuhResponder struct{}

func (wazuhResponder) Name() string  { return "wazuh" }
func (wazuhResponder) Label() string { return "Wazuh Active Response" }
func (wazuhResponder) About() string {
	return "โหมดของจริงใช้ Wazuh Active Response: SOAR สั่งผ่าน API ของ manager แล้วให้ agent ทำงานที่ปลายทางเอง" +
		" — SOAR ไม่มีรหัสของโฮสต์ และแก้ allowlist/TTL ในสคริปต์ที่ endpoint ไม่ได้"
}
func (wazuhResponder) Describe(action string) (string, string) {
	switch action {
	case "isolate_host":
		return "Wazuh Active Response (isolate-host.sh)",
			"ตัดการเชื่อมต่อทั้งหมดของโฮสต์ ยกเว้น Wazuh manager และเครื่องควบคุม — สคริปต์มี allowlist และ TTL ยกเลิกเองอัตโนมัติ"
	case "block_ip":
		return "Wazuh Active Response (firewall-drop)",
			"สั่งให้ endpoint ใส่ iptables DROP ที่ IP ต้นทาง ผ่าน Wazuh API — บล็อกที่ปลายทาง ไม่ใช่ที่ตัว SOAR"
	}
	return "", ""
}
func (wazuhResponder) Health() (bool, string) { return wazuhHealth() }
func (wazuhResponder) Available() (bool, string) {
	if !wazuh.configured() {
		return false, "ยังไม่ได้ตั้งค่า Wazuh API (config.local.yaml)"
	}
	return true, ""
}

// ---------------------------------------------------------------- ansible

type ansibleResponder struct{}

func (ansibleResponder) Name() string  { return "ansible" }
func (ansibleResponder) Label() string { return "Ansible (SSH)" }
func (ansibleResponder) About() string {
	return "โหมดของจริงใช้ Ansible: SOAR สั่ง ansible-playbook ไปยังโฮสต์เป้าหมายผ่าน SSH แล้วเรียกสคริปต์ที่ root ครอบไว้" +
		" — allowlist และ TTL อยู่ที่ปลายทาง SOAR ส่งได้เฉพาะ IP/โฮสต์/ระยะเวลา"
}
func (ansibleResponder) Describe(action string) (string, string) {
	switch action {
	case "isolate_host":
		return "Ansible (minisoar-isolate)",
			"ตัดการเชื่อมต่อของโฮสต์ผ่าน minisoar-isolate ซึ่งติดตั้ง timer และตรวจว่าติดตั้งสำเร็จจริงก่อนใส่กฎ — ถ้าติดตั้ง timer ไม่ได้ จะไม่แยกโฮสต์"
	case "block_ip":
		return "Ansible (minisoar-block)",
			"บล็อกที่ตัวโฮสต์เป้าหมายด้วยสคริปต์ที่ root ครอบไว้ (iptables/ipset + timer ปลดเอง) ผ่าน ansible-playbook — SOAR ตรวจ IP/ระยะเวลาก่อนส่ง และ allowlist/TTL สูงสุดอยู่ที่ปลายทาง"
	}
	return "", ""
}

// ansiblePaths resolves the three files health needs, defaulting to the documented
// locations so an operator who only writes `responder: ansible` gets a useful error.
func ansiblePaths() (bin, inventory, playbookDir string) {
	bin = CONFIG.Ansible.Binary
	if bin == "" {
		bin = "ansible-playbook"
	}
	inventory = CONFIG.Ansible.Inventory
	if inventory == "" {
		inventory = filepath.Join("ansi", "inventory", "hosts.yml")
	}
	playbookDir = CONFIG.Ansible.PlaybookDir
	if playbookDir == "" {
		playbookDir = filepath.Join("ansi", "playbooks")
	}
	if !filepath.IsAbs(inventory) {
		inventory = filepath.Join(BASE, inventory)
	}
	if !filepath.IsAbs(playbookDir) {
		playbookDir = filepath.Join(BASE, playbookDir)
	}
	return bin, inventory, playbookDir
}

func (ansibleResponder) Health() (bool, string) {
	bin, inventory, playbookDir := ansiblePaths()
	if _, err := exec.LookPath(bin); err != nil {
		return false, "ไม่พบ " + bin + " — ติดตั้ง ansible-core บนเครื่อง SOAR ก่อน"
	}
	if st, err := os.Stat(inventory); err != nil || st.IsDir() {
		return false, "อ่าน inventory ไม่ได้: " + inventory
	}
	if st, err := os.Stat(playbookDir); err != nil || !st.IsDir() {
		return false, "ไม่พบโฟลเดอร์ playbook: " + playbookDir
	}
	return true, "พร้อมใช้งาน — " + strings.TrimSpace(bin) + " และ inventory อ่านได้"
}

func (a ansibleResponder) Available() (bool, string) { return a.Health() }
