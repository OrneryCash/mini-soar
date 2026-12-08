package app

// The ssh responder is the SIEM-independent executor. mini-SOAR opens an SSH
// connection to the endpoint and runs ONE root-owned wrapper script
// (/usr/local/sbin/minisoar-act) with an action and its arguments. There is no
// manager, no agent, and no Ansible in this path.
//
// Guardrails, by design, live on the endpoint and not here: the allowlist, the
// maximum TTL and the set of possible actions are all inside that script. This
// side only rejects what cannot be valid (a non-IP, an out-of-range duration),
// so a compromised SOAR can pick an IP and a duration and nothing else.

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	sshDefaultTimeout = 15
	sshMinTTL         = 60
	sshMaxTTL         = 86400
)

// sshHostRe is deliberately narrow: names and addresses only. No spaces, no
// shell metacharacters. It is the first of two gates; the endpoint script is
// the second.
var sshHostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

func sshPath(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(BASE, p)
}

func sshConfig() (bin, user, key string, timeout int) {
	bin = CONFIG.SSH.Binary
	if bin == "" {
		bin = "ssh"
	}
	user = CONFIG.SSH.User
	key = sshPath(CONFIG.SSH.Key)
	timeout = CONFIG.SSH.Timeout
	if timeout <= 0 {
		timeout = sshDefaultTimeout
	}
	return
}

// sshTarget resolves the alert's host to something ssh can dial. The optional
// ssh.hosts map exists because alert host names (agent names) are often not in
// DNS; without an entry the name itself is used.
func sshTarget(host string) (string, error) {
	name := strings.TrimSpace(host)
	if name == "" {
		return "", fmt.Errorf("no host in the alert — the ssh responder needs one")
	}
	if addr, ok := CONFIG.SSH.Hosts[name]; ok {
		name = strings.TrimSpace(addr)
	}
	if !sshHostRe.MatchString(name) {
		return "", fmt.Errorf("host %q is not a valid name or address", host)
	}
	return name, nil
}

// sshBlock asks the endpoint to drop ip for ttl seconds. The endpoint script
// owns the allowlist and the maximum TTL; those checks are repeated here only
// to fail before opening a connection.
func sshBlock(host, ip string, ttl int) (string, error) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return "", fmt.Errorf("block_ip: %q is not an IP address", ip)
	}
	if parsed.To4() == nil {
		return "", fmt.Errorf("block_ip: %s is IPv6 — the endpoint wrapper handles IPv4 in this version", ip)
	}
	if ttl < sshMinTTL || ttl > sshMaxTTL {
		return "", fmt.Errorf("block_ip: duration %ds outside %d..%d", ttl, sshMinTTL, sshMaxTTL)
	}
	target, err := sshTarget(host)
	if err != nil {
		return "", err
	}
	bin, user, key, timeout := sshConfig()
	if _, err := os.Stat(key); err != nil {
		return "", fmt.Errorf("ssh key %s: %w", key, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()
	args := []string{
		"-i", key,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=5",
		user + "@" + target,
		// No script path: the key on the endpoint uses a forced command that
		// prepends /usr/local/sbin/minisoar-act. Sending it here would double it.
		"block", parsed.String(), strconv.Itoa(ttl),
	}
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	msg := strings.TrimSpace(string(out))
	if err != nil {
		return "", fmt.Errorf("ssh %s: %v (%s)", target, err, msg)
	}
	return msg, nil
}

// ---------------------------------------------------------------- responder

type sshResponder struct{}

func (sshResponder) Name() string  { return "ssh" }
func (sshResponder) Label() string { return "SSH (endpoint script)" }
func (sshResponder) About() string {
	return "โหมดของจริงใช้ SSH ไปเรียกสคริปต์ minisoar-act ที่ root ครอบไว้บน endpoint" +
		" — ไม่ต้องมี SIEM, agent หรือ Ansible บนเครื่อง SOAR; allowlist และ TTL สูงสุดอยู่ในสคริปต์ที่ปลายทาง"
}
func (sshResponder) Describe(action string) (string, string) {
	switch action {
	case "block_ip":
		return "SSH (minisoar-act block)",
			"บล็อก IP ที่ตัว endpoint ด้วย nftables set ที่หมดอายุเอง — SOAR ส่งได้แค่ IP กับระยะเวลา และแตะ allowlist ฝั่งปลายทางไม่ได้"
	case "isolate_host":
		return "SSH (ยังไม่รองรับ)",
			"การตัดทั้งโฮสต์ยังต้องใช้ Wazuh Active Response (isolate-host.sh) เพราะต้องมี allowlist ของ manager/เครื่องควบคุม — เวอร์ชัน SSH นี้ทำได้เฉพาะ block_ip"
	}
	return "", ""
}
func (sshResponder) Health() (bool, string) { return sshHealth() }
func (sshResponder) Available() (bool, string) {
	return sshHealth()
}

func sshHealth() (ok bool, msg string) {
	bin, user, key, _ := sshConfig()
	if _, err := exec.LookPath(bin); err != nil {
		return false, "ไม่พบ " + bin + " — ติดตั้ง SSH client บนเครื่อง SOAR"
	}
	if user == "" {
		return false, "ssh.user ว่าง — ตั้งผู้ใช้ SSH ที่ endpoint"
	}
	if _, err := os.Stat(key); err != nil {
		return false, "อ่าน SSH key ไม่ได้: " + key
	}
	return true, "พร้อมใช้งาน — " + bin + " " + user + "@endpoint (forced command)"
}
