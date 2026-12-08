package app

// The ansible responder is the same containment path as the ssh responder, with
// Ansible as the transport: SOAR runs a small playbook against the endpoint, and
// the playbook calls the same root-owned wrapper. Ansible does not replace the
// guardrails — the allowlist, the TTL cap and the verbs still live in
// /usr/local/sbin/minisoar-act on the endpoint.

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const ansibleDefaultTimeout = 60

// lastLines keeps the tail of a playbook run for the audit row; the full output
// is not useful there and can be long.
func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.TrimSpace(strings.Join(lines, " | "))
}

// ansibleBlockArgs validates the request and builds the exact command. Kept
// separate from the execution so the shape can be asserted without a process.
func ansibleBlockArgs(host, ip string, ttl int) (bin string, args []string, err error) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return "", nil, fmt.Errorf("block_ip: %q is not an IP address", ip)
	}
	if parsed.To4() == nil {
		return "", nil, fmt.Errorf("block_ip: %s is IPv6 — the endpoint wrapper handles IPv4 in this version", ip)
	}
	if ttl < sshMinTTL || ttl > sshMaxTTL {
		return "", nil, fmt.Errorf("block_ip: duration %ds outside %d..%d", ttl, sshMinTTL, sshMaxTTL)
	}
	name := strings.TrimSpace(host)
	if !sshHostRe.MatchString(name) {
		return "", nil, fmt.Errorf("host %q is not a valid inventory name", host)
	}

	bin, inventory, playbookDir := ansiblePaths()
	playbook := filepath.Join(playbookDir, "block.yml")
	if _, err := os.Stat(playbook); err != nil {
		return "", nil, fmt.Errorf("playbook %s: %w", playbook, err)
	}
	if _, err := os.Stat(inventory); err != nil {
		return "", nil, fmt.Errorf("inventory %s: %w", inventory, err)
	}
	args = []string{
		"-i", inventory,
		playbook,
		"--limit", name,
		"-e", "ip=" + parsed.String(),
		"-e", "duration=" + strconv.Itoa(ttl),
	}
	return bin, args, nil
}

func ansibleBlock(host, ip string, ttl int) (string, error) {
	bin, args, err := ansibleBlockArgs(host, ip, ttl)
	if err != nil {
		return "", err
	}
	timeout := CONFIG.Ansible.TimeoutSecs
	if timeout <= 0 {
		timeout = ansibleDefaultTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	msg := strings.TrimSpace(string(out))
	if err != nil {
		return "", fmt.Errorf("ansible-playbook %s: %v (%s)", host, err, lastLines(msg, 3))
	}
	// The playbook itself asserts the address is in the endpoint set, so a zero
	// exit is "the block happened and was read back", not merely "queued".
	return lastLines(msg, 1), nil
}
