package app

// The ansible responder is the SIEM-independent containment path: mini-SOAR runs
// a small playbook against the endpoint, and the playbook calls one root-owned
// wrapper. Ansible is only the transport — the allowlist, the TTL cap and the
// verbs live in /usr/local/sbin/minisoar-act on the endpoint.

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
	ansibleDefaultTimeout = 60
	// Bounds shared by every real executor. The endpoint script enforces the
	// same range; failing here avoids opening a connection for a request that
	// cannot succeed.
	minBlockTTL = 60
	maxBlockTTL = 86400
)

// hostNameRe is deliberately narrow: an inventory host name or an address, with
// no shell metacharacters.
var hostNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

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
// ansiblePlaybookArgs builds the call for one containment playbook. The
// playbook owns what to do with the variables; here we only validate them.
func ansiblePlaybookArgs(playbookName, host string, vars map[string]string) (bin string, args []string, err error) {
	bin, inventory, playbookDir := ansiblePaths()
	playbook := filepath.Join(playbookDir, playbookName)
	if _, err := os.Stat(playbook); err != nil {
		return "", nil, fmt.Errorf("playbook %s: %w", playbook, err)
	}
	if _, err := os.Stat(inventory); err != nil {
		return "", nil, fmt.Errorf("inventory %s: %w", inventory, err)
	}
	args = []string{"-i", inventory, playbook, "--limit", host}
	for k, v := range vars {
		args = append(args, "-e", k+"="+v)
	}
	return bin, args, nil
}

func ansibleBlockArgs(host, ip string, ttl int) (bin string, args []string, err error) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return "", nil, fmt.Errorf("block_ip: %q is not an IP address", ip)
	}
	if parsed.To4() == nil {
		return "", nil, fmt.Errorf("block_ip: %s is IPv6 — the endpoint wrapper handles IPv4 in this version", ip)
	}
	if ttl < minBlockTTL || ttl > maxBlockTTL {
		return "", nil, fmt.Errorf("block_ip: duration %ds outside %d..%d", ttl, minBlockTTL, maxBlockTTL)
	}
	name := strings.TrimSpace(host)
	if !hostNameRe.MatchString(name) {
		return "", nil, fmt.Errorf("host %q is not a valid inventory name", host)
	}

	return ansiblePlaybookArgs("block.yml", name, map[string]string{
		"ip":       parsed.String(),
		"duration": strconv.Itoa(ttl),
	})
}

func ansibleIsolate(host string, ttl int) (string, error) {
	if ttl < minBlockTTL || ttl > maxBlockTTL {
		return "", fmt.Errorf("isolate_host: duration %ds outside %d..%d", ttl, minBlockTTL, maxBlockTTL)
	}
	name := strings.TrimSpace(host)
	if !hostNameRe.MatchString(name) {
		return "", fmt.Errorf("host %q is not a valid inventory name", host)
	}
	bin, args, err := ansiblePlaybookArgs("isolate.yml", name, map[string]string{
		"duration": strconv.Itoa(ttl),
	})
	if err != nil {
		return "", err
	}
	return runAnsiblePlaybook(bin, args, name)
}

func runAnsiblePlaybook(bin string, args []string, host string) (string, error) {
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
	return lastLines(msg, 1), nil
}

func ansibleBlock(host, ip string, ttl int) (string, error) {
	bin, args, err := ansibleBlockArgs(host, ip, ttl)
	if err != nil {
		return "", err
	}
	// The playbook itself asserts the address is in the endpoint set, so a zero
	// exit is "the block happened and was read back", not merely "queued".
	return runAnsiblePlaybook(bin, args, host)
}
