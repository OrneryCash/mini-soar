package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSSH writes an executable that prints its arguments, so the test can see
// exactly what would have been sent to the endpoint.
func fakeSSH(t *testing.T) (bin, key string) {
	t.Helper()
	dir := t.TempDir()
	bin = filepath.Join(dir, "ssh")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o755); err != nil {
		t.Fatalf("write fake ssh: %v", err)
	}
	key = filepath.Join(dir, "id_test")
	if err := os.WriteFile(key, []byte("not-a-real-key"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return bin, key
}

func withSSHConfig(t *testing.T, cfg SSHConfig) {
	t.Helper()
	old := CONFIG.SSH
	CONFIG.SSH = cfg
	t.Cleanup(func() { CONFIG.SSH = old })
}

func TestSSHBlockSendsValidatedArguments(t *testing.T) {
	bin, key := fakeSSH(t)
	withSSHConfig(t, SSHConfig{
		Binary: bin,
		User:   "minisoar",
		Key:    key,
		Hosts:  map[string]string{"end-host1": "10.10.221.22"},
	})

	out, err := sshBlock("end-host1", "203.0.113.9", 600)
	if err != nil {
		t.Fatalf("sshBlock: %v", err)
	}
	for _, want := range []string{"minisoar@10.10.221.22", "block", "203.0.113.9", "600"} {
		if !strings.Contains(out, want) {
			t.Fatalf("command missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "sh -c") {
		t.Fatalf("command must not go through a remote shell:\n%s", out)
	}
}

func TestSSHBlockRejectsShellMetacharacters(t *testing.T) {
	bin, key := fakeSSH(t)
	withSSHConfig(t, SSHConfig{Binary: bin, User: "minisoar", Key: key})

	for _, ip := range []string{"1.2.3.4; id", "1.2.3.4 && reboot", "$(id)", "not-an-ip"} {
		if _, err := sshBlock("end-host1", ip, 600); err == nil {
			t.Fatalf("ip %q was accepted", ip)
		}
	}
}

func TestSSHBlockRejectsIPv6AndBadTTL(t *testing.T) {
	bin, key := fakeSSH(t)
	withSSHConfig(t, SSHConfig{Binary: bin, User: "minisoar", Key: key})

	if _, err := sshBlock("end-host1", "2001:db8::1", 600); err == nil {
		t.Fatal("IPv6 was accepted")
	}
	for _, ttl := range []int{0, 59, 86401} {
		if _, err := sshBlock("end-host1", "203.0.113.9", ttl); err == nil {
			t.Fatalf("ttl %d was accepted", ttl)
		}
	}
}

func TestSSHBlockRejectsBadHost(t *testing.T) {
	bin, key := fakeSSH(t)
	withSSHConfig(t, SSHConfig{Binary: bin, User: "minisoar", Key: key})

	for _, host := range []string{"", "bad host", "-oProxyCommand=id"} {
		if _, err := sshBlock(host, "203.0.113.9", 600); err == nil {
			t.Fatalf("host %q was accepted", host)
		}
	}
}

func TestSSHRequiresKeyAndUser(t *testing.T) {
	if _, _, err := responderChoice(&Config{Responder: "ssh"}); err == nil {
		t.Fatal("responder ssh without user/key was accepted")
	}
	name, source, err := responderChoice(&Config{
		Responder: "ssh",
		SSH:       SSHConfig{User: "minisoar", Key: "/tmp/k"},
	})
	if err != nil {
		t.Fatalf("responderChoice: %v", err)
	}
	if name != "ssh" || source != "explicit" {
		t.Fatalf("got %q/%q", name, source)
	}
	if responderFor("ssh").Name() != "ssh" {
		t.Fatal("responderFor(ssh) did not return the ssh responder")
	}
}

// TestSSHBlockLive is opt-in: it runs the real command against a real endpoint
// and leaves a real nftables element that expires by itself. Skipped unless the
// lab variables are set, so `go test ./...` stays hermetic.
func TestSSHBlockLive(t *testing.T) {
	if os.Getenv("MINISOAR_SSH_LIVE") != "1" {
		t.Skip("set MINISOAR_SSH_LIVE=1 (and MINISOAR_SSH_USER/KEY/HOST) to run")
	}
	withSSHConfig(t, SSHConfig{
		User:  os.Getenv("MINISOAR_SSH_USER"),
		Key:   os.Getenv("MINISOAR_SSH_KEY"),
		Hosts: map[string]string{"end-host1": os.Getenv("MINISOAR_SSH_HOST")},
	})
	out, err := sshBlock("end-host1", "203.0.113.12", 60)
	if err != nil {
		t.Fatalf("live sshBlock: %v", err)
	}
	if !strings.Contains(out, "blocked 203.0.113.12") {
		t.Fatalf("unexpected endpoint output: %q", out)
	}
	t.Logf("endpoint said: %s", out)
}
