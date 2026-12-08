package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withBase(t *testing.T, dir string) {
	t.Helper()
	old := BASE
	BASE = dir
	t.Cleanup(func() { BASE = old })
}

// A parse error in the security-relevant overlay used to be skipped silently,
// which started the process on defaults: empty auth.users, no webhook secret,
// responder simulated. It must refuse instead.
func TestMalformedLocalConfigRefusesToLoad(t *testing.T) {
	withBase(t, t.TempDir())
	bad := []byte("auth:\n  users:\n    admin: a\nauth:\n  users:\n    admin: b\n")
	if err := os.WriteFile(filepath.Join(BASE, "config.local.yaml"), bad, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadConfig()
	if err == nil {
		t.Fatal("a malformed config.local.yaml was accepted (fail-open)")
	}
	if !strings.Contains(err.Error(), "config.local.yaml") {
		t.Fatalf("error should name the file it refused: %v", err)
	}
}

func TestValidLocalConfigLoads(t *testing.T) {
	withBase(t, t.TempDir())
	good := []byte("auth:\n  users:\n    admin: \"pbkdf2$sha256$1$x$y\"\nwebhook_secret: s3cret\n")
	if err := os.WriteFile(filepath.Join(BASE, "config.local.yaml"), good, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if c.WebhookSecret != "s3cret" {
		t.Fatalf("webhook_secret = %q", c.WebhookSecret)
	}
	if _, ok := c.Auth.Users["admin"]; !ok {
		t.Fatalf("auth.users missing admin: %+v", c.Auth.Users)
	}
}
