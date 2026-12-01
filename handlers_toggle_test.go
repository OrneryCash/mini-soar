package main

// Fix 5 — the enable/disable toggle must report the write it actually
// performed. Design §5.

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestToggleReportsWriteFailure(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie := login(t, env.handler)

	dir := filepath.Join(env.dir, "playbooks")
	path := filepath.Join(dir, "t4-malware.yaml")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	beforeBook := readBook("t4-malware")
	if beforeBook == nil {
		t.Fatal("t4-malware not readable")
	}

	// Make the playbooks directory read-only for this process: writeBook cannot
	// create its .tmp file, so the toggle has nothing to report as success.
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	rr := do(env.handler, http.MethodPost, "/api/playbooks/t4-malware/toggle",
		`{"enabled":false}`, cookie, map[string]string{"Content-Type": "application/json"})
	if rr.Code >= 200 && rr.Code < 300 {
		t.Fatalf("toggle answered %d %q while the file could not be written", rr.Code, rr.Body.String())
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("re-read: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("t4-malware.yaml changed even though the write failed")
	}
	if book := readBook("t4-malware"); book == nil || book.Enabled != beforeBook.Enabled {
		t.Fatal("the on-disk enabled state changed")
	}
}
