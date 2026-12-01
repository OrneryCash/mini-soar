package main

// Fix 3 — a playbook name is a file name, never a path. Design §3.3.

import (
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func resOK(res map[string]interface{}) bool {
	ok, _ := res["ok"].(bool)
	return ok
}

// TestPlaybookNameCannotEscape is deliberately self-contained (no auth, no
// routes) so it can also run against the pre-fix tree: BASE is a t.TempDir()
// and only savePlaybookForm/deletePlaybook/revertPlaybook are exercised.
func TestPlaybookNameCannotEscape(t *testing.T) {
	dir := t.TempDir()
	oldBase, oldConfig := BASE, CONFIG
	t.Cleanup(func() { BASE, CONFIG = oldBase, oldConfig })
	BASE = dir
	CONFIG = Config{}
	CONFIG.PlaybooksDir = "playbooks"
	if err := os.MkdirAll(filepath.Join(dir, "playbooks"), 0o755); err != nil {
		t.Fatalf("mkdir playbooks: %v", err)
	}
	testDB(t)

	payload := map[string]interface{}{"actions": []interface{}{"notify"}}
	for _, name := range []string{"../x", "..%2Fx", "/tmp/x", "a/../../b", "", "UPPER", "a b"} {
		res := savePlaybookForm(name, payload)
		if resOK(res) {
			t.Errorf("savePlaybookForm(%q) = ok, want refused", name)
			continue
		}
		errs, _ := res["errors"].([]string)
		if len(errs) == 0 || !strings.Contains(strings.Join(errs, " "), "ชื่อเพลย์บุ๊ก") {
			t.Errorf("savePlaybookForm(%q) errors = %v, want the Thai name error", name, res["errors"])
		}
	}

	for _, name := range []string{"../x", "a/../../b"} {
		if res := deletePlaybook(name); resOK(res) {
			t.Errorf("deletePlaybook(%q) = ok, want refused", name)
		}
		if res := revertPlaybook(name); resOK(res) {
			t.Errorf("revertPlaybook(%q) = ok, want refused", name)
		}
		if book := readBook(name); book != nil {
			t.Errorf("readBook(%q) returned a book for an invalid name", name)
		}
	}

	// A valid name must still save — the guard must not break the feature.
	res := savePlaybookForm("my-book", map[string]interface{}{
		"actions":  []interface{}{"notify"},
		"keywords": []interface{}{"ssh"},
	})
	if !resOK(res) {
		t.Fatalf("savePlaybookForm(\"my-book\") refused: %v", res["errors"])
	}
	if readBook("my-book") == nil {
		t.Fatal("my-book was reported saved but cannot be read back")
	}

	// And nothing may exist outside playbooks/.
	root := filepath.Join(dir, "playbooks")
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".yaml") {
			return nil
		}
		if filepath.Dir(path) != root {
			t.Errorf("YAML written outside playbooks/: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
}

// TestCreateRejectsTraversalOverHTTP covers the HTTP surface through routes(),
// including the %2F vector that decodes to a slash after the mux matches the
// path segment.
func TestCreateRejectsTraversalOverHTTP(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie := login(t, env.handler)
	jsonHdr := map[string]string{"Content-Type": "application/json"}

	rr := do(env.handler, http.MethodPost, "/api/playbooks",
		`{"name":"../escaped","actions":["notify"]}`, cookie, jsonHdr)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/playbooks name=../escaped = %d, want 400 (body %q)", rr.Code, rr.Body.String())
	}

	rr = do(env.handler, http.MethodPut, "/api/playbooks/..%2Fput-escape",
		`{"actions":["notify"]}`, cookie, jsonHdr)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT /api/playbooks/..%%2Fput-escape = %d, want 400 (body %q)", rr.Code, rr.Body.String())
	}

	// The same route must still create a valid book.
	rr = do(env.handler, http.MethodPost, "/api/playbooks",
		`{"name":"http-book","actions":["notify"]}`, cookie, jsonHdr)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/playbooks name=http-book = %d, want 200 (body %q)", rr.Code, rr.Body.String())
	}

	err := filepath.WalkDir(env.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".yaml") {
			return nil
		}
		if filepath.Dir(path) != filepath.Join(env.dir, "playbooks") {
			t.Errorf("YAML written outside playbooks/: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
}
