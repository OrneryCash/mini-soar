package main

// Fix 4 — the Thai edit form must be a lossless projection of the YAML.
// Design §4.3. Every test runs on a t.TempDir() copy: the repo's playbooks/ is
// never written.

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// stockPlaybooks returns the playbook names copied into the test BASE.
func stockPlaybooks(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "playbooks", "*.yaml"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(files) != 10 {
		t.Fatalf("found %d stock playbooks, want 10", len(files))
	}
	names := make([]string, 0, len(files))
	for _, f := range files {
		names = append(names, strings.TrimSuffix(filepath.Base(f), ".yaml"))
	}
	return names
}

// TestFormRoundTripPreservesWhen is the golden test: GET payload -> save ->
// read back must preserve the entire when: block and source:. Compared as
// structs, not YAML bytes.
func TestFormRoundTripPreservesWhen(t *testing.T) {
	env := newTestEnv(t, nil)
	for _, name := range stockPlaybooks(t, env.dir) {
		before := readBook(name)
		if before == nil {
			t.Fatalf("%s: readBook returned nil", name)
		}
		payload := playbookFormPayload(before)
		if _, ok := payload["pattern"]; !ok {
			t.Fatalf("%s: playbookFormPayload has no pattern key — the GET payload is not a truthful projection", name)
		}
		if _, ok := payload["mitre"]; !ok {
			t.Fatalf("%s: playbookFormPayload has no mitre key", name)
		}

		res := savePlaybookForm(name, payload)
		if !resOK(res) {
			t.Fatalf("%s: save refused the untouched payload: %v", name, res["errors"])
		}
		after := readBook(name)
		if after == nil {
			t.Fatalf("%s: readBook returned nil after save", name)
		}

		want := before.When
		// Documented precedence (design §4.2 rule 2): a non-empty keyword list is
		// explicit admin intent and wins the pattern. t3-bruteforce and
		// custom-scan-abnormal carry both a keyword list and a pattern, so their
		// pattern is regenerated; every book without keywords must be byte-equal.
		if len(want.Keywords) > 0 {
			want.Pattern = buildKeywordsPattern(want.Keywords)
		}
		if !reflect.DeepEqual(after.When, want) {
			t.Errorf("%s: when: round-trip lost data\n got %#v\nwant %#v", name, after.When, want)
		}
		if after.Source != before.Source {
			t.Errorf("%s: source = %q after save, want %q", name, after.Source, before.Source)
		}
		if !reflect.DeepEqual(after.Locks, before.Locks) {
			t.Errorf("%s: locks = %#v after save, want %#v", name, after.Locks, before.Locks)
		}
		if len(after.Steps) != len(before.Steps) {
			t.Errorf("%s: %d steps after save, want %d", name, len(after.Steps), len(before.Steps))
		}
	}
}

// TestFormRefusesCatchAll: dropping the last condition is refused, not silently
// widened, and nothing on disk moves.
func TestFormRefusesCatchAll(t *testing.T) {
	env := newTestEnv(t, nil)
	path := filepath.Join(env.dir, "playbooks", "t6-bec.yaml")
	beforeBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	beforeStat, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	res := savePlaybookForm("t6-bec", map[string]interface{}{
		"keywords": []interface{}{},
		"actions":  []interface{}{"notify"},
		"enabled":  true,
		"gate":     "auto",
	})
	if resOK(res) {
		t.Fatal("savePlaybookForm accepted a payload that turns t6-bec into a catch-all")
	}
	errs := ""
	if list, ok := res["errors"].([]string); ok {
		errs = strings.Join(list, " ")
	}
	if !strings.Contains(errs, "pattern") || !strings.Contains(errs, "จับทุกเหตุการณ์") {
		t.Fatalf("refusal message = %q, want it to name pattern and the catch-all risk", errs)
	}

	afterBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("re-read: %v", err)
	}
	afterStat, err := os.Stat(path)
	if err != nil {
		t.Fatalf("re-stat: %v", err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatal("file content changed although the save was refused")
	}
	if !beforeStat.ModTime().Equal(afterStat.ModTime()) {
		t.Fatal("file mtime changed although the save was refused")
	}
}

// TestEditedPlaybookIsNotCatchAll encodes the harm, not the mechanism: after a
// round-trip through the form, no stock playbook may match an unrelated alert.
func TestEditedPlaybookIsNotCatchAll(t *testing.T) {
	env := newTestEnv(t, nil)
	names := stockPlaybooks(t, env.dir)
	for _, name := range names {
		book := readBook(name)
		res := savePlaybookForm(name, playbookFormPayload(book))
		if !resOK(res) {
			t.Fatalf("%s: save refused: %v", name, res["errors"])
		}
	}
	unrelated := map[string]interface{}{"title": "totally unrelated kernel message", "severity": 9}
	for _, name := range names {
		if matchPlaybook(readBook(name), unrelated) {
			t.Errorf("%s matches an unrelated alert after being saved through the form — it became a catch-all", name)
		}
	}
}

// TestCreateWithoutConditionStillAllowed: the refusal must not over-refuse a new
// book, where there is no condition to lose.
func TestCreateWithoutConditionStillAllowed(t *testing.T) {
	newTestEnv(t, nil)
	res := savePlaybookForm("new-unconditional", map[string]interface{}{
		"keywords": []interface{}{},
		"actions":  []interface{}{"notify"},
		"enabled":  true,
		"gate":     "auto",
	})
	if !resOK(res) {
		t.Fatalf("creating a book with no condition was refused: %v", res["errors"])
	}
	book := readBook("new-unconditional")
	if book == nil {
		t.Fatal("new-unconditional was reported saved but cannot be read")
	}
	if book.When.Pattern != "" || len(book.When.Mitre) != 0 {
		t.Fatalf("new book has a condition it never had: %#v", book.When)
	}
}
