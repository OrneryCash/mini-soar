package main

// Fix 2 — structural guard against the stored-XSS sink. Design §2.3, with the
// rule the codebase can actually hold: no innerHTML assignment may contain a
// bare ${...}; the ${esc(...)} form (line.html) is allowed because it escapes.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// innerHTMLAssignment captures one assignment up to its terminating semicolon.
// None of the templates puts a semicolon inside the assigned expression.
var innerHTMLAssignment = regexp.MustCompile(`(?s)innerHTML\s*=\s*(.*?);`)

func TestTemplatesDoNotInterpolateIntoInnerHTML(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("templates", "*.html"))
	if err != nil || len(files) < 5 {
		t.Fatalf("glob templates: %v (%d files)", err, len(files))
	}
	bad := 0
	assignments := 0
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for _, m := range innerHTMLAssignment.FindAllStringSubmatch(string(src), -1) {
			assignments++
			stmt := m[1]
			for i := 0; ; {
				j := strings.Index(stmt[i:], "${")
				if j < 0 {
					break
				}
				at := i + j + 2
				if !strings.HasPrefix(stmt[at:], "esc(") {
					bad++
					t.Errorf("%s: innerHTML interpolates ${...} without esc(): %s",
						path, summarise(stmt, i+j))
				}
				i = at
			}
		}
	}
	// Guard the guard: if the pattern stops matching, this test would pass while
	// checking nothing.
	if assignments < 5 {
		t.Fatalf("only %d innerHTML assignment(s) found — the guard is not looking at the templates", assignments)
	}
	// The two ruled sinks are rebuilt with DOM nodes; no innerHTML may creep back.
	for _, path := range []string{"templates/dashboard.html", "templates/approvals.html"} {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if strings.Contains(string(src), "innerHTML") {
			t.Errorf("%s still uses innerHTML; these rows must be built with DOM nodes", path)
		}
	}
	if bad > 0 {
		t.Fatalf("%d unescaped innerHTML interpolation(s)", bad)
	}
}

func summarise(stmt string, at int) string {
	start := at - 20
	if start < 0 {
		start = 0
	}
	end := at + 60
	if end > len(stmt) {
		end = len(stmt)
	}
	return strings.ReplaceAll(stmt[start:end], "\n", " ")
}
