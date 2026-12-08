package app

// Invariants for the LINE message envelope (review-security-fixes.md §7):
// every alert-data field the renderer interpolates must consult
// allowedForDisclosure for that field, and the rendered output must agree with
// the policy table at every level.

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// nonDataEnvelopeFields are the explicit exceptions: title is the message
// subject (the alert's headline, shown at every level by policy) and time comes
// from the clock, not from alert data. Severity is read through a type switch
// and rendered as one of four fixed labels, never as raw alert text.
var nonDataEnvelopeFields = map[string]bool{"title": true, "time": true}

var (
	fieldReadRe   = regexp.MustCompile(`str\(fields\["([a-z0-9_]+)"\]\)`)
	gateCallRe    = regexp.MustCompile(`allowedForDisclosure\(\s*level\s*,\s*"([a-z0-9_]+)"\s*\)`)
	renderFuncTag = "func renderLineMessage("
)

// renderLineMessageBody returns the function's lines and the brace depth at the
// start of each line, so a gate block can be matched to the lines it guards.
func renderLineMessageBody(t *testing.T) ([]string, []int, int) {
	t.Helper()
	// This test parses the implementation source, so anchor the read at this
	// package's directory rather than the process working directory (TestMain
	// moves that to the repository root for the fixture files).
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	src, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "line.go"))
	if err != nil {
		t.Fatalf("read line.go: %v", err)
	}
	start := strings.Index(string(src), renderFuncTag)
	if start < 0 {
		t.Fatalf("line.go: %s not found", renderFuncTag)
	}
	// Skip the parameter list first: map[string]interface{} contains braces.
	paren := strings.Index(string(src[start:]), "(")
	if paren < 0 {
		t.Fatal("line.go: renderLineMessage has no parameter list")
	}
	openParen := start + paren
	pdepth, bodyStart := 0, -1
scanParams:
	for i := openParen; i < len(src); i++ {
		switch src[i] {
		case '(':
			pdepth++
		case ')':
			pdepth--
			if pdepth == 0 {
				rel := strings.Index(string(src[i:]), "{")
				if rel < 0 {
					t.Fatal("line.go: renderLineMessage has no body")
				}
				bodyStart = i + rel
				break scanParams
			}
		}
	}
	if bodyStart < 0 {
		t.Fatal("line.go: unbalanced renderLineMessage parameters")
	}
	depth, end := 0, -1
scanBody:
	for i := bodyStart; i < len(src); i++ {
		switch src[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				end = i
				break scanBody
			}
		}
	}
	if end < 0 {
		t.Fatal("line.go: unbalanced renderLineMessage body")
	}
	lines := strings.Split(string(src[start:end]), "\n")
	baseLine := 1 + strings.Count(string(src[:start]), "\n")
	depths := make([]int, len(lines))
	d := 0
	for i, ln := range lines {
		depths[i] = d
		d += strings.Count(ln, "{") - strings.Count(ln, "}")
	}
	return lines, depths, baseLine
}

// TestEnvelopeFieldsAreGateConsulted is the structural half: a field read that
// is not on the non-data allowlist must sit inside an
// `if allowedForDisclosure(level, "<same field>")` block. Before this fix the
// envelope printed fields["host"] with no gate call at all.
func TestEnvelopeFieldsAreGateConsulted(t *testing.T) {
	lines, depths, baseLine := renderLineMessageBody(t)

	type gateBlock struct {
		field              string
		openLine, closeEnd int
	}
	var blocks []gateBlock
	for i, ln := range lines {
		m := gateCallRe.FindStringSubmatch(ln)
		if m == nil || !strings.Contains(ln, "{") {
			continue
		}
		bodyDepth := depths[i] + 1
		closeEnd := len(lines)
		for j := i + 1; j < len(lines); j++ {
			if depths[j] < bodyDepth {
				closeEnd = j
				break
			}
		}
		blocks = append(blocks, gateBlock{field: m[1], openLine: i, closeEnd: closeEnd})
	}

	reads := 0
	for i, ln := range lines {
		for _, m := range fieldReadRe.FindAllStringSubmatch(ln, -1) {
			field := m[1]
			reads++
			if nonDataEnvelopeFields[field] {
				continue
			}
			gated := false
			for _, b := range blocks {
				if b.field == field && i >= b.openLine && i < b.closeEnd {
					gated = true
					break
				}
			}
			if !gated {
				t.Errorf("line.go:%d renderLineMessage interpolates fields[%q] without consulting allowedForDisclosure(level, %q): %s",
					baseLine+i, field, field, strings.TrimSpace(ln))
			}
		}
	}
	if reads < 3 {
		t.Fatalf("found only %d str(fields[...]) read(s) in renderLineMessage — the parser is not looking at the renderer", reads)
	}
}

// TestEnvelopeAgreesWithDisclosurePolicy is the behavioural half: if the policy
// table changes, the rendered message must move with it. A field the gate
// allows appears verbatim; a field it forbids does not.
func TestEnvelopeAgreesWithDisclosurePolicy(t *testing.T) {
	fields := map[string]interface{}{
		"title": "policy check", "severity": 9,
		"host": "HIS-SERVER-01", "src_ip": "203.0.113.44", "user": "nurse01",
	}
	probes := []struct{ field, needle string }{
		{"host", "โฮสต์: HIS-SERVER-01"},
		{"src_ip", "ไอพีต้นทาง: 203.0.113.44"},
		{"user", "ผู้ใช้: nurse01"},
	}
	for _, level := range []string{"minimal", "standard", "full"} {
		msg := renderLineMessage(fields, nil, nil, 1, 0, level)
		for _, p := range probes {
			rendered := strings.Contains(msg, p.needle)
			allowed := allowedForDisclosure(level, p.field)
			if rendered != allowed {
				t.Errorf("level=%s field=%s: rendered=%v but allowedForDisclosure=%v\nmessage: %q",
					level, p.field, rendered, allowed, msg)
			}
		}
	}
}
