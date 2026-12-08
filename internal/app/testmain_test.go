package app

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMain anchors the suite at the repository root. The tests read the real
// templates/, static/, playbooks/ and config.yaml that sit next to go.mod —
// exactly the files the binary loads at run time — so the working directory
// has to be the root, not this package. Without this, every relative fixture
// path misses once the sources live in internal/app.
func TestMain(m *testing.M) {
	wd, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	if err := os.Chdir(filepath.Join(wd, "..", "..")); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}
