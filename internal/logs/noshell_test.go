package logs_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoShellStringsInLogs(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f) // #nosec G304 -- static package test
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		for _, forbidden := range []string{"sh -c", "bash -c", "exec.Command"} {
			if strings.Contains(src, forbidden) {
				t.Fatalf("forbidden pattern %q found in %s", forbidden, f)
			}
		}
	}
}
