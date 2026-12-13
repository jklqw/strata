package quota

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoShellStringsInQuota(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		for _, bad := range []string{"/bin/sh", "sh -c", "bash -c", "exec.Command"} {
			if strings.Contains(src, bad) {
				t.Fatalf("forbidden pattern %q found in %s", bad, name)
			}
		}
	}
}
