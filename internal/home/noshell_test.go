package home

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoShellCommandsInInternalPackages guarantees non-test files in internal/home
// never invoke shell interpreters (`sh -c`, `bash -c`).
func TestNoShellCommandsInInternalPackages(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, parseErr := parser.ParseFile(fset, filepath.Clean(name), nil, 0)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", name, parseErr)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			val := strings.Trim(lit.Value, "`\"")
			if strings.Contains(val, "sh -c") || strings.Contains(val, "bash -c") {
				t.Errorf("%s:%d contains forbidden shell invocation string %q", name, fset.Position(lit.Pos()).Line, val)
			}
			return true
		})
	}
}
