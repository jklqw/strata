package rebase_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoShellCommandsInRebasePackage(t *testing.T) {
	matches, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range matches {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, pErr := parser.ParseFile(fset, f, nil, 0)
		if pErr != nil {
			t.Fatalf("parse %s: %v", f, pErr)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			imp, ok := n.(*ast.ImportSpec)
			if ok && imp.Path != nil && imp.Path.Value == `"os/exec"` {
				t.Fatalf("%s imports os/exec; rebase must run commands via Runtime Exec API only", f)
			}
			return true
		})
	}
}
