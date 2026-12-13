package overlay_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestNoShellCommandsInInternalPackages(t *testing.T) {
	t.Parallel()

	internalRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	var violations []string

	err = filepath.WalkDir(internalRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}

		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		src := string(raw)
		rel, _ := filepath.Rel(internalRoot, path)
		rel = filepath.ToSlash(rel)

		// Rule 1: forbid "sh -c" / "bash -c" literally anywhere in non-test internal/.
		if strings.Contains(src, "sh -c") || strings.Contains(src, "bash -c") {
			violations = append(violations, rel+": contains literal shell command invocation (sh -c / bash -c)")
		}

		// Rule 2: via Go AST, inspect string arguments to exec.Command / exec.CommandContext / runner calls
		// outside imagebuild recipe customization steps.
		if strings.HasPrefix(rel, "imagebuild/") {
			return nil
		}

		f, parseErr := parser.ParseFile(fset, path, raw, 0)
		if parseErr != nil {
			return parseErr
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var lits []string
			for _, arg := range call.Args {
				if bl, ok := arg.(*ast.BasicLit); ok && bl.Kind == token.STRING {
					if v, uErr := strconv.Unquote(bl.Value); uErr == nil {
						lits = append(lits, v)
					}
				}
			}
			if hasShellWithFlagC(lits) {
				pos := fset.Position(call.Pos())
				violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": invokes shell with -c argument vector")
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(violations) > 0 {
		t.Fatalf("prohibited shell execution found in internal/:\n%s", strings.Join(violations, "\n"))
	}
}

func hasShellWithFlagC(args []string) bool {
	hasShell := false
	hasFlagC := false
	for _, a := range args {
		switch a {
		case "sh", "bash", "/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash":
			hasShell = true
		case "-c", "-lc", "-ec", "-euxc":
			hasFlagC = true
		}
	}
	return hasShell && hasFlagC
}
