package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/pb33f/libopenapi"
	"github.com/pb33f/libopenapi/datamodel"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/config"
)

func TestDaemonRoutesMatchOpenAPIContract(t *testing.T) {
	openAPIRoutes := loadOpenAPIRoutes(t, filepath.Join("..", "..", "api", "openapi.yaml"))
	daemonRoutes := discoverProductionDaemonRoutes(t, filepath.Join("..", ".."))

	// Build a real daemon ServeMux via registerDaemonRoutes and check every OpenAPI route dispatches cleanly.
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Listen.Unix = filepath.Join(t.TempDir(), "strata.sock")
	cfg.Listen.UnixGroup = ""

	srv, err := api.NewServer(api.ServerOptions{
		Config: cfg,
	})
	if err != nil {
		t.Fatalf("api.NewServer: %v", err)
	}
	registerDaemonRoutes(srv, routeDeps{Config: cfg})
	mux := srv.Mux()

	missingInOpenAPI, missingInDaemon := compareRouteSets(openAPIRoutes, daemonRoutes)
	if len(missingInOpenAPI) > 0 {
		t.Errorf("routes registered in daemon but missing from api/openapi.yaml:\n  %s", strings.Join(missingInOpenAPI, "\n  "))
	}
	if len(missingInDaemon) > 0 {
		t.Errorf("routes declared in api/openapi.yaml but not registered by daemon:\n  %s", strings.Join(missingInDaemon, "\n  "))
	}

	for k := range openAPIRoutes {
		method, path, _ := strings.Cut(k, " ")
		samplePath := materializeSamplePath(path)
		req := httptest.NewRequestWithContext(t.Context(), method, "http://localhost"+samplePath, nil)
		_, pattern := mux.Handler(req)
		if pattern == "" {
			t.Errorf("OpenAPI route %s (%s) matched empty pattern on real daemon ServeMux", k, samplePath)
		} else if strings.HasSuffix(pattern, "/") {
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code == http.StatusNotFound {
				t.Errorf("OpenAPI colon action %s returned 404 on daemon ServeMux (body=%s)", k, rec.Body.String())
			}
		}
	}

	// Negative self-test: verify synthetic drift in either direction is detected.
	t.Run("detects_drift_in_both_directions", func(t *testing.T) {
		extraDaemon := map[string]bool{"GET /v1/undocumented": true}
		extraSpec := map[string]bool{"GET /v1/unimplemented": true}
		mOpen, mDaem := compareRouteSets(extraSpec, extraDaemon)
		if len(mOpen) != 1 || mOpen[0] != "GET /v1/undocumented" || len(mDaem) != 1 || mDaem[0] != "GET /v1/unimplemented" {
			t.Fatalf("unexpected drift detection output: missingInOpenAPI=%v missingInDaemon=%v", mOpen, mDaem)
		}
	})
}

func compareRouteSets(openAPIRoutes, daemonRoutes map[string]bool) (missingInOpenAPI, missingInDaemon []string) {
	for k := range daemonRoutes {
		if !openAPIRoutes[k] {
			missingInOpenAPI = append(missingInOpenAPI, k)
		}
	}
	for k := range openAPIRoutes {
		if !daemonRoutes[k] {
			missingInDaemon = append(missingInDaemon, k)
		}
	}
	sort.Strings(missingInOpenAPI)
	sort.Strings(missingInDaemon)
	return missingInOpenAPI, missingInDaemon
}

func loadOpenAPIRoutes(t *testing.T, specPath string) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read %s: %v", specPath, err)
	}
	docCfg := datamodel.NewDocumentConfiguration()
	docCfg.AllowFileReferences = false
	docCfg.AllowRemoteReferences = false

	doc, err := libopenapi.NewDocumentWithConfiguration(raw, docCfg)
	if err != nil {
		t.Fatalf("parse openapi: %v", err)
	}
	defer doc.Release()

	model, err := doc.BuildV3Model()
	if err != nil {
		t.Fatalf("build OpenAPI v3 model: %v", err)
	}
	routes := make(map[string]bool)
	if model == nil || model.Model.Paths == nil || model.Model.Paths.PathItems == nil {
		t.Fatal("OpenAPI spec has no paths")
	}
	for pair := model.Model.Paths.PathItems.First(); pair != nil; pair = pair.Next() {
		p := pair.Key()
		item := pair.Value()
		if item == nil {
			continue
		}
		if item.Get != nil {
			routes["GET "+p] = true
		}
		if item.Post != nil {
			routes["POST "+p] = true
		}
		if item.Put != nil {
			routes["PUT "+p] = true
		}
		if item.Patch != nil {
			routes["PATCH "+p] = true
		}
		if item.Delete != nil {
			routes["DELETE "+p] = true
		}
	}
	return routes
}

func discoverProductionDaemonRoutes(t *testing.T, repoRoot string) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	routes := make(map[string]bool)
	sandboxActions := discoverLifecycleActions(t, fset, filepath.Join(repoRoot, "internal", "runtime", "controller.go"))
	if len(sandboxActions) == 0 {
		t.Fatal("failed to discover sandbox lifecycle actions from internal/runtime/controller.go")
	}

	for _, rootDir := range []string{
		filepath.Join(repoRoot, "cmd", "stratad"),
		filepath.Join(repoRoot, "internal"),
	} {
		err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			file, pErr := parser.ParseFile(fset, path, nil, 0)
			if pErr != nil {
				return pErr
			}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) < 2 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc") {
					return true
				}
				lit, ok := call.Args[0].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				pat, uErr := strconv.Unquote(lit.Value)
				if uErr != nil {
					return true
				}
				expandRegisteredPattern(routes, pat, sandboxActions)
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", rootDir, err)
		}
	}
	return routes
}

func discoverLifecycleActions(t *testing.T, fset *token.FileSet, controllerPath string) []string {
	t.Helper()
	file, err := parser.ParseFile(fset, controllerPath, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", controllerPath, err)
	}
	var actions []string
	ast.Inspect(file, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "HandleLifecycle" || fn.Body == nil {
			return true
		}
		ast.Inspect(fn.Body, func(bn ast.Node) bool {
			cc, ok := bn.(*ast.CaseClause)
			if !ok {
				return true
			}
			for _, expr := range cc.List {
				lit, ok := expr.(*ast.BasicLit)
				if ok && lit.Kind == token.STRING {
					if v, uErr := strconv.Unquote(lit.Value); uErr == nil && v != "" {
						actions = append(actions, v)
					}
				}
			}
			return true
		})
		return false
	})
	return actions
}

func expandRegisteredPattern(out map[string]bool, pattern string, sandboxActions []string) {
	pattern = strings.ReplaceAll(pattern, "{path...}", "{path}")
	switch pattern {
	case "POST /v1/jobs/":
		out["POST /v1/jobs/{id}:cancel"] = true
	case "POST /v1/images/":
		out["POST /v1/images/{ref}:verify"] = true
	case "POST /v1/sandboxes/{id}/checkpoints/{action}":
		out["POST /v1/sandboxes/{id}/checkpoints/{cid}:restore"] = true
		out["POST /v1/sandboxes/{id}/checkpoints/{cid}:pin"] = true
		out["POST /v1/sandboxes/{id}/checkpoints/{cid}:unpin"] = true
		out["POST /v1/sandboxes/{id}/checkpoints/{cid}:label"] = true
	case "POST /v1/sandboxes/":
		for _, act := range sandboxActions {
			out[fmt.Sprintf("POST /v1/sandboxes/{id}:%s", act)] = true
		}
	default:
		out[pattern] = true
	}
}

func materializeSamplePath(openAPIPath string) string {
	r := strings.NewReplacer(
		"{id}", "sbx_contract1",
		"{owner}", "u_contract1",
		"{cid}", "ckpt_contract1",
		"{ref}", "ubuntu-24.04",
		"{digest}", "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		"{port}", "8080",
		"{path}", "dir/file.txt",
	)
	return r.Replace(openAPIPath)
}
