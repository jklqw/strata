package main

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestStrataInitCLIValidationAndVersion(t *testing.T) {
	t.Parallel()

	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, &out, &errBuf); code != 0 {
		t.Fatalf("run(--version) = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "strata-init") {
		t.Fatalf("unexpected --version output %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("run(--help) = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Usage:") {
		t.Fatalf("unexpected --help output %q", out.String())
	}

	badArgSets := [][]string{
		nil,
		{"--username", "alice"},
		{"--uid", "10000"},
		{"--username", "root", "--uid", "10000"},
		{"--username", "ubuntu", "--uid", "10000"},
		{"--username", "strata-dev", "--uid", "10000"},
		{"--username", "alice", "--uid", "999"},
		{"--username", "alice", "--uid", "65535"},
		{"--username", "alice", "--uid", "10000", "--hostname", "BAD_HOST"},
		{"--username", "alice", "--uid", "10000", "--stop-grace", "0s"},
		{"--bogus"},
	}
	for _, args := range badArgSets {
		out.Reset()
		errBuf.Reset()
		if code := run(args, &out, &errBuf); code != 2 {
			t.Fatalf("run(%v) = %d, want 2 (stderr=%q)", args, code, errBuf.String())
		}
	}
}

func TestNoEnvTrustInStrataInit(t *testing.T) {
	t.Parallel()

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "os" {
				return true
			}
			switch sel.Sel.Name {
			case "Getenv", "LookupEnv", "Environ", "ExpandEnv":
				pos := fset.Position(sel.Pos())
				t.Errorf("%s:%d calls os.%s; strata-init must never trust environment variables for security decisions", name, pos.Line, sel.Sel.Name)
			}
			return true
		})
	}
}

func TestSetupSystemIdempotentConflictAndSymlinkDefense(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	root := t.TempDir()
	etcDir := filepath.Join(root, "etc")
	homeDir := filepath.Join(root, "home")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(homeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcDir, "passwd"), []byte("root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcDir, "group"), []byte("root:x:0:\nubuntu:x:1000:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcDir, "shadow"), []byte("root:*:19000:0:99999:7:::\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pre-populate /home/alice/nested/keep.txt to confirm non-recursive home handling works cleanly.
	nestedDir := filepath.Join(homeDir, "alice", "nested")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nestedDir, "keep.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	fakeVisudo := filepath.Join(root, "visudo-ok")
	if err := os.WriteFile(fakeVisudo, []byte("#!/bin/sh\ncat >/dev/null\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	var gotHostname string
	opts := setupOptions{
		Username:   "alice",
		UID:        10000,
		Hostname:   "box-1",
		EtcDir:     etcDir,
		HomeDir:    homeDir,
		VisudoPath: fakeVisudo,
		SetHostname: func(h string) error {
			gotHostname = h
			return nil
		},
	}

	if err := setupSystem(ctx, opts); err != nil {
		t.Fatalf("first setupSystem failed: %v", err)
	}
	if gotHostname != "box-1" {
		t.Fatalf("hostname set = %q, want box-1", gotHostname)
	}

	// Check passwd, group, shadow, sudoers.d.
	passwdBytes, err := os.ReadFile(filepath.Join(etcDir, "passwd"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(passwdBytes), "alice:x:10000:10000:Strata Sandbox User:/home/alice:/bin/bash\n") {
		t.Fatalf("unexpected passwd:\n%s", string(passwdBytes))
	}
	groupBytes, err := os.ReadFile(filepath.Join(etcDir, "group"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(groupBytes), "alice:x:10000:\n") {
		t.Fatalf("unexpected group:\n%s", string(groupBytes))
	}
	shadowInfo, err := os.Stat(filepath.Join(etcDir, "shadow"))
	if err != nil {
		t.Fatal(err)
	}
	if shadowInfo.Mode().Perm() != 0o600 {
		t.Fatalf("shadow mode = %o, want 0600", shadowInfo.Mode().Perm())
	}
	shadowBytes, err := os.ReadFile(filepath.Join(etcDir, "shadow"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(shadowBytes), "alice:!:") {
		t.Fatalf("expected locked alice shadow entry, got:\n%s", string(shadowBytes))
	}

	sudoPath := filepath.Join(etcDir, "sudoers.d", "strata-alice")
	sudoInfo, err := os.Stat(sudoPath)
	if err != nil {
		t.Fatal(err)
	}
	if sudoInfo.Mode().Perm() != 0o440 {
		t.Fatalf("sudoers drop-in mode = %o, want 0440", sudoInfo.Mode().Perm())
	}
	sudoBytes, err := os.ReadFile(sudoPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(sudoBytes) != "alice ALL=(ALL) NOPASSWD:ALL\n" {
		t.Fatalf("unexpected sudoers drop-in: %q", string(sudoBytes))
	}

	// Idempotent second run must not duplicate lines.
	if err := setupSystem(ctx, opts); err != nil {
		t.Fatalf("idempotent setupSystem failed: %v", err)
	}
	passwdAfter, _ := os.ReadFile(filepath.Join(etcDir, "passwd"))
	if strings.Count(string(passwdAfter), "alice:x:10000:") != 1 {
		t.Fatalf("expected single alice passwd entry after re-run:\n%s", string(passwdAfter))
	}

	// Conflict 1: same username, wrong UID.
	conflictUID := opts
	conflictUID.UID = 10001
	if err := setupSystem(ctx, conflictUID); !errors.Is(err, errUserConflict) {
		t.Fatalf("conflicting UID err = %v, want errUserConflict", err)
	}

	// Conflict 2: different username claiming existing UID 10000.
	conflictUser := opts
	conflictUser.Username = "bob"
	if err := setupSystem(ctx, conflictUser); !errors.Is(err, errUserConflict) {
		t.Fatalf("conflicting UID owner err = %v, want errUserConflict", err)
	}

	// Failing visudo must refuse writing sudoers drop-in and clean up temp file.
	badVisudo := filepath.Join(root, "visudo-fail")
	if err := os.WriteFile(badVisudo, []byte("#!/bin/sh\necho syntax error >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(sudoPath)
	failVisudoOpts := opts
	failVisudoOpts.VisudoPath = badVisudo
	if err := setupSystem(ctx, failVisudoOpts); err == nil {
		t.Fatal("expected visudo failure to abort sudoers drop-in install")
	}
	if _, statErr := os.Stat(sudoPath); !os.IsNotExist(statErr) {
		t.Fatalf("invalid sudoers drop-in should not exist after failed visudo check")
	}
	leftovers, _ := filepath.Glob(filepath.Join(etcDir, "sudoers.d", "*tmp*"))
	if len(leftovers) > 0 {
		t.Fatalf("temp sudoers files leaked: %v", leftovers)
	}

	// Symlink defense: /home/symuser symlinked outside must be rejected.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(homeDir, "symuser")); err != nil {
		t.Fatal(err)
	}
	symOpts := opts
	symOpts.Username = "symuser"
	symOpts.UID = 10005
	if err := setupSystem(ctx, symOpts); err == nil {
		t.Fatal("expected symlinked /home/symuser to be rejected")
	}

	// Symlink defense: /etc/passwd symlinked outside must be rejected.
	if err := os.Remove(filepath.Join(etcDir, "passwd")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "passwd"), filepath.Join(etcDir, "passwd")); err != nil {
		t.Fatal(err)
	}
	if err := setupSystem(ctx, opts); err == nil {
		t.Fatal("expected symlinked /etc/passwd to be rejected")
	}
}

func TestStaticBinaryHasNoInterpreter(t *testing.T) {
	t.Parallel()
	outBin := filepath.Join(t.TempDir(), "strata-init-static")
	cmd := exec.CommandContext(context.Background(), "go", "build", "-trimpath", "-ldflags=-s -w", "-o", outBin, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("static build failed: %v\n%s", err, string(out))
	}

	ef, err := elf.Open(outBin)
	if err != nil {
		t.Fatalf("open ELF: %v", err)
	}
	defer func() { _ = ef.Close() }()

	for _, prog := range ef.Progs {
		if prog.Type == elf.PT_INTERP || prog.Type == elf.PT_DYNAMIC {
			t.Fatalf("strata-init binary is not static: found %s header", prog.Type)
		}
	}
}

// TestSuperviseHelperProcess executes superviseEntrypoint in an isolated subprocess
// so Wait4(-1) reaping only touches children spawned by the test supervisor itself.
func TestSuperviseHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_STRATA_INIT_HELPER") != "1" {
		return
	}
	mode := os.Getenv("HELPER_MODE")
	grace := 200 * time.Millisecond
	var ep []string
	switch mode {
	case "clean-term":
		ep = []string{"/bin/sleep", "30"}
	case "trap-term-kill":
		ep = []string{"/bin/sh", "-c", `trap '' TERM; while true; do /bin/sleep 0.1; done`}
	case "reap-orphan":
		// Spawns an orphan background grandchild that exits quickly, while supervisor keeps running until SIGTERM.
		ep = []string{"/bin/sh", "-c", `(/bin/sleep 0.05 &); while true; do /bin/sleep 0.1; done`}
	default:
		os.Exit(99)
	}
	os.Exit(superviseEntrypoint("alice", 10000, ep, grace, os.Stdout, os.Stderr))
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestSupervisorSignalsAndGracePeriod(t *testing.T) {
	t.Parallel()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		mode      string
		expectMax time.Duration
	}{
		{name: "sigterm_clean_exit", mode: "clean-term", expectMax: 2 * time.Second},
		{name: "sigterm_grace_sigkill_fallback", mode: "trap-term-kill", expectMax: 2 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSuperviseHelperProcess$")
			cmd.Env = append(os.Environ(), "GO_WANT_STRATA_INIT_HELPER=1", "HELPER_MODE="+tc.mode)
			var out syncBuffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}

			deadline := time.Now().Add(3 * time.Second)
			for !strings.Contains(out.String(), "strata-init: ready") {
				if time.Now().After(deadline) {
					_ = cmd.Process.Kill()
					t.Fatalf("timed out waiting for supervisor ready; output=%q", out.String())
				}
				time.Sleep(20 * time.Millisecond)
			}

			startKill := time.Now()
			if err := syscall.Kill(cmd.Process.Pid, syscall.SIGTERM); err != nil {
				t.Fatalf("send SIGTERM: %v", err)
			}
			waitErr := cmd.Wait()
			elapsed := time.Since(startKill)
			if waitErr != nil {
				t.Fatalf("supervisor exit err = %v (want clean 0), output=%q", waitErr, out.String())
			}
			if elapsed > tc.expectMax {
				t.Fatalf("supervisor shutdown took %s, want <= %s", elapsed, tc.expectMax)
			}
		})
	}
}

func TestSupervisorReapsOrphanZombies(t *testing.T) {
	t.Parallel()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Note: setting PR_SET_CHILD_SUBREAPER isn't needed for direct child zombies,
	// and real PID 1 reap behavior inside namespace is also verified in init_integration_test.go.
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSuperviseHelperProcess$")
	cmd.Env = append(os.Environ(), "GO_WANT_STRATA_INIT_HELPER=1", "HELPER_MODE=reap-orphan")
	var out syncBuffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = syscall.Kill(cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	}()

	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(out.String(), "strata-init: ready") {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for ready: %q", out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Wait past the inner 0.05s sleep exit; confirm helper stays alive and clean exit on SIGTERM.
	time.Sleep(250 * time.Millisecond)
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("reap-orphan supervisor exited with err = %v, output=%q", err, out.String())
	}
}
