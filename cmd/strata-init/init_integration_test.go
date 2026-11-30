//go:build integration && linux

package main_test

import (
	"bytes"
	"context"
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

func TestStrataInitPID1LifecycleVM(t *testing.T) {
	h := testharness.Require(t)
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}

	// Verify static ELF binary property for strata-init built fresh.
	ctx := context.Background()
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-s034-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	builtInit := filepath.Join(workRoot, "strata-init")
	buildCmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-ldflags=-s -w", "-o", builtInit, ".")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build static strata-init: %v\n%s", bErr, string(out))
	}
	ef, err := elf.Open(builtInit)
	if err != nil {
		t.Fatalf("open built strata-init ELF: %v", err)
	}
	for _, prog := range ef.Progs {
		if prog.Type == elf.PT_INTERP || prog.Type == elf.PT_DYNAMIC {
			_ = ef.Close()
			t.Fatalf("built strata-init is not static: %s present", prog.Type)
		}
	}
	_ = ef.Close()

	cfg := config.Default()
	cfg.DataDir = workRoot
	cfg.Runtime.Driver = runtime.DriverCrun
	cfg.Runtime.Root = filepath.Join(workRoot, "runtime")

	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	bus := events.NewBus(st, cfg.Events.Ring)
	ls, err := layers.NewStore(layers.Options{
		LayersDir: filepath.Join(cachedUbuntuDataDir, "layers"),
		TmpDir:    cfg.TmpDir(),
		DB:        st,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(cachedUbuntuDataDir, "images"),
		LayerStore: ls,
		DB:         st,
		Verifier:   layers.NewMountVerifier(ls, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	ovMgr, err := overlay.NewManager(overlay.Options{DB: st, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := userns.NewPool(userns.PoolOptions{
		DB:           st,
		Pool:         cfg.Userns.Pool,
		SandboxesDir: cfg.SandboxesDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sbxMgr, err := sandbox.NewManager(sandbox.Options{
		Config:   cfg,
		DB:       st,
		Registry: reg,
		Bus:      bus,
		Userns:   pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  cfg.Runtime.Driver,
		RootDir: cfg.Runtime.Root,
		Timeout: 20 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:        st,
		Sandboxes: sbxMgr,
		Overlays:  ovMgr,
		Driver:    drv,
	})
	if err != nil {
		t.Fatal(err)
	}

	explicitUID := uint32(12345)
	sb, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_init",
		Name:     "init-box",
		Username: "alice",
		UID:      &explicitUID,
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatalf("Create sandbox: %v", err)
	}
	t.Cleanup(func() {
		_, _ = ctrl.Stop(context.Background(), sb.ID)
		_, _ = sbxMgr.Delete(context.Background(), sb.ID, true)
	})

	// Put a nested file inside home owned by root to confirm top-level-only chown.
	sbDir, err := sbxMgr.SandboxDir(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	nestedFile := filepath.Join(sbDir, "home", "nested-keep")
	if err := os.WriteFile(nestedFile, []byte("nested\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(nestedFile, int(sb.UsernsUIDBase), int(sb.UsernsUIDBase)); err != nil {
		t.Fatal(err)
	}

	if _, err := ctrl.Start(ctx, sb.ID); err != nil {
		t.Fatalf("Start sandbox: %v", err)
	}

	runExec := func(user string, args ...string) (string, string, int) {
		t.Helper()
		var outB, errB bytes.Buffer
		res, eErr := ctrl.Exec(ctx, sb.ID, runtime.ExecOptions{
			User:   user,
			Args:   args,
			Stdout: &outB,
			Stderr: &errB,
		})
		if eErr != nil {
			t.Fatalf("Exec(user=%q, %v): %v (out=%q err=%q)", user, args, eErr, outB.String(), errB.String())
		}
		return strings.TrimSpace(outB.String()), strings.TrimSpace(errB.String()), res.ExitCode
	}

	// 1. PID 1 is strata-init.
	pid1Comm, _, code := runExec("", "/bin/cat", "/proc/1/comm")
	if code != 0 || pid1Comm != "strata-init" {
		t.Fatalf("PID 1 comm = %q (code=%d), want strata-init", pid1Comm, code)
	}

	// 2. Username, UID, GID, shell, home ownership, locked shadow, sudoers mode 0440.
	idOut, errOut, code := runExec("12345:12345", "/usr/bin/id")
	if code != 0 || !strings.Contains(idOut, "uid=12345(alice) gid=12345(alice)") {
		t.Fatalf("alice id = %q err=%q (code=%d)", idOut, errOut, code)
	}
	sudoOut, sudoErr, code := runExec("12345:12345", "/usr/bin/sudo", "-n", "/usr/bin/id")
	if code != 0 || !strings.Contains(sudoOut, "uid=0(root)") {
		t.Fatalf("alice sudo -n id failed (code=%d): out=%q err=%q", code, sudoOut, sudoErr)
	}
	if strings.Contains(sudoErr, "unable to resolve host") {
		t.Fatalf("sudo emitted unexpected host resolution error: %q", sudoErr)
	}
	suOut, suErr, code := runExec("", "/bin/su", "-s", "/bin/bash", "alice", "-c", "sudo -n id")
	if code != 0 || !strings.Contains(suOut, "uid=0(root)") {
		t.Fatalf("su -s /bin/bash alice sudo failed (code=%d): out=%q err=%q", code, suOut, suErr)
	}
	shadowLine, _, code := runExec("", "/bin/grep", "^alice:", "/etc/shadow")
	if code != 0 || !strings.HasPrefix(shadowLine, "alice:!:") {
		t.Fatalf("shadow entry = %q (code=%d), want locked alice:!:", shadowLine, code)
	}
	sudoMode, _, code := runExec("", "/usr/bin/stat", "-c", "%a", "/etc/sudoers.d/strata-alice")
	if code != 0 || sudoMode != "440" {
		t.Fatalf("sudoers drop-in mode = %q (code=%d), want 440", sudoMode, code)
	}
	homeOwner, _, code := runExec("", "/usr/bin/stat", "-c", "%u:%g", "/home/alice")
	if code != 0 || homeOwner != "12345:12345" {
		t.Fatalf("/home/alice owner = %q (code=%d), want 12345:12345", homeOwner, code)
	}
	// Nested file owner must remain 0:0 (proving non-recursive chown).
	nestedOwner, _, code := runExec("", "/usr/bin/stat", "-c", "%u:%g", "/home/alice/nested-keep")
	if code != 0 || nestedOwner != "0:0" {
		t.Fatalf("nested file owner = %q (code=%d), want 0:0 (non-recursive)", nestedOwner, code)
	}

	// 3. Reparented zombie orphan must be reaped cleanly by PID 1.
	_, _, code = runExec("", "/bin/sh", "-c", "(/bin/sleep 0.05 &)")
	if code != 0 {
		t.Fatalf("orphan spawn failed (code=%d)", code)
	}
	time.Sleep(250 * time.Millisecond)
	psOut, _, code := runExec("", "/bin/ps", "-eo", "pid,ppid,stat,comm")
	if code != 0 {
		t.Fatalf("ps failed (code=%d)", code)
	}
	for _, line := range strings.Split(psOut, "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.Contains(fields[2], "Z") {
			t.Fatalf("zombie process left un-reaped by PID 1:\n%s", psOut)
		}
	}

	// 4. SIGTERM to PID 1 exits cleanly before SIGKILL fallback.
	if err := drv.Kill(ctx, sb.ID, syscall.SIGTERM); err != nil {
		t.Fatalf("Kill SIGTERM: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		stNow, sErr := drv.State(ctx, sb.ID)
		if sErr == nil && stNow.Status == runtime.StatusStopped {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sandbox did not stop cleanly on SIGTERM (last state=%+v, err=%v)", stNow, sErr)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 5. Idempotent restart preserves alice, uid 12345, and sudo.
	if _, err := ctrl.Stop(ctx, sb.ID); err != nil {
		t.Fatalf("Stop after SIGTERM: %v", err)
	}
	if _, err := ctrl.Start(ctx, sb.ID); err != nil {
		t.Fatalf("Idempotent Start: %v", err)
	}
	idOut2, _, code := runExec("12345:12345", "/usr/bin/id", "-u")
	if code != 0 || idOut2 != "12345" {
		t.Fatalf("after restart uid = %q (code=%d), want 12345", idOut2, code)
	}

	// 6. Conflicting existing user entry in upper/etc/passwd must fail loudly on Start.
	if _, err := ctrl.Stop(ctx, sb.ID); err != nil {
		t.Fatalf("Stop before conflict test: %v", err)
	}
	passwdUpper := filepath.Join(sbDir, "upper", "etc", "passwd")
	rawPasswd, err := os.ReadFile(passwdUpper)
	if err != nil {
		t.Fatalf("read upper passwd: %v", err)
	}
	mutated := strings.Replace(string(rawPasswd), "alice:x:12345:12345:", "alice:x:19999:12345:", 1)
	if err := os.WriteFile(passwdUpper, []byte(mutated), 0o644); err != nil {
		t.Fatalf("mutate upper passwd: %v", err)
	}
	if _, err := ctrl.Start(ctx, sb.ID); err == nil {
		t.Fatal("expected Start to fail loudly when existing /etc/passwd user conflicts with spec UID")
	}

	if _, err := sbxMgr.Delete(ctx, sb.ID, true); err != nil {
		t.Fatalf("Delete purge: %v", err)
	}
	h.AssertClean(t)
}
