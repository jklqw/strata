//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/cgroup"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	strataexec "github.com/jklqw/strata/internal/exec"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	stratanet "github.com/jklqw/strata/internal/net"
	"github.com/jklqw/strata/internal/nft"
	"github.com/jklqw/strata/internal/overlay"
	strataports "github.com/jklqw/strata/internal/ports"
	stratapty "github.com/jklqw/strata/internal/pty"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
	"github.com/jklqw/strata/pkg/client"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

func TestCLISandboxLifecycleAndExecVM(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}
	testharness.Require(t)

	ctx := context.Background()
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "tmp"), 0o711); err != nil {
		t.Fatal(err)
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-cli-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	cfg := config.Default()
	cfg.DataDir = workRoot
	cfg.Runtime.Root = filepath.Join(workRoot, "runtime", "crun")
	cfg.Listen.Unix = filepath.Join(workRoot, "stratad.sock")
	cfg.Listen.TCP = ""

	st, err := store.Open(ctx, filepath.Join(workRoot, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	bus := events.NewBus(st, 256)
	ls, err := layers.NewStore(layers.Options{
		LayersDir: filepath.Join(cachedUbuntuDataDir, "layers"),
		TmpDir:    filepath.Join(workRoot, "tmp"),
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
	cgMgr, err := cgroup.NewManager(cgroup.Options{DataDir: workRoot, Bus: bus})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cgMgr.Close() })
	pool, err := userns.NewPool(userns.PoolOptions{
		DB:           st,
		Pool:         config.UsernsPoolConfig{Base: 300000, Size: 65536, Count: 16},
		SandboxesDir: cfg.SandboxesDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	nftMgr, err := nft.NewManager(nft.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	netMgr, err := stratanet.NewManager(stratanet.Options{
		Config:       cfg,
		DB:           st,
		SandboxesDir: cfg.SandboxesDir(),
		Policy:       nftMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := netMgr.InitHost(ctx); err != nil {
		t.Fatalf("InitHost: %v", err)
	}
	t.Cleanup(func() { _ = netMgr.Close() })

	sbxMgr, err := sandbox.NewManager(sandbox.Options{
		Config:        cfg,
		DB:            st,
		Registry:      reg,
		Bus:           bus,
		Userns:        pool,
		IPAM:          netMgr.IPAM(),
		LimitsApplier: cgMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  "crun",
		RootDir: cfg.Runtime.Root,
	})
	if err != nil {
		t.Fatal(err)
	}
	rtCtrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:           st,
		Sandboxes:    sbxMgr,
		Overlays:     ovMgr,
		Cgroups:      cgMgr,
		Net:          netMgr,
		Driver:       drv,
		Bus:          bus,
		SandboxesDir: cfg.SandboxesDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rtCtrl.Close() })

	execSvc, err := strataexec.NewService(strataexec.Options{Sandboxes: sbxMgr, Runner: rtCtrl})
	if err != nil {
		t.Fatal(err)
	}
	ptySvc, err := stratapty.NewService(stratapty.Options{Sandboxes: sbxMgr, Runner: rtCtrl})
	if err != nil {
		t.Fatal(err)
	}
	rtCtrl.RegisterStopHook(ptySvc.CloseSandbox)
	t.Cleanup(func() { _ = ptySvc.Close(context.Background()) })

	portsSvc, err := strataports.NewService(strataports.Options{Sandboxes: sbxMgr, PIDFinder: rtCtrl})
	if err != nil {
		t.Fatal(err)
	}
	rtCtrl.RegisterStopHook(portsSvc.CloseSandbox)
	t.Cleanup(func() { _ = portsSvc.Close() })

	srv, err := api.NewServer(api.ServerOptions{Config: cfg, ReadyCheck: st.Ping})
	if err != nil {
		t.Fatal(err)
	}
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		sandbox.RegisterRoutes(mux, sandbox.HandlerOptions{
			Manager:          sbxMgr,
			LifecycleHandler: rtCtrl.HandleLifecycle,
		})
		strataexec.RegisterRoutes(mux, execSvc)
		stratapty.RegisterRoutes(mux, ptySvc)
		strataports.RegisterRoutes(mux, portsSvc)
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	})

	hostFlag := "unix://" + cfg.Listen.Unix
	var out, errBuf bytes.Buffer
	if c := Run(ctx, []string{"--host", hostFlag, "-o", "json", "create", "--owner", "u_cli_vm", "--name", "cli-vm", "--username", "alice", "--image", "ubuntu-24.04@1.0.1"}, &out, &errBuf); c != ExitOK {
		t.Fatalf("strata create code=%d stderr=%s", c, errBuf.String())
	}
	var sb client.Sandbox
	if err := json.Unmarshal(out.Bytes(), &sb); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = rtCtrl.Stop(context.Background(), sb.ID)
		_, _ = sbxMgr.Delete(context.Background(), sb.ID, true)
	})

	for _, cmdArgs := range [][]string{
		{"start", sb.ID},
		{"ls"},
		{"inspect", sb.ID},
		{"pause", sb.ID},
		{"resume", sb.ID},
		{"restart", sb.ID},
		{"ports", sb.ID},
	} {
		out.Reset()
		errBuf.Reset()
		full := append([]string{"--host", hostFlag}, cmdArgs...)
		if c := Run(ctx, full, &out, &errBuf); c != ExitOK {
			t.Fatalf("strata %v code=%d stderr=%s", cmdArgs, c, errBuf.String())
		}
	}

	out.Reset()
	errBuf.Reset()
	if c := Run(ctx, []string{"--host", hostFlag, "exec", sb.ID, "--", "id", "-un"}, &out, &errBuf); c != ExitOK || strings.TrimSpace(out.String()) != "alice" {
		t.Fatalf("strata exec id -un: code=%d out=%q err=%q", c, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if c := RunIO(ctx, []string{"--host", hostFlag, "shell", sb.ID, "/usr/bin/python3", "-c", "import sys; line=sys.stdin.readline().strip(); print('pty:' + line, flush=True)"}, strings.NewReader("hi-cli\n"), &out, &errBuf); c != ExitOK || !strings.Contains(out.String(), "pty:hi-cli") {
		t.Fatalf("strata shell code=%d out=%q err=%q", c, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if c := Run(ctx, []string{"--host", hostFlag, "stop", sb.ID}, &out, &errBuf); c != ExitOK {
		t.Fatalf("strata stop code=%d stderr=%s", c, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if c := Run(ctx, []string{"--host", hostFlag, "rm", "--purge", sb.ID}, &out, &errBuf); c != ExitOK {
		t.Fatalf("strata rm --purge code=%d stderr=%s", c, errBuf.String())
	}
}
