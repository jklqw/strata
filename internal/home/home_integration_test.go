//go:build integration && linux

package home_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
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
	stratahome "github.com/jklqw/strata/internal/home"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	stratanet "github.com/jklqw/strata/internal/net"
	"github.com/jklqw/strata/internal/nft"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
	"github.com/jklqw/strata/pkg/client"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

func TestHomeAPIBidirectionalWithRunningSandboxVM(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}
	testharness.Require(t)

	ctx := context.Background()
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-home-*")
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
		Pool:         config.UsernsPoolConfig{Base: 260000, Size: 65536, Count: 16},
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
		Driver:  runtime.DriverCrun,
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
	homeSvc, err := stratahome.NewService(stratahome.Options{SandboxesDir: cfg.SandboxesDir(), Sandboxes: sbxMgr})
	if err != nil {
		t.Fatal(err)
	}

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
		stratahome.RegisterRoutes(mux, homeSvc)
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	cli, err := client.New(client.Options{Host: "unix://" + cfg.Listen.Unix})
	if err != nil {
		t.Fatal(err)
	}
	httpCli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", cfg.Listen.Unix)
			},
		},
	}

	sb, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_home_itest",
		Name:     fmt.Sprintf("home-it-%d", time.Now().UnixNano()),
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = cli.StopSandbox(context.Background(), sb.ID)
		_, _ = cli.DeleteSandbox(context.Background(), sb.ID, true)
	})

	if _, err := cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}

	// 1. Daemon PUT file -> verify ownership + readability inside running sandbox as user alice.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://unix/v1/sandboxes/"+sb.ID+"/home/files/workspace/from_host.txt?mode=0640", strings.NewReader("hello-from-daemon\n"))
	resp, err := httpCli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT status=%d, want 201", resp.StatusCode)
	}

	res, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		Cmd: []string{"/bin/sh", "-c", "cat /home/alice/workspace/from_host.txt && id -un && stat -c '%U:%G:%a' /home/alice/workspace/from_host.txt"},
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("exec inside sandbox failed: exit=%+v err=%v out=%s", res, err, string(res.Stdout))
	}
	outStr := string(res.Stdout)
	if !strings.Contains(outStr, "hello-from-daemon") || !strings.Contains(outStr, "alice:alice:640") {
		t.Fatalf("unexpected sandbox file view/ownership: %q", outStr)
	}

	// 2. Sandbox creates a file -> daemon Home API lists & reads it.
	res, err = cli.Exec(ctx, sb.ID, client.ExecRequest{
		Cmd: []string{"/bin/sh", "-c", "printf 'from-sandbox' > /home/alice/workspace/from_box.txt"},
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("sandbox write failed: exit=%+v err=%v", res, err)
	}

	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/sandboxes/"+sb.ID+"/home/files/workspace/from_box.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	getResp, err := httpCli.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || string(bodyBytes) != "from-sandbox" {
		t.Fatalf("daemon GET sandbox file status=%d body=%q", getResp.StatusCode, string(bodyBytes))
	}

	// 3. Tree API confirms both files + stopped-warm also works.
	if _, err := cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	treeReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/sandboxes/"+sb.ID+"/home/tree?prefix=workspace", nil)
	if err != nil {
		t.Fatal(err)
	}
	treeResp, err := httpCli.Do(treeReq)
	if err != nil {
		t.Fatal(err)
	}
	var tr stratahome.TreeResponse
	_ = json.NewDecoder(treeResp.Body).Decode(&tr)
	_ = treeResp.Body.Close()
	if treeResp.StatusCode != http.StatusOK || len(tr.Entries) != 2 {
		t.Fatalf("stopped-warm GET tree status=%d entries=%+v", treeResp.StatusCode, tr.Entries)
	}
}
