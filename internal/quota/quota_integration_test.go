//go:build integration && linux

package quota_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/jklqw/strata/internal/quota"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
	"github.com/jklqw/strata/pkg/client"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

func TestMain(m *testing.M) {
	if os.Getenv("STRATA_ITEST") == "1" && os.Geteuid() == 0 {
		dataDir := os.Getenv("STRATA_DATA_DIR")
		if dataDir == "" {
			dataDir = "/var/lib/strata"
		}
		_ = testharness.SweepStaleTestDirs(dataDir, "itest-quota-", 30000, 100)
	}
	os.Exit(m.Run())
}

func TestXFSQuotaAndElasticBudgetVM(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}

	ctx := context.Background()
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-quota-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() {
		if t.Failed() {
			_ = testharness.CleanupWorkRoot(workRoot, dataDir, 30000, 100)
		}
	})
	testharness.Require(t)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	cfg := config.Default()
	cfg.DataDir = workRoot
	cfg.Quota.Mode = quota.ModeXFSPrjQuota
	cfg.Quota.ProjIDBase = 30000
	cfg.Runtime.Root = filepath.Join(workRoot, "runtime", "crun")
	cfg.Listen.Unix = filepath.Join(workRoot, "stratad.sock")
	cfg.Listen.TCP = ""

	st, err := store.Open(ctx, filepath.Join(workRoot, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	bus := events.NewBus(st, 256)
	subCh, cancelSub := bus.Subscribe(events.Filter{TypePrefix: "quota."})
	defer cancelSub()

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

	quotaMgr, err := quota.NewManager(quota.Options{
		Mode:              cfg.Quota.Mode,
		DataDir:           workRoot,
		SandboxesDir:      cfg.SandboxesDir(),
		ProjIDBase:        cfg.Quota.ProjIDBase,
		RebalanceInterval: 250 * time.Millisecond,
		DB:                st,
		Bus:               bus,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = quotaMgr.Close() })

	sbxMgr, err := sandbox.NewManager(sandbox.Options{
		Config:            cfg,
		DB:                st,
		Registry:          reg,
		Bus:               bus,
		Userns:            pool,
		IPAM:              netMgr.IPAM(),
		Quota:             quotaMgr,
		LimitsApplier:     cgMgr,
		DiskLimitsApplier: quotaMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	quotaMgr.SetSandboxes(sbxMgr)
	quotaMgr.StartLoop(ctx)

	rtCtrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:           st,
		Sandboxes:    sbxMgr,
		Overlays:     ovMgr,
		Cgroups:      cgMgr,
		Net:          netMgr,
		Quota:        quotaMgr,
		Driver:       mustCrunDriver(t, cfg.Runtime.Root),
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
	homeSvc, err := stratahome.NewService(stratahome.Options{
		SandboxesDir: cfg.SandboxesDir(),
		Sandboxes:    sbxMgr,
		Quota:        quotaMgr,
	})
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
		quota.RegisterRoutes(mux, quotaMgr)
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	cli, err := client.New(client.Options{Host: "unix://" + cfg.Listen.Unix, Timeout: 90 * time.Second})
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
		OwnerID:  "u_quota_it",
		Name:     fmt.Sprintf("quota-it-%d", time.Now().UnixNano()),
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:  512,
			CPUMillis: 1000,
			PIDs:      256,
			DiskMB:    8,
			SwapMB:    0,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = cli.StopSandbox(context.Background(), sb.ID)
		_, _ = cli.DeleteSandbox(context.Background(), sb.ID, true)
	})
	if sb.ProjIDSys == 0 || sb.ProjIDHome == 0 || sb.ProjIDSys == sb.ProjIDHome {
		t.Fatalf("invalid dual proj ids: sys=%d home=%d", sb.ProjIDSys, sb.ProjIDHome)
	}

	if _, err := cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}

	// 1. Copy-up work -> upper MUST NOT fail with EXDEV (upper and work share proj_id_sys).
	cuRes, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		User: "root",
		Cmd:  []string{"/bin/sh", "-c", "printf '\n# copyup-ok\n' >> /etc/profile && grep -q copyup-ok /etc/profile"},
	})
	if err != nil || cuRes.ExitCode != 0 {
		t.Fatalf("overlay copy-up failed (EXDEV check): err=%v exit=%+v stderr=%s", err, cuRes, string(cuRes.Stderr))
	}

	// 2. Upload 7 MiB into home via Home API -> consumes 87.5% of 8 MiB budget -> succeeds + emits 80% threshold.
	putReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://unix/v1/sandboxes/"+sb.ID+"/home/files/big7.bin", bytes.NewReader(bytes.Repeat([]byte("A"), 7*1024*1024)))
	putResp, err := httpCli.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 7MiB status=%d, want 201", putResp.StatusCode)
	}

	qu, err := cli.GetSandboxQuota(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if qu.HomeBytes < 7*1024*1024 || qu.SystemDiffBytes == 0 {
		t.Fatalf("unexpected quota usage split: %+v", qu)
	}

	// Exceed remaining budget via Home API -> must return clear HTTP 507 disk_quota_exceeded.
	overReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://unix/v1/sandboxes/"+sb.ID+"/home/files/over3.bin", bytes.NewReader(bytes.Repeat([]byte("B"), 3*1024*1024)))
	overResp, err := httpCli.Do(overReq)
	if err != nil {
		t.Fatal(err)
	}
	var apiErr client.APIError
	_ = json.NewDecoder(overResp.Body).Decode(&apiErr)
	_ = overResp.Body.Close()
	if overResp.StatusCode != http.StatusInsufficientStorage || apiErr.Code != "disk_quota_exceeded" {
		t.Fatalf("expected HTTP 507 disk_quota_exceeded, got status=%d code=%q msg=%q", overResp.StatusCode, apiErr.Code, apiErr.Message)
	}

	// 3. Combined budget enforcement: with 7 MiB in home (out of 8 MiB), upper must NOT be allowed to write 3 MiB -> hits ENOSPC.
	upFail, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		User: "root",
		Cmd:  []string{"/bin/sh", "-c", "dd if=/dev/zero of=/var/upper_fail.bin bs=1M count=3 2>&1; echo EXIT:$?"},
	})
	if err != nil {
		t.Fatal(err)
	}
	combinedOut := string(upFail.Stdout) + string(upFail.Stderr)
	if !strings.Contains(combinedOut, "No space left on device") || strings.Contains(combinedOut, "EXIT:0") {
		t.Fatalf("expected ENOSPC blocking 3MiB upper write while home holds 7MiB, got: %s", combinedOut)
	}
	_, _ = cli.Exec(ctx, sb.ID, client.ExecRequest{User: "root", Cmd: []string{"rm", "-f", "/var/upper_fail.bin"}})

	// Verify dpkg / apt writes inside upper also observe standard ENOSPC ("No space left on device") when hitting quota.
	aptFail, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		User: "root",
		Cmd:  []string{"/bin/sh", "-c", "mkdir -p /var/cache/apt/archives && dd if=/dev/zero of=/var/cache/apt/archives/big.deb bs=1M count=3 2>&1; echo EXIT:$?"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(aptFail.Stdout)+string(aptFail.Stderr), "No space left on device") {
		t.Fatalf("expected ENOSPC writing apt archive under quota, got: %s %s", string(aptFail.Stdout), string(aptFail.Stderr))
	}
	_, _ = cli.Exec(ctx, sb.ID, client.ExecRequest{User: "root", Cmd: []string{"rm", "-f", "/var/cache/apt/archives/big.deb"}})

	// Hit 100% by adding 1 MiB into home (or close to 8 MiB) so 95/100 threshold events emit cleanly.
	fillReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://unix/v1/sandboxes/"+sb.ID+"/home/files/fill900k.bin", bytes.NewReader(bytes.Repeat([]byte("C"), 900*1024)))
	fillResp, err := httpCli.Do(fillReq)
	if err == nil {
		_ = fillResp.Body.Close()
	}

	// Collect observed threshold percentages (expect at least 80 and 95; check 100 if reached).
	seenThresholds := map[int]bool{}
	waitDeadline := time.After(2 * time.Second)
	for !seenThresholds[80] || !seenThresholds[95] {
		select {
		case ev := <-subCh:
			var p struct {
				ThresholdPct int `json:"threshold_pct"`
			}
			if err := json.Unmarshal(ev.Payload, &p); err == nil {
				seenThresholds[p.ThresholdPct] = true
			}
		case <-waitDeadline:
			t.Fatalf("expected 80%% and 95%% quota.disk_threshold events, observed=%v", seenThresholds)
		}
	}

	// 4. Delete big7.bin + fill900k.bin from home -> rebalances upper headroom back up to full ~8 MiB.
	// Wait briefly for XFS background inodegc + 1s rebalancer to reclaim unlinked blocks before writing.
	for _, fname := range []string{"big7.bin", "fill900k.bin"} {
		delReq, _ := http.NewRequestWithContext(ctx, http.MethodDelete, "http://unix/v1/sandboxes/"+sb.ID+"/home/files/"+fname, nil)
		delResp, err := httpCli.Do(delReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = delResp.Body.Close()
	}
	rebalanceDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(rebalanceDeadline) {
		quAfterDel, qErr := cli.GetSandboxQuota(ctx, sb.ID)
		if qErr == nil && quAfterDel.SysHardBytes >= 6*1024*1024 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	upOK, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		User: "root",
		Cmd:  []string{"/bin/sh", "-c", "dd if=/dev/zero of=/var/upper_ok.bin bs=1M count=5 2>&1"},
	})
	if err != nil || upOK.ExitCode != 0 {
		t.Fatalf("expected 5MiB upper write to succeed after freeing home, err=%v exit=%d out=%s err=%s", err, upOK.ExitCode, string(upOK.Stdout), string(upOK.Stderr))
	}

	// 5. Live PATCH limits update: expand disk_mb from 8 -> 16 and verify 6 MiB more succeeds in upper (11 MiB total > 8 MiB).
	newDisk := int64(16)
	_, err = cli.UpdateSandbox(ctx, sb.ID, client.UpdateSandboxRequest{
		Limits: &client.SandboxLimits{
			MemoryMB:  512,
			CPUMillis: 1000,
			PIDs:      256,
			DiskMB:    newDisk,
			SwapMB:    0,
		},
	})
	if err != nil {
		t.Fatalf("PATCH limits.disk_mb=16 failed: %v", err)
	}
	upGrow, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		User: "root",
		Cmd:  []string{"/bin/sh", "-c", "dd if=/dev/zero of=/var/upper_grow.bin bs=1M count=6 2>&1"},
	})
	if err != nil || upGrow.ExitCode != 0 {
		t.Fatalf("expected 6MiB additional upper write to succeed after PATCH disk_mb=16, err=%v exit=%d out=%s err=%s", err, upGrow.ExitCode, string(upGrow.Stdout), string(upGrow.Stderr))
	}

	// 6. Stop + soft delete retains project IDs; purge releases them cleanly.
	if _, err := cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.DeleteSandbox(ctx, sb.ID, false); err != nil {
		t.Fatal(err)
	}
	if alloc, aErr := quotaMgr.GetAllocation(ctx, sb.ID); aErr != nil || alloc.ProjIDSys != sb.ProjIDSys {
		t.Fatalf("expected quota allocation retained across soft delete, got alloc=%+v err=%v", alloc, aErr)
	}
	if _, err := cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, aErr := quotaMgr.GetAllocation(ctx, sb.ID); !errors.Is(aErr, quota.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after purge release, got %v", aErr)
	}
}

func mustCrunDriver(t *testing.T, rtRoot string) runtime.Driver {
	t.Helper()
	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  "crun",
		RootDir: rtRoot,
	})
	if err != nil {
		t.Fatal(err)
	}
	return drv
}
