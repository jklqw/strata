//go:build integration

package ops

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/pkg/client"
)

const (
	opsProjIDBase = 265000
	opsBaseCache  = "/var/lib/strata/cache/itest-ubuntu2404"
)

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free loopback port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func bindBaseLayerRO(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dst, err)
	}
	if err := exec.CommandContext(context.Background(), "mount", "--bind", src, dst).Run(); err != nil {
		t.Fatalf("bind mount %s -> %s: %v", src, dst, err)
	}
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "umount", dst).Run()
	})
	if err := exec.CommandContext(context.Background(), "mount", "-o", "remount,ro,bind", dst).Run(); err != nil {
		t.Fatalf("remount ro %s: %v", dst, err)
	}
}

func vmHWMMB(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "VmHWM:"))
		}
	}
	return "unknown"
}

func readHostMemMB(t *testing.T) int64 {
	t.Helper()
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		t.Fatalf("read /proc/meminfo: %v", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, pErr := strconv.ParseInt(fields[1], 10, 64)
				if pErr == nil && kb > 0 {
					return kb / 1024
				}
			}
		}
	}
	t.Fatalf("MemTotal not found in /proc/meminfo")
	return 0
}

func readCgroupFile(t *testing.T, sandboxID, name string) string {
	t.Helper()
	p := filepath.Join("/sys/fs/cgroup/strata.slice", sandboxID+".scope", name)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return strings.TrimSpace(string(b))
}

func TestOpsSuiteAnd50SandboxChurnSoakVM(t *testing.T) {
	h := testharness.Require(t)
	imgJSONPath := filepath.Join(opsBaseCache, "images", "ubuntu-24.04", "1.0.1.json")
	imgRaw, err := os.ReadFile(imgJSONPath)
	if err != nil {
		t.Skipf("cached base image missing at %s: %v", opsBaseCache, err)
	}
	var imgMeta struct {
		BaseDigest string `json:"base_digest"`
	}
	if err := json.Unmarshal(imgRaw, &imgMeta); err != nil || imgMeta.BaseDigest == "" {
		t.Fatalf("parse cached base image manifest: %v", err)
	}

	ctx := context.Background()
	workRoot, err := os.MkdirTemp("/var/lib/strata", "ops-itest-*")
	if err != nil {
		t.Fatalf("mkdirtemp on XFS: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })
	if err := os.Chmod(workRoot, 0o711); err != nil {
		t.Fatalf("chmod workRoot: %v", err)
	}

	blobsDir := filepath.Join(workRoot, "blobs")
	rtRoot := filepath.Join(workRoot, "runtime")
	for _, d := range []string{blobsDir, rtRoot, filepath.Join(workRoot, "images", "ubuntu-24.04")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Copy image manifest and bind-mount the immutable sealed base layer read-only.
	if err := os.WriteFile(filepath.Join(workRoot, "images", "ubuntu-24.04", "1.0.1.json"), imgRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	dstLayer := filepath.Join(workRoot, "layers", imgMeta.BaseDigest)
	bindBaseLayerRO(t,
		filepath.Join(opsBaseCache, "layers", imgMeta.BaseDigest),
		dstLayer,
	)

	var masterKey [32]byte
	if _, err := rand.Read(masterKey[:]); err != nil {
		t.Fatal(err)
	}
	masterPath := filepath.Join(workRoot, "master.key")
	if err := os.WriteFile(masterPath, masterKey[:], 0o600); err != nil {
		t.Fatal(err)
	}

	sockPath := filepath.Join(workRoot, "strata.sock")
	metricsAddr := freeLoopbackAddr(t)
	cfgPath := filepath.Join(workRoot, "config.yaml")
	cfgYAML := fmt.Sprintf(`data_dir: %s
listen:
  unix: %s
  unix_group: ""
runtime:
  driver: crun
  root: %s
quota:
  mode: xfs-prjquota
  proj_id_base: %d
metrics:
  listen: %s
abuse:
  enabled: true
  cpu_pct: 50
  window: 4s
  cooldown: 10s
  auto_throttle: true
  throttle_cpu_millis: 200
keys:
  type: local
  local:
    master_key_file: %s
blobstore:
  type: localfs
  localfs:
    path: %s
`, workRoot, sockPath, rtRoot, opsProjIDBase, metricsAddr, masterPath, blobsDir)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	stratadBin := filepath.Join(t.TempDir(), "stratad")
	goBin := "/usr/local/go/bin/go"
	if _, sErr := os.Stat(goBin); sErr != nil {
		goBin = "go"
	}
	// #nosec G204 -- controlled test build of cmd/stratad
	buildCmd := exec.CommandContext(ctx, goBin, "build", "-o", stratadBin, "./cmd/stratad")
	buildCmd.Dir = repoRoot
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build stratad: %v\n%s", bErr, string(out))
	}

	var dLogs bytes.Buffer
	dCmd := exec.CommandContext(ctx, stratadBin, "--config", cfgPath)
	dCmd.Stdout = &dLogs
	dCmd.Stderr = &dLogs
	if err := dCmd.Start(); err != nil {
		t.Fatalf("start stratad: %v", err)
	}
	t.Cleanup(func() {
		_ = dCmd.Process.Signal(syscall.SIGTERM)
		_ = dCmd.Wait()
	})

	cl, err := client.New(client.Options{Host: sockPath, Timeout: 180 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		if _, rErr := cl.Readyz(ctx); rErr == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, rErr := cl.Readyz(ctx); rErr != nil {
		_ = dCmd.Process.Signal(syscall.SIGTERM)
		_ = dCmd.Wait()
		t.Fatalf("stratad did not become ready: %v\nlogs:\n%s", rErr, dLogs.String())
	}

	// 1. Stats + Prometheus /metrics check.
	sb, err := cl.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "ops-test-owner",
		Name:     "ops-stats",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 256},
	})
	if err != nil {
		t.Fatalf("create stats sandbox: %v", err)
	}
	if _, err := cl.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("start stats sandbox: %v", err)
	}
	// Wait briefly for one 5s collector tick.
	time.Sleep(6 * time.Second)
	stResp, err := cl.SandboxStats(ctx, sb.ID, 5)
	if err != nil || stResp.Latest == nil || stResp.Latest.MemCurrentBytes <= 0 {
		t.Fatalf("expected live stats sample with MemCurrentBytes > 0, got resp=%+v err=%v", stResp, err)
	}
	mReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+metricsAddr+"/metrics", nil)
	if err != nil {
		t.Fatalf("build /metrics request: %v", err)
	}
	mResp, err := http.DefaultClient.Do(mReq)
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics failed: resp=%v err=%v", mResp, err)
	}
	_ = mResp.Body.Close()

	if _, err := cl.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("stop stats sandbox: %v", err)
	}
	if _, err := cl.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("purge stats sandbox: %v", err)
	}

	// 1a. Live limits (PATCH memory_mb + pids without restart).
	t.Run("live_limits", func(t *testing.T) {
		lsb, err := cl.CreateSandbox(ctx, client.CreateSandboxRequest{
			OwnerID:  "ops-test-owner",
			Name:     "ops-live-limits",
			Username: "alice",
			Image:    "ubuntu-24.04@1.0.1",
			Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 256},
		})
		if err != nil {
			t.Fatalf("create live_limits sandbox: %v", err)
		}
		t.Cleanup(func() {
			_, _ = cl.StopSandbox(ctx, lsb.ID)
			_, _ = cl.DeleteSandbox(ctx, lsb.ID, true)
		})
		if _, err := cl.StartSandbox(ctx, lsb.ID); err != nil {
			t.Fatalf("start live_limits sandbox: %v", err)
		}
		updated := client.SandboxLimits{MemoryMB: 384, CPUMillis: 500, CPUBurstMillis: 1000, PIDs: 192, DiskMB: 256}
		if _, err := cl.UpdateSandbox(ctx, lsb.ID, client.UpdateSandboxRequest{Limits: &updated}); err != nil {
			t.Fatalf("PATCH live limits: %v", err)
		}
		wantMem := strconv.FormatInt(384*1024*1024, 10)
		if gotMem := readCgroupFile(t, lsb.ID, "memory.max"); gotMem != wantMem {
			t.Fatalf("memory.max = %q, want %q", gotMem, wantMem)
		}
		if gotPIDs := readCgroupFile(t, lsb.ID, "pids.max"); gotPIDs != "192" {
			t.Fatalf("pids.max = %q, want %q", gotPIDs, "192")
		}
	})

	// 1b. Freeze-on-idle & transparent auto-thaw on exec.
	t.Run("freeze_auto_thaw", func(t *testing.T) {
		fsb, err := cl.CreateSandbox(ctx, client.CreateSandboxRequest{
			OwnerID:  "ops-test-owner",
			Name:     "ops-freeze-thaw",
			Username: "alice",
			Image:    "ubuntu-24.04@1.0.1",
			Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 256},
		})
		if err != nil {
			t.Fatalf("create freeze_auto_thaw sandbox: %v", err)
		}
		t.Cleanup(func() {
			_, _ = cl.StopSandbox(ctx, fsb.ID)
			_, _ = cl.DeleteSandbox(ctx, fsb.ID, true)
		})
		if _, err := cl.StartSandbox(ctx, fsb.ID); err != nil {
			t.Fatalf("start freeze_auto_thaw sandbox: %v", err)
		}
		if _, err := cl.PauseSandbox(ctx, fsb.ID); err != nil {
			t.Fatalf("pause sandbox: %v", err)
		}
		if gotFreeze := readCgroupFile(t, fsb.ID, "cgroup.freeze"); gotFreeze != "1" {
			t.Fatalf("cgroup.freeze = %q, want 1", gotFreeze)
		}
		res, err := cl.Exec(ctx, fsb.ID, client.ExecRequest{Cmd: []string{"echo", "thawed"}})
		if err != nil {
			t.Fatalf("exec on paused sandbox (auto-thaw) failed: %v", err)
		}
		if res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "thawed") {
			t.Fatalf("unexpected auto-thaw exec result: exit=%d stdout=%q stderr=%q", res.ExitCode, string(res.Stdout), string(res.Stderr))
		}
		after, err := cl.GetSandbox(ctx, fsb.ID)
		if err != nil || after.State != "running" {
			t.Fatalf("expected sandbox running after auto-thaw, got %+v err=%v", after, err)
		}
	})

	// 1c. Idle auto-stop after final checkpoint while keep_alive sandbox stays running.
	t.Run("idle_auto_stop", func(t *testing.T) {
		idleSB, err := cl.CreateSandbox(ctx, client.CreateSandboxRequest{
			OwnerID:    "ops-test-owner",
			Name:       "ops-idle-stop",
			Username:   "alice",
			Image:      "ubuntu-24.04@1.0.1",
			Limits:     &client.SandboxLimits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 256},
			IdlePolicy: &client.SandboxIdlePolicy{StopAfterS: 3},
		})
		if err != nil {
			t.Fatalf("create idle sandbox: %v", err)
		}
		t.Cleanup(func() {
			_, _ = cl.StopSandbox(ctx, idleSB.ID)
			_, _ = cl.DeleteSandbox(ctx, idleSB.ID, true)
		})
		activeSB, err := cl.CreateSandbox(ctx, client.CreateSandboxRequest{
			OwnerID:    "ops-test-owner",
			Name:       "ops-idle-keepalive",
			Username:   "alice",
			Image:      "ubuntu-24.04@1.0.1",
			Limits:     &client.SandboxLimits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 256},
			IdlePolicy: &client.SandboxIdlePolicy{StopAfterS: 3},
			KeepAlive:  true,
		})
		if err != nil {
			t.Fatalf("create keepalive sandbox: %v", err)
		}
		t.Cleanup(func() {
			_, _ = cl.StopSandbox(ctx, activeSB.ID)
			_, _ = cl.DeleteSandbox(ctx, activeSB.ID, true)
		})
		if _, err := cl.StartSandbox(ctx, idleSB.ID); err != nil {
			t.Fatalf("start idle sandbox: %v", err)
		}
		if _, err := cl.StartSandbox(ctx, activeSB.ID); err != nil {
			t.Fatalf("start keepalive sandbox: %v", err)
		}
		deadline := time.Now().Add(45 * time.Second)
		stopped := false
		for time.Now().Before(deadline) {
			cur, gErr := cl.GetSandbox(ctx, idleSB.ID)
			if gErr == nil && cur.State == "stopped" {
				stopped = true
				break
			}
			time.Sleep(1 * time.Second)
		}
		if !stopped {
			cur, _ := cl.GetSandbox(ctx, idleSB.ID)
			st, _ := cl.SandboxStats(ctx, idleSB.ID, 3)
			t.Fatalf("idle sandbox did not auto-stop within 45s (state=%+v stats=%+v)\nlogs:\n%s", cur, st, dLogs.String())
		}
		cps, err := cl.ListCheckpoints(ctx, idleSB.ID, "")
		if err != nil || len(cps) == 0 {
			t.Fatalf("expected final checkpoint for auto-stopped idle sandbox, got len=%d err=%v", len(cps), err)
		}
		activeCur, err := cl.GetSandbox(ctx, activeSB.ID)
		if err != nil || activeCur.State != "running" {
			t.Fatalf("expected keep_alive sandbox to remain running, got %+v err=%v", activeCur, err)
		}
	})

	// 1d. OOM event and diagnostics history.
	t.Run("oom", func(t *testing.T) {
		osb, err := cl.CreateSandbox(ctx, client.CreateSandboxRequest{
			OwnerID:  "ops-test-owner",
			Name:     "ops-oom",
			Username: "alice",
			Image:    "ubuntu-24.04@1.0.1",
			Limits:   &client.SandboxLimits{MemoryMB: 64, CPUMillis: 500, PIDs: 64, DiskMB: 256},
		})
		if err != nil {
			t.Fatalf("create oom sandbox: %v", err)
		}
		t.Cleanup(func() {
			_, _ = cl.StopSandbox(ctx, osb.ID)
			_, _ = cl.DeleteSandbox(ctx, osb.ID, true)
		})
		if _, err := cl.StartSandbox(ctx, osb.ID); err != nil {
			t.Fatalf("start oom sandbox: %v", err)
		}
		var sawOOMEvent atomic.Bool
		evCtx, evCancel := context.WithCancel(ctx)
		evDone := make(chan struct{})
		go func() {
			defer close(evDone)
			_ = cl.StreamEvents(evCtx, client.EventStreamOptions{SandboxID: osb.ID}, func(ev client.Event) error {
				if ev.Type == "sandbox.oom" {
					sawOOMEvent.Store(true)
					evCancel()
				}
				return nil
			})
		}()
		time.Sleep(250 * time.Millisecond)
		// Deliberately exceed the 64 MiB hard limit without using a shell string.
		// Fault memory concurrently across threads so we cross memory.max promptly instead of stalling on memory.high throttling.
		execRes, execErr := cl.Exec(ctx, osb.ID, client.ExecRequest{
			Cmd: []string{"python3", "-c", "import threading,time; buf=[]; fn=lambda: buf.append(b'x'*(16<<20)); ts=[threading.Thread(target=fn) for _ in range(12)]; [t.start() for t in ts]; [t.join() for t in ts]; time.sleep(5)"},
		})

		type oomResp struct {
			Events []struct {
				OOMCount     int64 `json:"oom_count"`
				OOMKillCount int64 `json:"oom_kill_count"`
			} `json:"events"`
		}
		var gotOOM oomResp
		oomDeadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(oomDeadline) {
			if err := cl.DoJSON(ctx, http.MethodGet, "/v1/sandboxes/"+osb.ID+"/oom", nil, &gotOOM); err == nil && len(gotOOM.Events) > 0 {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		evCancel()
		<-evDone

		if len(gotOOM.Events) == 0 || (gotOOM.Events[0].OOMKillCount <= 0 && gotOOM.Events[0].OOMCount <= 0) {
			memEv := ""
			if p, pErr := os.ReadFile(filepath.Join("/sys/fs/cgroup/strata.slice", osb.ID+".scope", "memory.events")); pErr == nil {
				memEv = string(p)
			}
			t.Fatalf("expected OOM history event from GET /v1/sandboxes/%s/oom, got %+v (exec=%+v execErr=%v mem.events=%q)\nlogs:\n%s",
				osb.ID, gotOOM, execRes, execErr, memEv, dLogs.String())
		}
		if !sawOOMEvent.Load() {
			t.Fatalf("expected sandbox.oom SSE event for %s", osb.ID)
		}
	})

	// 1e. Abuse detection: real CPU burner triggers abuse.suspect + auto-throttle; benign sandbox triggers 0 events.
	t.Run("abuse_cpu_burner", func(t *testing.T) {
		benignSB, err := cl.CreateSandbox(ctx, client.CreateSandboxRequest{
			OwnerID:  "ops-abuse-owner",
			Name:     "ops-abuse-benign",
			Username: "alice",
			Image:    "ubuntu-24.04@1.0.1",
			Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 1000, PIDs: 128, DiskMB: 256},
		})
		if err != nil {
			t.Fatalf("create benign sandbox: %v", err)
		}
		t.Cleanup(func() {
			_, _ = cl.StopSandbox(ctx, benignSB.ID)
			_, _ = cl.DeleteSandbox(ctx, benignSB.ID, true)
		})
		burnerSB, err := cl.CreateSandbox(ctx, client.CreateSandboxRequest{
			OwnerID:  "ops-abuse-owner",
			Name:     "ops-abuse-burner",
			Username: "alice",
			Image:    "ubuntu-24.04@1.0.1",
			Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 1000, PIDs: 128, DiskMB: 256},
		})
		if err != nil {
			t.Fatalf("create burner sandbox: %v", err)
		}
		t.Cleanup(func() {
			_, _ = cl.StopSandbox(ctx, burnerSB.ID)
			_, _ = cl.DeleteSandbox(ctx, burnerSB.ID, true)
		})
		if _, err := cl.StartSandbox(ctx, benignSB.ID); err != nil {
			t.Fatalf("start benign sandbox: %v", err)
		}
		if _, err := cl.StartSandbox(ctx, burnerSB.ID); err != nil {
			t.Fatalf("start burner sandbox: %v", err)
		}

		var burnerAbuse, benignAbuse atomic.Bool
		evCtx, evCancel := context.WithCancel(ctx)
		evDone := make(chan struct{})
		go func() {
			defer close(evDone)
			_ = cl.StreamEvents(evCtx, client.EventStreamOptions{OwnerID: "ops-abuse-owner"}, func(ev client.Event) error {
				if ev.Type == "abuse.suspect" {
					switch ev.SandboxID {
					case burnerSB.ID:
						burnerAbuse.Store(true)
					case benignSB.ID:
						benignAbuse.Store(true)
					}
				}
				return nil
			})
		}()
		time.Sleep(250 * time.Millisecond)

		// Run a 35s pure-Python CPU burn (no shell string).
		burnCtx, burnCancel := context.WithCancel(ctx)
		burnDone := make(chan struct{})
		go func() {
			defer close(burnDone)
			_, _ = cl.Exec(burnCtx, burnerSB.ID, client.ExecRequest{
				Cmd: []string{"python3", "-c", "import time; end=time.time()+35\nwhile time.time()<end: pass"},
			})
		}()

		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			if burnerAbuse.Load() {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		burnCancel()
		evCancel()
		<-evDone
		<-burnDone

		if !burnerAbuse.Load() {
			t.Fatalf("expected abuse.suspect event for CPU burner %s", burnerSB.ID)
		}
		if benignAbuse.Load() {
			t.Fatalf("unexpected abuse.suspect event for benign sandbox %s", benignSB.ID)
		}
		if gotCPU := readCgroupFile(t, burnerSB.ID, "cpu.max"); !strings.HasPrefix(gotCPU, "20000 ") {
			t.Fatalf("expected auto-throttled cpu.max prefix '20000 ', got %q", gotCPU)
		}
	})

	// 2. 50-sandbox churn soak (10 waves x 5 sandboxes = 50 full lifecycles).
	start := time.Now()
	const waves, width = 10, 5
	for w := 0; w < waves; w++ {
		ids := make([]string, 0, width)
		for i := 0; i < width; i++ {
			name := fmt.Sprintf("soak-w%d-s%d", w, i)
			sbx, cErr := cl.CreateSandbox(ctx, client.CreateSandboxRequest{
				OwnerID:  "ops-soak-owner",
				Name:     name,
				Username: "alice",
				Image:    "ubuntu-24.04@1.0.1",
				Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 250, PIDs: 128, DiskMB: 256},
			})
			if cErr != nil {
				t.Fatalf("wave %d create %s: %v", w, name, cErr)
			}
			ids = append(ids, sbx.ID)
			if _, sErr := cl.StartSandbox(ctx, sbx.ID); sErr != nil {
				t.Fatalf("wave %d start %s: %v", w, sbx.ID, sErr)
			}
		}
		if _, lErr := cl.ListStats(ctx, "ops-soak-owner"); lErr != nil {
			t.Fatalf("wave %d ListStats: %v", w, lErr)
		}
		for _, id := range ids {
			if _, spErr := cl.StopSandbox(ctx, id); spErr != nil {
				t.Fatalf("wave %d stop %s: %v", w, id, spErr)
			}
			if _, rmErr := cl.DeleteSandbox(ctx, id, true); rmErr != nil {
				t.Fatalf("wave %d purge %s: %v", w, id, rmErr)
			}
		}
	}
	t.Logf("SOAK_50_COMPLETE: cycles=%d wall=%s stratad_VmHWM=%s", waves*width, time.Since(start).Round(time.Millisecond), vmHWMMB(dCmd.Process.Pid))

	// Explicit graceful stop of main daemon before admission subtest (avoids 10.88.0.1:53 conflict).
	_ = dCmd.Process.Signal(syscall.SIGTERM)
	_ = dCmd.Wait()

	// Admission control: 409 capacity_exceeded with same-owner candidates.
	t.Run("admission", func(t *testing.T) {
		hostMem := readHostMemMB(t)
		ratio := 400.0 / float64(hostMem)
		if ratio < 0.02 {
			ratio = 0.02
		}
		if ratio > 0.9 {
			ratio = 0.9
		}
		admRoot, err := os.MkdirTemp("/var/lib/strata", "ops-adm-*")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(admRoot, 0o711); err != nil {
			t.Fatal(err)
		}
		admBlobs := filepath.Join(admRoot, "blobs")
		admRT := filepath.Join(admRoot, "runtime")
		for _, d := range []string{admBlobs, admRT, filepath.Join(admRoot, "images", "ubuntu-24.04")} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(admRoot, "images", "ubuntu-24.04", "1.0.1.json"), imgRaw, 0o644); err != nil {
			t.Fatal(err)
		}
		admLayer := filepath.Join(admRoot, "layers", imgMeta.BaseDigest)
		bindBaseLayerRO(t, filepath.Join(opsBaseCache, "layers", imgMeta.BaseDigest), admLayer)
		t.Cleanup(func() {
			_ = exec.CommandContext(ctx, "umount", admLayer).Run()
			_ = os.RemoveAll(admRoot)
		})

		var admKey [32]byte
		if _, err := rand.Read(admKey[:]); err != nil {
			t.Fatal(err)
		}
		admKeyPath := filepath.Join(admRoot, "master.key")
		if err := os.WriteFile(admKeyPath, admKey[:], 0o600); err != nil {
			t.Fatal(err)
		}
		admSock := filepath.Join(admRoot, "strata.sock")
		admCfg := filepath.Join(admRoot, "config.yaml")
		admYAML := fmt.Sprintf(`data_dir: %s
listen:
  unix: %s
  unix_group: ""
runtime:
  driver: crun
  root: %s
quota:
  mode: xfs-prjquota
  proj_id_base: %d
sched:
  mem_commit_ratio: %.4f
keys:
  type: local
  local:
    master_key_file: %s
blobstore:
  type: localfs
  localfs:
    path: %s
`, admRoot, admSock, admRT, opsProjIDBase+500, ratio, admKeyPath, admBlobs)
		if err := os.WriteFile(admCfg, []byte(admYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		var admLogs bytes.Buffer
		admCmd := exec.CommandContext(ctx, stratadBin, "--config", admCfg)
		admCmd.Stdout = &admLogs
		admCmd.Stderr = &admLogs
		if err := admCmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = admCmd.Process.Signal(syscall.SIGTERM)
			_ = admCmd.Wait()
		})
		acl, err := client.New(client.Options{Host: admSock, Timeout: 180 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 300; i++ {
			if _, rErr := acl.Readyz(ctx); rErr == nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if _, rErr := acl.Readyz(ctx); rErr != nil {
			_ = admCmd.Process.Signal(syscall.SIGTERM)
			_ = admCmd.Wait()
			t.Fatalf("admission stratad not ready: %v\n%s", rErr, admLogs.String())
		}
		a1, err := acl.CreateSandbox(ctx, client.CreateSandboxRequest{
			OwnerID:  "ops-adm-owner",
			Name:     "adm-1",
			Username: "alice",
			Image:    "ubuntu-24.04@1.0.1",
			Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 256},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = acl.StopSandbox(ctx, a1.ID)
			_, _ = acl.DeleteSandbox(ctx, a1.ID, true)
		})
		a2, err := acl.CreateSandbox(ctx, client.CreateSandboxRequest{
			OwnerID:  "ops-adm-owner",
			Name:     "adm-2",
			Username: "alice",
			Image:    "ubuntu-24.04@1.0.1",
			Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 256},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = acl.DeleteSandbox(ctx, a2.ID, true)
		})
		if _, err := acl.StartSandbox(ctx, a1.ID); err != nil {
			t.Fatalf("start a1 failed: %v", err)
		}
		_, err = acl.StartSandbox(ctx, a2.ID)
		if err == nil {
			t.Fatal("expected 409 capacity_exceeded starting a2 beyond ~400 MiB budget")
		}
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict || apiErr.Code != "capacity_exceeded" {
			t.Fatalf("expected HTTP 409 capacity_exceeded APIError, got: %v", err)
		}
		detBytes, _ := json.Marshal(apiErr.Details)
		if !strings.Contains(string(detBytes), a1.ID) {
			t.Fatalf("expected capacity_exceeded details to contain candidate %s, got: %s", a1.ID, string(detBytes))
		}
	})

	_ = exec.CommandContext(ctx, "umount", dstLayer).Run()
	h.AssertClean(t)
}
