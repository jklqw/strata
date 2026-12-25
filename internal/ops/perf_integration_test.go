//go:build integration

package ops

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/pkg/client"
)

const perfProjIDBase = 270000

func readProcMemAvailableMB() int64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				kb, pErr := strconv.ParseInt(f[1], 10, 64)
				if pErr == nil {
					return kb / 1024
				}
			}
		}
	}
	return 0
}

func readCgroupMemCurrentBytes(sandboxID string) int64 {
	p := filepath.Join("/sys/fs/cgroup/strata.slice", sandboxID+".scope", "memory.current")
	b, err := os.ReadFile(p) // #nosec G304 -- daemon cgroup v2 scope path
	if err != nil {
		return 0
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func percentile(sorted []time.Duration, pct int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := (len(sorted)*pct + 99) / 100
	if idx > 0 {
		idx--
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func TestS085PerfBenchmarksVM(t *testing.T) {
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
	workRoot, err := os.MkdirTemp("/var/lib/strata", "ops-perf-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })
	if err := os.Chmod(workRoot, 0o711); err != nil { // #nosec G302 -- 0711 required for crun traversal
		t.Fatal(err)
	}

	blobsDir := filepath.Join(workRoot, "blobs")
	rtRoot := filepath.Join(workRoot, "runtime")
	for _, d := range []string{blobsDir, rtRoot, filepath.Join(workRoot, "images", "ubuntu-24.04")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(workRoot, "images", "ubuntu-24.04", "1.0.1.json"), imgRaw, 0o644); err != nil { // #nosec G306 -- public image manifest JSON
		t.Fatal(err)
	}
	dstLayer := filepath.Join(workRoot, "layers", imgMeta.BaseDigest)
	bindBaseLayerRO(t, filepath.Join(opsBaseCache, "layers", imgMeta.BaseDigest), dstLayer)

	var masterKey [32]byte
	if _, err := rand.Read(masterKey[:]); err != nil {
		t.Fatal(err)
	}
	masterPath := filepath.Join(workRoot, "master.key")
	if err := os.WriteFile(masterPath, masterKey[:], 0o600); err != nil {
		t.Fatal(err)
	}

	sockPath := filepath.Join(workRoot, "strata.sock")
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
keys:
  type: local
  local:
    master_key_file: %s
blobstore:
  type: localfs
  localfs:
    path: %s
`, workRoot, sockPath, rtRoot, perfProjIDBase, masterPath, blobsDir)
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
		t.Fatal(err)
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
		t.Fatalf("stratad not ready: %v\n%s", rErr, dLogs.String())
	}

	// Benchmark 1: Warm start latency (10 measured runs after 1 prime run).
	sb, err := cl.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "perf-owner",
		Name:     "perf-latency",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 512},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = cl.StopSandbox(ctx, sb.ID)
		_, _ = cl.DeleteSandbox(ctx, sb.ID, true)
	})
	if _, err := cl.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("prime start: %v", err)
	}
	if _, err := cl.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("prime stop: %v", err)
	}
	latencies := make([]time.Duration, 0, 10)
	for i := 0; i < 10; i++ {
		t0 := time.Now()
		if _, sErr := cl.StartSandbox(ctx, sb.ID); sErr != nil {
			t.Fatalf("warm start %d: %v", i, sErr)
		}
		latencies = append(latencies, time.Since(t0))
		if _, stErr := cl.StopSandbox(ctx, sb.ID); stErr != nil {
			t.Fatalf("warm stop %d: %v", i, stErr)
		}
	}
	slices.Sort(latencies)
	t.Logf("PERF_WARM_START: runs=10 p50=%s p95=%s p99=%s max=%s",
		percentile(latencies, 50).Round(time.Millisecond),
		percentile(latencies, 95).Round(time.Millisecond),
		percentile(latencies, 99).Round(time.Millisecond),
		latencies[len(latencies)-1].Round(time.Millisecond),
	)

	// Benchmark 2: Checkpoint (32 MiB initial + 64 KiB incremental) and cold hydrate throughput.
	if _, err := cl.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	const payloadMiB = 32
	if res, eErr := cl.Exec(ctx, sb.ID, client.ExecRequest{
		Cmd: []string{"python3", "-c", fmt.Sprintf("import os\nwith open('/home/alice/data.bin','wb') as f:\n  for _ in range(%d): f.write(os.urandom(1<<20))\n", payloadMiB)},
	}); eErr != nil || res.ExitCode != 0 {
		t.Fatalf("write 32MiB payload failed: res=%+v err=%v", res, eErr)
	}
	t0 := time.Now()
	job1, err := cl.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{Scope: "both", Label: "perf-init"}, "perf-cp-1")
	if err != nil {
		t.Fatalf("create initial checkpoint: %v", err)
	}
	j1, err := cl.WaitJob(ctx, job1.JobID, 200*time.Millisecond, nil)
	if err != nil || j1.Status != "completed" {
		t.Fatalf("wait initial checkpoint: job=%+v err=%v", j1, err)
	}
	cp1Dur := time.Since(t0)

	// Modify 64 KiB in the existing 32 MiB file.
	if res, eErr := cl.Exec(ctx, sb.ID, client.ExecRequest{
		Cmd: []string{"python3", "-c", "import os\nwith open('/home/alice/data.bin','r+b') as f:\n  f.seek(4<<20); f.write(os.urandom(64<<10))\n"},
	}); eErr != nil || res.ExitCode != 0 {
		t.Fatalf("modify 64KiB failed: res=%+v err=%v", res, eErr)
	}
	t1 := time.Now()
	job2, err := cl.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{Scope: "both", Label: "perf-inc"}, "perf-cp-2")
	if err != nil {
		t.Fatalf("create incremental checkpoint: %v", err)
	}
	j2, err := cl.WaitJob(ctx, job2.JobID, 200*time.Millisecond, nil)
	if err != nil || j2.Status != "completed" {
		t.Fatalf("wait incremental checkpoint: job=%+v err=%v", j2, err)
	}
	cp2Dur := time.Since(t1)

	var r1, r2 struct {
		BytesUploaded int64 `json:"bytes_uploaded"`
	}
	_ = json.Unmarshal(j1.Result, &r1)
	_ = json.Unmarshal(j2.Result, &r2)
	initUploaded, incUploaded := r1.BytesUploaded, r2.BytesUploaded
	if _, err := cl.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.EvictSandbox(ctx, sb.ID, nil); err != nil {
		t.Fatalf("evict: %v", err)
	}
	t2 := time.Now()
	if _, err := cl.HydrateSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("hydrate: %v", err)
	}
	hydDur := time.Since(t2)
	initMBps := float64(payloadMiB) / cp1Dur.Seconds()
	hydMBps := float64(payloadMiB) / hydDur.Seconds()
	t.Logf("PERF_CHECKPOINT: payload=%dMiB init_wall=%s init_uploaded=%dB init_rate=%.2fMiB/s inc_wall=%s inc_uploaded=%dB hydrate_wall=%s hydrate_rate=%.2fMiB/s",
		payloadMiB, cp1Dur.Round(time.Millisecond), initUploaded, initMBps, cp2Dur.Round(time.Millisecond), incUploaded, hydDur.Round(time.Millisecond), hydMBps)
	if _, err := cl.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatal(err)
	}

	// Benchmark 3: Idle sandbox density (N = 1, 5, 10, 20).
	baseAvail := readProcMemAvailableMB()
	const maxN = 20
	ids := make([]string, 0, maxN)
	checkpoints := map[int]bool{1: true, 5: true, 10: true, 20: true}
	for i := 1; i <= maxN; i++ {
		dsb, cErr := cl.CreateSandbox(ctx, client.CreateSandboxRequest{
			OwnerID:  "perf-density",
			Name:     fmt.Sprintf("den-%02d", i),
			Username: "alice",
			Image:    "ubuntu-24.04@1.0.1",
			Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 250, PIDs: 128, DiskMB: 256},
		})
		if cErr != nil {
			t.Fatalf("create density sandbox %d: %v", i, cErr)
		}
		ids = append(ids, dsb.ID)
		if _, sErr := cl.StartSandbox(ctx, dsb.ID); sErr != nil {
			t.Fatalf("start density sandbox %d: %v", i, sErr)
		}
		if checkpoints[i] {
			time.Sleep(300 * time.Millisecond)
			var sumCG int64
			for _, id := range ids {
				sumCG += readCgroupMemCurrentBytes(id)
			}
			avgMiB := float64(sumCG) / float64(i) / (1024 * 1024)
			deltaHost := baseAvail - readProcMemAvailableMB()
			proj16G := 0
			if deltaHost > 0 {
				perSB := float64(deltaHost) / float64(i)
				proj16G = int((16384.0 * 0.85) / perSB)
			}
			t.Logf("PERF_DENSITY: N=%d stratad_VmHWM=%s host_delta_MiB=%d avg_cgroup_MiB=%.2f proj_16GiB=%d",
				i, vmHWMMB(dCmd.Process.Pid), deltaHost, avgMiB, proj16G)
		}
	}
	for _, id := range ids {
		if _, err := cl.StopSandbox(ctx, id); err != nil {
			t.Fatalf("stop density sandbox %s: %v", id, err)
		}
		if _, err := cl.DeleteSandbox(ctx, id, true); err != nil {
			t.Fatalf("purge density sandbox %s: %v", id, err)
		}
	}

	_ = dCmd.Process.Signal(syscall.SIGTERM)
	_ = dCmd.Wait()
	_ = exec.CommandContext(ctx, "umount", dstLayer).Run()
	h.AssertClean(t)
}
