//go:build integration

package ops

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	for i := 0; i < 150; i++ {
		if _, rErr := cl.Readyz(ctx); rErr == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, rErr := cl.Readyz(ctx); rErr != nil {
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

	// Explicit graceful stop and unmount test fixture bind before leak check.
	_ = dCmd.Process.Signal(syscall.SIGTERM)
	_ = dCmd.Wait()
	_ = exec.CommandContext(ctx, "umount", dstLayer).Run()
	h.AssertClean(t)
}
