//go:build integration && linux

package runtime_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	stratalog "github.com/jklqw/strata/internal/log"
	"github.com/jklqw/strata/internal/logs"
	stratanet "github.com/jklqw/strata/internal/net"
	"github.com/jklqw/strata/internal/nft"
	"github.com/jklqw/strata/internal/overlay"
	strataports "github.com/jklqw/strata/internal/ports"
	stratapty "github.com/jklqw/strata/internal/pty"
	"github.com/jklqw/strata/internal/quota"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
	"github.com/jklqw/strata/pkg/client"
)

type s046LimitsApplier struct {
	cg  sandbox.LiveLimitsApplier
	net sandbox.LiveLimitsApplier
}

func (a s046LimitsApplier) ApplyLimits(ctx context.Context, sandboxID string, limits sandbox.Limits) error {
	var errs []error
	if a.cg != nil {
		if err := a.cg.ApplyLimits(ctx, sandboxID, limits); err != nil {
			errs = append(errs, err)
		}
	}
	if a.net != nil {
		if err := a.net.ApplyLimits(ctx, sandboxID, limits); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func setupWorkRootWithCachedImages(t *testing.T, prefix string) string {
	t.Helper()
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), prefix)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	layersDst := filepath.Join(workRoot, "layers")
	imagesDst := filepath.Join(workRoot, "images")
	tmpDst := filepath.Join(workRoot, "tmp")
	rtRoot := filepath.Join(workRoot, "runtime")
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{layersDst, 0o755},
		{imagesDst, 0o755},
		{tmpDst, 0o700},
		{rtRoot, 0o700},
	} {
		if mkErr := os.MkdirAll(d.path, d.mode); mkErr != nil {
			t.Fatal(mkErr)
		}
		_ = os.Chmod(d.path, d.mode)
	}

	if err := syscall.Mount(filepath.Join(cachedUbuntuDataDir, "layers"), layersDst, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind mount layers: %v", err)
	}
	if err := syscall.Mount("", layersDst, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, ""); err != nil {
		_ = syscall.Unmount(layersDst, syscall.MNT_DETACH)
		t.Fatalf("remount ro layers: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(layersDst, syscall.MNT_DETACH) })

	if err := syscall.Mount(filepath.Join(cachedUbuntuDataDir, "images"), imagesDst, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind mount images: %v", err)
	}
	if err := syscall.Mount("", imagesDst, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, ""); err != nil {
		t.Fatalf("remount ro images: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(imagesDst, syscall.MNT_DETACH) })

	return workRoot
}

func TestS046LifecycleAptPersistenceLimitsIsolationHomeAndKill9VM(t *testing.T) {
	h := testharness.Require(t)
	_ = h

	workRoot := setupWorkRootWithCachedImages(t, "itest-s046-e2e-*")
	rtRoot := filepath.Join(workRoot, "runtime")
	sockPath := filepath.Join(workRoot, "strata.sock")
	cfgPath := filepath.Join(workRoot, "config.yaml")
	cfgYAML := fmt.Sprintf(
		"data_dir: %s\nlisten:\n  unix: %s\n  unix_group: \"\"\nruntime:\n  driver: crun\n  root: %s\nquota:\n  mode: xfs-prjquota\n  proj_id_base: 215000\n",
		workRoot, sockPath, rtRoot,
	)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	stratadBin := filepath.Join(t.TempDir(), "stratad")
	// #nosec G204 -- controlled test build of cmd/stratad
	buildCmd := exec.CommandContext(ctx, resolveGoBinary(), "build", "-o", stratadBin, "./cmd/stratad")
	buildCmd.Dir = repoRoot
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build stratad failed: %v\n%s", bErr, string(out))
	}

	daemonLogPath := filepath.Join(workRoot, "stratad.log")
	var (
		procMu     sync.Mutex
		activeCmd  *exec.Cmd
		activeWait chan error
	)

	startDaemon := func() {
		logF, oErr := os.OpenFile(daemonLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if oErr != nil {
			t.Fatal(oErr)
		}
		// #nosec G204 -- controlled stratad binary built in this test
		cmd := exec.CommandContext(ctx, stratadBin, "-config", cfgPath)
		cmd.Stdout = logF
		cmd.Stderr = logF
		if sErr := cmd.Start(); sErr != nil {
			_ = logF.Close()
			t.Fatalf("start stratad: %v", sErr)
		}
		waitCh := make(chan error, 1)
		go func() {
			err := cmd.Wait()
			_ = logF.Close()
			waitCh <- err
			close(waitCh)
		}()
		procMu.Lock()
		activeCmd = cmd
		activeWait = waitCh
		procMu.Unlock()

		c, cErr := client.New(client.Options{Host: sockPath, Timeout: 5 * time.Second})
		if cErr != nil {
			t.Fatal(cErr)
		}
		deadline := time.Now().Add(35 * time.Second)
		for time.Now().Before(deadline) {
			if _, rErr := c.Readyz(ctx); rErr == nil {
				return
			}
			select {
			case wErr := <-waitCh:
				logBytes, _ := os.ReadFile(daemonLogPath)
				t.Fatalf("stratad exited early (%v):\n%s", wErr, string(logBytes))
			default:
			}
			time.Sleep(100 * time.Millisecond)
		}
		logBytes, _ := os.ReadFile(daemonLogPath)
		t.Fatalf("stratad readyz timeout:\n%s", string(logBytes))
	}

	stopDaemon := func(sig syscall.Signal) {
		procMu.Lock()
		cmd := activeCmd
		waitCh := activeWait
		activeCmd = nil
		activeWait = nil
		procMu.Unlock()
		if cmd == nil || cmd.Process == nil {
			return
		}
		_ = cmd.Process.Signal(sig)
		select {
		case wErr := <-waitCh:
			if wErr != nil && sig != syscall.SIGKILL {
				t.Logf("stratad exited on %s: %v", sig, wErr)
			}
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			if wErr := <-waitCh; wErr != nil {
				t.Logf("stratad exited after SIGKILL: %v", wErr)
			}
		}
	}

	t.Cleanup(func() {
		stopDaemon(syscall.SIGTERM)
	})

	startDaemon()
	cli, err := client.New(client.Options{Host: sockPath, Timeout: 120 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	// Host TCP listener bound on 0.0.0.0 for mutual host-isolation checks.
	var lc net.ListenConfig
	hostLn, err := lc.Listen(ctx, "tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen host tcp: %v", err)
	}
	defer func() { _ = hostLn.Close() }()
	hostPort := hostLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aErr := hostLn.Accept()
			if aErr != nil {
				return
			}
			_, _ = c.Write([]byte("HOST_SECRET_BANNER\n"))
			_ = c.Close()
		}
	}()

	// 1. Create + Start alice; verify UID/sudo parity and real apt-get install persistence.
	alice, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_s046",
		Name:     "alice-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:       256,
			CPUMillis:      500,
			CPUBurstMillis: 1000,
			PIDs:           128,
			DiskMB:         256,
			NetEgressKBps:  50000,
		},
	})
	if err != nil {
		t.Fatalf("CreateSandbox alice: %v", err)
	}
	t.Cleanup(func() {
		_, _ = cli.StopSandbox(context.Background(), alice.ID)
		_, _ = cli.DeleteSandbox(context.Background(), alice.ID, true)
	})

	if _, err = cli.StartSandbox(ctx, alice.ID); err != nil {
		t.Fatalf("StartSandbox alice: %v", err)
	}

	res, err := cli.Exec(ctx, alice.ID, client.ExecRequest{
		Cmd: []string{"/bin/sh", "-c", "id -un && id -u && sudo -n id -u"},
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("alice identity/sudo check failed: res=%+v err=%v", res, err)
	}
	lines := strings.Fields(strings.TrimSpace(string(res.Stdout)))
	if len(lines) != 3 || lines[0] != "alice" || lines[1] != "10000" || lines[2] != "0" {
		t.Fatalf("unexpected identity/sudo output: %q", string(res.Stdout))
	}

	// Real apt-get update && install small package (jq) over live NATed sandbox network.
	if err := testharness.InstallAptPackages(ctx, func(eCtx context.Context, user string, timeoutS int, cmd []string) (int, []byte, []byte, error) {
		res, eErr := cli.Exec(eCtx, alice.ID, client.ExecRequest{User: user, TimeoutS: timeoutS, Cmd: cmd})
		return res.ExitCode, res.Stdout, res.Stderr, eErr
	}, "jq"); err != nil {
		t.Fatalf("real apt-get install jq failed: %v", err)
	}
	aptRes, err := cli.Exec(ctx, alice.ID, client.ExecRequest{
		User:     "root",
		TimeoutS: testharness.DefaultAptTimeoutS,
		Cmd:      []string{"/usr/bin/jq", "-n", "1+2"},
	})
	if err != nil || aptRes.ExitCode != 0 || strings.TrimSpace(string(aptRes.Stdout)) != "3" {
		t.Fatalf("real jq check failed: exit=%d err=%v stdout=%q stderr=%q", aptRes.ExitCode, err, string(aptRes.Stdout), string(aptRes.Stderr))
	}

	// Persistence across stop/start.
	if _, err := cli.StopSandbox(ctx, alice.ID); err != nil {
		t.Fatalf("StopSandbox alice: %v", err)
	}
	if _, err = cli.StartSandbox(ctx, alice.ID); err != nil {
		upperPath := filepath.Join(workRoot, "sandboxes", alice.ID, "upper")
		var st syscall.Stat_t
		_ = syscall.Stat(upperPath, &st)
		ents, _ := os.ReadDir(upperPath)
		var names []string
		for _, e := range ents {
			var est syscall.Stat_t
			_ = syscall.Lstat(filepath.Join(upperPath, e.Name()), &est)
			names = append(names, fmt.Sprintf("%s(%o:%d:%d)", e.Name(), est.Mode, est.Uid, est.Gid))
		}
		t.Fatalf("re-StartSandbox alice: %v (upper mode=%o uid=%d gid=%d entries=%v)", err, st.Mode, st.Uid, st.Gid, names)
	}
	persistRes, err := cli.Exec(ctx, alice.ID, client.ExecRequest{
		Cmd: []string{"/usr/bin/jq", "-n", "2+3"},
	})
	if err != nil || persistRes.ExitCode != 0 || strings.TrimSpace(string(persistRes.Stdout)) != "5" {
		t.Fatalf("apt-installed jq did not persist across stop/start: res=%+v err=%v", persistRes, err)
	}

	// Pause / Resume / Restart lifecycle check.
	if st, pErr := cli.PauseSandbox(ctx, alice.ID); pErr != nil || st.State != "paused" {
		t.Fatalf("PauseSandbox: st=%+v err=%v", st, pErr)
	}
	if st, rErr := cli.ResumeSandbox(ctx, alice.ID); rErr != nil || st.State != "running" {
		t.Fatalf("ResumeSandbox: st=%+v err=%v", st, rErr)
	}
	if st, rsErr := cli.RestartSandbox(ctx, alice.ID); rsErr != nil || st.State != "running" {
		t.Fatalf("RestartSandbox: st=%+v err=%v", st, rsErr)
	}

	// 2. Bidirectional Home API consistency.
	mkdirTrue := true
	if _, err := cli.PutHomeFile(ctx, alice.ID, "sync/from_api.txt", strings.NewReader("API_PAYLOAD"), client.HomePutOptions{Mkdirs: &mkdirTrue, Mode: "0640"}); err != nil {
		t.Fatalf("PutHomeFile: %v", err)
	}
	inBoxRead, err := cli.Exec(ctx, alice.ID, client.ExecRequest{
		Cmd: []string{"/bin/sh", "-c", "cat /home/alice/sync/from_api.txt && printf '|%s' \"$(stat -c '%U:%G' /home/alice/sync/from_api.txt)\" && printf 'SANDBOX_PAYLOAD' > /home/alice/sync/from_box.txt"},
	})
	if err != nil || inBoxRead.ExitCode != 0 || string(inBoxRead.Stdout) != "API_PAYLOAD|alice:alice" {
		t.Fatalf("bidirectional home in-sandbox check failed: res=%+v err=%v", inBoxRead, err)
	}
	var gotBuf bytes.Buffer
	status, _, err := cli.GetHomeFile(ctx, alice.ID, "sync/from_box.txt", &gotBuf, "", "")
	if err != nil || status != http.StatusOK || gotBuf.String() != "SANDBOX_PAYLOAD" {
		t.Fatalf("GetHomeFile from_box.txt failed: status=%d body=%q err=%v", status, gotBuf.String(), err)
	}

	// 3. Enforcement of all resource limits + live updates.
	// 3a. CPU throttle (100 millicores).
	if _, err := cli.UpdateSandbox(ctx, alice.ID, client.UpdateSandboxRequest{
		Limits: &client.SandboxLimits{
			MemoryMB:       256,
			CPUMillis:      100,
			CPUBurstMillis: 100,
			PIDs:           128,
			DiskMB:         256,
			NetEgressKBps:  50000,
		},
	}); err != nil {
		t.Fatalf("UpdateSandbox cpu_millis=100: %v", err)
	}
	cpuMaxBytes, err := os.ReadFile(filepath.Join("/sys/fs/cgroup/strata.slice", alice.ID+".scope", "cpu.max"))
	if err != nil || !strings.HasPrefix(string(cpuMaxBytes), "10000 100000") {
		t.Fatalf("unexpected cpu.max after PATCH: %q err=%v", string(cpuMaxBytes), err)
	}
	_, _ = cli.Exec(ctx, alice.ID, client.ExecRequest{
		Cmd: []string{"/usr/bin/python3", "-c", "import time\nt=time.time()+0.45\nwhile time.time()<t: pass"},
	})
	cpuStatBytes, err := os.ReadFile(filepath.Join("/sys/fs/cgroup/strata.slice", alice.ID+".scope", "cpu.stat"))
	if err != nil || !strings.Contains(string(cpuStatBytes), "nr_throttled") {
		t.Fatalf("unable to read cpu.stat: %v", err)
	}
	var nrThrottled int64
	for _, ln := range strings.Split(string(cpuStatBytes), "\n") {
		if strings.HasPrefix(ln, "nr_throttled ") {
			nrThrottled, _ = strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(ln, "nr_throttled ")), 10, 64)
		}
	}
	if nrThrottled <= 0 {
		t.Fatalf("expected nr_throttled > 0 under 100m CPU cap, cpu.stat:\n%s", string(cpuStatBytes))
	}

	// 3b. PIDs limit (24).
	if _, err := cli.UpdateSandbox(ctx, alice.ID, client.UpdateSandboxRequest{
		Limits: &client.SandboxLimits{
			MemoryMB:       256,
			CPUMillis:      500,
			CPUBurstMillis: 1000,
			PIDs:           24,
			DiskMB:         256,
			NetEgressKBps:  50000,
		},
	}); err != nil {
		t.Fatalf("UpdateSandbox pids=24: %v", err)
	}
	pidsRes, err := cli.Exec(ctx, alice.ID, client.ExecRequest{
		Cmd: []string{"/usr/bin/python3", "-c", `
import subprocess, time
ps, errs = [], 0
for _ in range(40):
    try:
        ps.append(subprocess.Popen(["/bin/sleep", "0.5"]))
    except OSError:
        errs += 1
for p in ps:
    p.wait()
print(errs)
assert errs > 0, "expected fork failure above pids.max=24"
`},
	})
	if err != nil || pidsRes.ExitCode != 0 {
		t.Fatalf("pids limit check failed: res=%+v err=%v", pidsRes, err)
	}

	// 3c. XFS disk quota live update + enforcement.
	_, _ = cli.Exec(ctx, alice.ID, client.ExecRequest{User: "root", Cmd: []string{"/bin/sh", "-c", "apt-get clean && sync"}})
	qBefore, err := cli.GetSandboxQuota(ctx, alice.ID)
	if err != nil {
		t.Fatalf("GetSandboxQuota: %v", err)
	}
	tightDiskMB := int64(qBefore.TotalBytes/(1024*1024)) + 8
	if tightDiskMB < 16 {
		tightDiskMB = 16
	}
	if _, err := cli.UpdateSandbox(ctx, alice.ID, client.UpdateSandboxRequest{
		Limits: &client.SandboxLimits{
			MemoryMB:       256,
			CPUMillis:      500,
			CPUBurstMillis: 1000,
			PIDs:           128,
			DiskMB:         tightDiskMB,
			NetEgressKBps:  50000,
		},
	}); err != nil {
		t.Fatalf("UpdateSandbox tight disk_mb=%d: %v", tightDiskMB, err)
	}
	writeMB := tightDiskMB + 16
	ddRes, _ := cli.Exec(ctx, alice.ID, client.ExecRequest{
		Cmd: []string{"/usr/bin/dd", "if=/dev/zero", "of=/home/alice/too_big.bin", "bs=1M", fmt.Sprintf("count=%d", writeMB)},
	})
	if ddRes.ExitCode == 0 {
		t.Fatalf("expected %dMiB write to fail inside %dMiB XFS quota, stdout=%q stderr=%q", writeMB, tightDiskMB, ddRes.Stdout, ddRes.Stderr)
	}
	_, _ = cli.Exec(ctx, alice.ID, client.ExecRequest{Cmd: []string{"/bin/rm", "-f", "/home/alice/too_big.bin"}})

	// 3d. Memory OOM + sandbox.oom SSE event.
	oomCtx, oomCancel := context.WithCancel(ctx)
	oomFound := make(chan struct{})
	go func() {
		_ = cli.StreamEvents(oomCtx, client.EventStreamOptions{AfterSeq: 0, HasAfter: true, SandboxID: alice.ID, TypePrefix: "sandbox.oom"}, func(ev client.Event) error {
			if ev.Type == "sandbox.oom" {
				select {
				case <-oomFound:
				default:
					close(oomFound)
				}
				return errors.New("done")
			}
			return nil
		})
	}()
	if _, err := cli.UpdateSandbox(ctx, alice.ID, client.UpdateSandboxRequest{
		Limits: &client.SandboxLimits{
			MemoryMB:      32,
			CPUMillis:     500,
			PIDs:          128,
			DiskMB:        tightDiskMB + 16,
			NetEgressKBps: 50000,
		},
	}); err != nil {
		oomCancel()
		t.Fatalf("UpdateSandbox memory=32: %v", err)
	}
	_, _ = cli.Exec(ctx, alice.ID, client.ExecRequest{
		Cmd: []string{"/usr/bin/python3", "-c", `b = bytearray(64*1024*1024); b[::4096] = b'\x01'*(len(b)//4096)`},
	})
	select {
	case <-oomFound:
	case <-time.After(8 * time.Second):
		oomCancel()
		t.Fatal("timed out waiting for sandbox.oom SSE event")
	}
	oomCancel()
	if _, err := cli.UpdateSandbox(ctx, alice.ID, client.UpdateSandboxRequest{
		Limits: &client.SandboxLimits{
			MemoryMB:      256,
			CPUMillis:     500,
			PIDs:          128,
			DiskMB:        tightDiskMB + 16,
			NetEgressKBps: 50000,
		},
	}); err != nil {
		t.Fatalf("UpdateSandbox restore memory=256 after OOM: %v", err)
	}
	if _, err := cli.RestartSandbox(ctx, alice.ID); err != nil {
		t.Fatalf("RestartSandbox after OOM: %v", err)
	}

	// 4. Create + Start bob; verify full mutual isolation and both reach internet.
	bob, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_s046_b",
		Name:     "bob-box",
		Username: "bob",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:      256,
			CPUMillis:     500,
			PIDs:          128,
			DiskMB:        128,
			NetEgressKBps: 20000,
		},
	})
	if err != nil {
		t.Fatalf("CreateSandbox bob: %v", err)
	}
	t.Cleanup(func() {
		_, _ = cli.StopSandbox(context.Background(), bob.ID)
		_, _ = cli.DeleteSandbox(context.Background(), bob.ID, true)
	})
	if _, err = cli.StartSandbox(ctx, bob.ID); err != nil {
		t.Fatalf("StartSandbox bob: %v", err)
	}

	isolationScript := fmt.Sprintf(`
import socket, time, urllib.request

# 1. DNS + outbound internet succeeds (retry transient QEMU slirp CDN resets).
last_err = None
for attempt in range(3):
    try:
        r = urllib.request.urlopen("http://archive.ubuntu.com/ubuntu/dists/noble/Release", timeout=15)
        assert r.status == 200, f"internet status {r.status}"
        last_err = None
        break
    except Exception as e:
        last_err = e
        time.sleep(1)
if last_err is not None:
    raise last_err

# 2. Peer sandbox, host 10.88.0.1 non-DNS port, metadata, and SMTP ports all blocked.
targets = [
    (%q, 80),
    (%q, 22),
    ("10.88.0.1", %d),
    ("10.88.255.255", 9999),
    ("169.254.169.254", 80),
    ("1.1.1.1", 25),
    ("1.1.1.1", 465),
    ("1.1.1.1", 587),
]
for host, port in targets:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.2)
    try:
        s.connect((host, port))
        raise AssertionError(f"SECURITY BREACH: connected to {host}:{port}")
    except OSError:
        pass
    finally:
        s.close()

# 3. Raw AF_PACKET ARP spoof attempt fails with EPERM (CAP_NET_RAW stripped).
try:
    rs = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    rs.close()
    raise AssertionError("SECURITY BREACH: AF_PACKET raw socket allowed")
except PermissionError:
    pass
print("ISOLATION_OK")
`, bob.IPAddr, alice.IPAddr, hostPort)

	for _, sb := range []*client.Sandbox{alice, bob} {
		isoRes, iErr := cli.Exec(ctx, sb.ID, client.ExecRequest{
			User:     "root",
			TimeoutS: 90,
			Cmd:      []string{"/usr/bin/python3", "-c", isolationScript},
		})
		if iErr != nil || isoRes.ExitCode != 0 || !strings.Contains(string(isoRes.Stdout), "ISOLATION_OK") {
			t.Fatalf("isolation/egress check failed in %s (%s): res=%+v err=%v", sb.Username, sb.ID, isoRes, iErr)
		}
	}

	// 5. Daemon kill -9 at running, paused, and mid-start lifecycle steps converges cleanly.
	if _, err := cli.PauseSandbox(ctx, bob.ID); err != nil {
		t.Fatalf("PauseSandbox bob before kill -9: %v", err)
	}
	sbMidStart, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_s046",
		Name:     "midstart-box",
		Username: "carol",
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatalf("CreateSandbox midstart: %v", err)
	}
	t.Cleanup(func() {
		_, _ = cli.StopSandbox(context.Background(), sbMidStart.ID)
		_, _ = cli.DeleteSandbox(context.Background(), sbMidStart.ID, true)
	})

	startDone := make(chan error, 1)
	go func() {
		_, sErr := cli.StartSandbox(context.Background(), sbMidStart.ID)
		startDone <- sErr
	}()
	sbMidState := filepath.Join(workRoot, "sandboxes", sbMidStart.ID, "state.json")
	for range 1000 {
		b, _ := os.ReadFile(sbMidState)
		if strings.Contains(string(b), `"starting"`) {
			time.Sleep(15 * time.Millisecond)
			break
		}
		time.Sleep(2 * time.Millisecond)
	}

	stopDaemon(syscall.SIGKILL)
	if sErr := <-startDone; sErr != nil {
		t.Logf("in-flight start aborted across SIGKILL: %v", sErr)
	}

	// Restart daemon -> Reconcile recovers running/paused sandboxes and unwinds mid-start cleanly.
	startDaemon()
	aliceAfter, err := cli.GetSandbox(ctx, alice.ID)
	if err != nil || aliceAfter.State != "running" {
		t.Fatalf("after kill -9 reconcile alice state=%+v err=%v", aliceAfter, err)
	}
	bobAfter, err := cli.GetSandbox(ctx, bob.ID)
	if err != nil || bobAfter.State != "paused" {
		t.Fatalf("after kill -9 reconcile bob state=%+v err=%v", bobAfter, err)
	}
	midAfter, err := cli.GetSandbox(ctx, sbMidStart.ID)
	if err != nil || midAfter.State != "stopped" {
		t.Fatalf("after kill -9 reconcile mid-start state=%+v err=%v", midAfter, err)
	}

	// Clean stop & purge everything via API, then shut down daemon cleanly so testharness checks zero leaks.
	for _, id := range []string{alice.ID, bob.ID, sbMidStart.ID} {
		_, _ = cli.StopSandbox(ctx, id)
		if _, err := cli.DeleteSandbox(ctx, id, true); err != nil {
			t.Fatalf("purge %s: %v", id, err)
		}
	}
	stopDaemon(syscall.SIGTERM)
}

func TestS046Soak30CyclesZeroLeaksAndFDMemoryStabilityVM(t *testing.T) {
	testharness.Require(t)

	workRoot := setupWorkRootWithCachedImages(t, "itest-s046-soak-*")
	ctx := context.Background()

	cfg := config.Default()
	cfg.DataDir = workRoot
	cfg.Runtime.Root = filepath.Join(workRoot, "runtime", "crun")
	cfg.Listen.Unix = filepath.Join(workRoot, "strata.sock")
	cfg.Listen.UnixGroup = ""
	cfg.Listen.TCP = ""
	cfg.Quota.Mode = quota.ModeXFSPrjQuota
	cfg.Quota.ProjIDBase = 220000

	st, err := store.Open(ctx, filepath.Join(workRoot, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	logger, err := stratalog.New("warn", "text", os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewBus(st, 256)
	ls, err := layers.NewStore(layers.Options{LayersDir: filepath.Join(workRoot, "layers"), TmpDir: filepath.Join(workRoot, "tmp"), DB: st})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := images.NewRegistry(images.Options{ImagesDir: filepath.Join(workRoot, "images"), LayerStore: ls, DB: st, Verifier: layers.NewMountVerifier(ls, nil)})
	if err != nil {
		t.Fatal(err)
	}
	ovMgr, err := overlay.NewManager(overlay.Options{DB: st, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	cgMgr, err := cgroup.NewManager(cgroup.Options{DataDir: workRoot, Bus: bus, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cgMgr.Close() })

	pool, err := userns.NewPool(userns.PoolOptions{DB: st, Pool: cfg.Userns.Pool, SandboxesDir: cfg.SandboxesDir()})
	if err != nil {
		t.Fatal(err)
	}
	nftMgr, err := nft.NewManager(nft.Options{Config: cfg, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	netMgr, err := stratanet.NewManager(stratanet.Options{Config: cfg, DB: st, Logger: logger, SandboxesDir: cfg.SandboxesDir(), Policy: nftMgr})
	if err != nil {
		t.Fatal(err)
	}
	if err := netMgr.InitHost(ctx); err != nil {
		t.Fatalf("InitHost: %v", err)
	}
	t.Cleanup(func() { _ = netMgr.Close() })

	quotaMgr, err := quota.NewManager(quota.Options{
		Mode:         cfg.Quota.Mode,
		DataDir:      cfg.DataDir,
		SandboxesDir: cfg.SandboxesDir(),
		ProjIDBase:   cfg.Quota.ProjIDBase,
		DB:           st,
		Bus:          bus,
		Logger:       logger,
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
		LimitsApplier:     s046LimitsApplier{cg: cgMgr, net: netMgr},
		DiskLimitsApplier: quotaMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	quotaMgr.SetSandboxes(sbxMgr)

	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{Driver: runtime.DriverCrun, RootDir: cfg.Runtime.Root})
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:           st,
		Sandboxes:    sbxMgr,
		Overlays:     ovMgr,
		Cgroups:      cgMgr,
		Net:          netMgr,
		Quota:        quotaMgr,
		Driver:       drv,
		Bus:          bus,
		Logger:       logger,
		SandboxesDir: cfg.SandboxesDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	aud, err := logs.NewAuditStore(st)
	if err != nil {
		t.Fatal(err)
	}
	execSvc, err := strataexec.NewService(strataexec.Options{Sandboxes: sbxMgr, Runner: ctrl, Audit: aud})
	if err != nil {
		t.Fatal(err)
	}
	ptySvc, err := stratapty.NewService(stratapty.Options{Sandboxes: sbxMgr, Runner: ctrl, Audit: aud})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.RegisterStopHook(ptySvc.CloseSandbox)
	t.Cleanup(func() { _ = ptySvc.Close(context.Background()) })

	homeSvc, err := stratahome.NewService(stratahome.Options{SandboxesDir: cfg.SandboxesDir(), Sandboxes: sbxMgr, Quota: quotaMgr, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}

	portsSvc, err := strataports.NewService(strataports.Options{Sandboxes: sbxMgr, PIDFinder: ctrl, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.RegisterStopHook(portsSvc.CloseSandbox)
	t.Cleanup(func() { _ = portsSvc.Close() })

	logsSvc, err := logs.NewService(logs.Options{SandboxesDir: cfg.SandboxesDir(), Sandboxes: sbxMgr, Audit: aud, IngestInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.RegisterStopHook(logsSvc.OnSandboxStop)
	logsSvc.StartLoop(ctx)
	t.Cleanup(func() { _ = logsSvc.Close() })

	srv, err := api.NewServer(api.ServerOptions{Config: cfg, Logger: logger, ReadyCheck: st.Ping})
	if err != nil {
		t.Fatal(err)
	}
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		mux.Handle("GET /v1/events", events.NewSSEHandler(bus))
		sandbox.RegisterRoutes(mux, sandbox.HandlerOptions{Manager: sbxMgr, LifecycleHandler: ctrl.HandleLifecycle})
		strataexec.RegisterRoutes(mux, execSvc)
		stratapty.RegisterRoutes(mux, ptySvc)
		stratahome.RegisterRoutes(mux, homeSvc)
		strataports.RegisterRoutes(mux, portsSvc)
		logs.RegisterRoutes(mux, logsSvc)
		quota.RegisterRoutes(mux, quotaMgr)
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		_ = srv.Shutdown(sctx)
	})

	cli, err := client.New(client.Options{Host: cfg.Listen.Unix, Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	readProcSnapshot := func() (fds int, goroutines int, rssKB int64) {
		goruntime.GC()
		time.Sleep(30 * time.Millisecond)
		entries, _ := os.ReadDir("/proc/self/fd")
		fds = len(entries)
		goroutines = goruntime.NumGoroutine()
		f, oErr := os.Open("/proc/self/status")
		if oErr == nil {
			defer func() { _ = f.Close() }()
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				line := sc.Text()
				if strings.HasPrefix(line, "VmRSS:") {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						rssKB, _ = strconv.ParseInt(fields[1], 10, 64)
					}
				}
			}
		}
		return fds, goroutines, rssKB
	}

	var baseFDs, baseGoroutines int
	var baseRSS int64

	const cycles = 30
	for i := 1; i <= cycles; i++ {
		sb, cErr := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
			OwnerID:  "u_soak",
			Name:     fmt.Sprintf("soak-%02d", i),
			Username: "alice",
			Image:    "ubuntu-24.04@1.0.1",
			Limits:   &client.SandboxLimits{MemoryMB: 128, CPUMillis: 500, PIDs: 64, DiskMB: 64},
		})
		if cErr != nil {
			t.Fatalf("cycle %d CreateSandbox: %v", i, cErr)
		}
		exitedClean := false
		defer func(id string) {
			if !exitedClean {
				_, _ = cli.StopSandbox(context.Background(), id)
				_, _ = cli.DeleteSandbox(context.Background(), id, true)
			}
		}(sb.ID)
		if _, sErr := cli.StartSandbox(ctx, sb.ID); sErr != nil {
			t.Fatalf("cycle %d StartSandbox: %v", i, sErr)
		}
		exRes, exErr := cli.Exec(ctx, sb.ID, client.ExecRequest{Cmd: []string{"/usr/bin/id", "-u"}})
		wantUID := strconv.FormatUint(uint64(sb.UID), 10)
		if exErr != nil || exRes.ExitCode != 0 || strings.TrimSpace(string(exRes.Stdout)) != wantUID {
			t.Fatalf("cycle %d Exec failed (want uid %s): res=%+v err=%v", i, wantUID, exRes, exErr)
		}
		if _, stErr := cli.StopSandbox(ctx, sb.ID); stErr != nil {
			t.Fatalf("cycle %d StopSandbox: %v", i, stErr)
		}
		if _, dErr := cli.DeleteSandbox(ctx, sb.ID, true); dErr != nil {
			t.Fatalf("cycle %d DeleteSandbox(purge): %v", i, dErr)
		}
		exitedClean = true

		if i == 5 {
			baseFDs, baseGoroutines, baseRSS = readProcSnapshot()
			t.Logf("soak warmup cycle 5: fds=%d goroutines=%d rss_kb=%d", baseFDs, baseGoroutines, baseRSS)
		}
	}

	endFDs, endGoroutines, endRSS := readProcSnapshot()
	t.Logf("soak end cycle %d: fds=%d (delta=%+d) goroutines=%d (delta=%+d) rss_kb=%d (delta=%+d KB)",
		cycles, endFDs, endFDs-baseFDs, endGoroutines, endGoroutines-baseGoroutines, endRSS, endRSS-baseRSS)

	if endFDs-baseFDs > 4 {
		t.Fatalf("open FD leak across 30 cycles: baseline=%d end=%d", baseFDs, endFDs)
	}
	if endGoroutines-baseGoroutines > 8 {
		t.Fatalf("goroutine leak across 30 cycles: baseline=%d end=%d", baseGoroutines, endGoroutines)
	}
	if endRSS-baseRSS > 64*1024 {
		t.Fatalf("excessive RSS growth across 30 cycles: baseline=%d KB end=%d KB", baseRSS, endRSS)
	}

	// Ensure json import stays used or remove if unused.
	_ = json.Valid
}
