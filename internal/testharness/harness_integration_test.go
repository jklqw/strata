//go:build integration

package testharness

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type spyFailureTB struct {
	testing.TB
	failed  bool
	failure string
}

func (s *spyFailureTB) Helper()                      {}
func (s *spyFailureTB) Cleanup(func())               {}
func (s *spyFailureTB) Failed() bool                 { return s.failed }
func (s *spyFailureTB) Logf(format string, a ...any) {}
func (s *spyFailureTB) Fatalf(format string, a ...any) {
	s.failed = true
	s.failure = fmt.Sprintf(format, a...)
}

func TestLeakDetectorSelfTestLiveVM(t *testing.T) {
	// Outer harness verifies ZERO leaks remain once this self-test finishes cleaning up.
	_ = Require(t)

	opts := DefaultOptions()
	inner, err := Start(t.Context(), opts)
	if err != nil {
		t.Fatalf("start inner harness: %v", err)
	}

	tmpDir, err := os.MkdirTemp("", "strata-leak-selftest-*")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	// 1. Deliberately leak an idmapped bind mount.
	srcDir := filepath.Join(tmpDir, "src")
	dstDir := filepath.Join(tmpDir, "idmapped-dst")
	if err := os.MkdirAll(srcDir, 0o750); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	if err := os.MkdirAll(dstDir, 0o750); err != nil {
		t.Fatalf("mkdir dst: %v", err)
	}
	if out, err := runCmd(t.Context(), "mount", "--bind", "-o", "X-mount.idmap=0:200000:65536", srcDir, dstDir); err != nil {
		t.Fatalf("mount idmapped bind: %v (%s)", err, out)
	}
	defer func() {
		_, _ = runCmd(context.Background(), "umount", dstDir)
	}()

	// 2. Deliberately leak a network namespace.
	nsName := "strata-leak-selftest"
	if out, err := runCmd(t.Context(), "ip", "netns", "add", nsName); err != nil {
		t.Fatalf("ip netns add: %v (%s)", err, out)
	}
	defer func() {
		_, _ = runCmd(context.Background(), "ip", "netns", "delete", nsName)
	}()

	// 3. Deliberately leak a veth pair + tc qdisc on it.
	vethA := "strata-lv0"
	vethB := "strata-lv1"
	if out, err := runCmd(t.Context(), "ip", "link", "add", vethA, "type", "veth", "peer", "name", vethB); err != nil {
		t.Fatalf("ip link add veth: %v (%s)", err, out)
	}
	defer func() {
		_, _ = runCmd(context.Background(), "ip", "link", "del", vethA)
	}()
	if out, err := runCmd(t.Context(), "tc", "qdisc", "add", "dev", vethA, "root", "tbf", "rate", "10mbit", "burst", "32kbit", "latency", "50ms"); err != nil {
		t.Fatalf("tc qdisc add: %v (%s)", err, out)
	}

	// 4. Deliberately leak an nftables table & rule.
	nftTable := "strata_leak_selftest"
	nftScript := fmt.Sprintf("add table inet %s\nadd chain inet %s forward_chk { type filter hook forward priority 0; policy accept; }\nadd rule inet %s forward_chk tcp dport 25 drop\n", nftTable, nftTable, nftTable)
	nftCmd := exec.CommandContext(t.Context(), "nft", "-f", "-") // #nosec G204 -- fixed test nft setup
	nftCmd.Stdin = strings.NewReader(nftScript)
	if out, err := nftCmd.CombinedOutput(); err != nil {
		t.Fatalf("nft -f - apply: %v (%s)", err, out)
	}
	defer func() {
		_, _ = runCmd(context.Background(), "nft", "delete", "table", "inet", nftTable)
	}()

	// 5. Deliberately leak a cgroup dir + a process inside that cgroup.
	cgDir := "/sys/fs/cgroup/strata-leak-selftest.scope"
	if err := os.Mkdir(cgDir, 0o755); err != nil { // #nosec G301 -- ephemeral cgroup v2 directory
		t.Fatalf("mkdir cgroup: %v", err)
	}
	procCmd := exec.CommandContext(t.Context(), "sleep", "30") // #nosec G204 -- controlled self-test sleep process
	if err := procCmd.Start(); err != nil {
		_ = os.Remove(cgDir)
		t.Fatalf("start sleep process: %v", err)
	}
	defer func() {
		if procCmd.Process != nil {
			_ = procCmd.Process.Kill()
			_, _ = procCmd.Process.Wait()
		}
		// Briefly retry rmdir in case kernel reclaims cgroup async after Wait.
		for range 10 {
			if err := os.Remove(cgDir); err == nil || os.IsNotExist(err) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	if err := os.WriteFile(filepath.Join(cgDir, "cgroup.procs"), []byte(fmt.Sprintf("%d\n", procCmd.Process.Pid)), 0o644); err != nil { // #nosec G306
		t.Fatalf("attach process to cgroup: %v", err)
	}

	// 6. Deliberately leak a test dir under DataDir/tmp matching itest-*.
	leakedDir := filepath.Join(opts.DataDir, "tmp", "itest-leak-selftest-dir")
	if err := os.MkdirAll(leakedDir, 0o750); err != nil {
		t.Fatalf("mkdir leakedDir: %v", err)
	}
	defer func() { _ = os.RemoveAll(leakedDir) }()

	// 7. Deliberately leak an XFS project quota limit on DataDir (projID 299999) when xfs_quota is available.
	const testProjID uint32 = 299999
	expectQuotaLeak := false
	if _, qErr := runCmd(t.Context(), "xfs_quota", "-x", "-c", fmt.Sprintf("limit -p bhard=4m %d", testProjID), opts.DataDir); qErr == nil {
		expectQuotaLeak = true
		defer ClearXFSProjectIDRange(opts.DataDir, testProjID, 1)
	}

	// Assert inner harness catches ALL categories and calls Fatalf on spyTB!
	rep, err := inner.Check(t.Context())
	if err != nil {
		t.Fatalf("inner Check: %v", err)
	}
	t.Logf("Deliberate leak report:\n%s", rep.String())

	if len(rep.Mounts) == 0 {
		t.Errorf("expected leaked idmapped bind mount to be detected")
	}
	if len(rep.NetNS) == 0 {
		t.Errorf("expected leaked netns to be detected")
	}
	if len(rep.Links) < 2 {
		t.Errorf("expected leaked veth pair to be detected, got %+v", rep.Links)
	}
	if len(rep.Cgroups) == 0 {
		t.Errorf("expected leaked cgroup to be detected")
	}
	if len(rep.NFTRules) == 0 {
		t.Errorf("expected leaked nft rule/table to be detected")
	}
	if len(rep.TCQdiscs) == 0 {
		t.Errorf("expected leaked tc qdisc to be detected")
	}
	if len(rep.Processes) == 0 {
		t.Errorf("expected leaked cgroup process to be detected")
	}
	if len(rep.TestDirs) == 0 {
		t.Errorf("expected leaked test dir to be detected")
	}
	if expectQuotaLeak && len(rep.QuotaProjIDs) == 0 {
		t.Errorf("expected leaked XFS quota proj id to be detected")
	}

	spy := &spyFailureTB{}
	inner.AssertClean(spy)
	if !spy.failed || !strings.Contains(spy.failure, "leaked host resources") {
		t.Fatalf("expected AssertClean to fail test on deliberate leaks, got failed=%t msg=%q", spy.failed, spy.failure)
	}
}
