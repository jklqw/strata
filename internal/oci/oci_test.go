package oci_test

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jklqw/strata/deploy"
	"github.com/jklqw/strata/internal/oci"
	"github.com/jklqw/strata/internal/sandbox"
)

var updateGolden = flag.Bool("update", false, "update OCI config golden snapshot")

func TestSeccompProfileDiskMatchesEmbeddedAndEnforcesPolicy(t *testing.T) {
	t.Parallel()

	diskRaw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "seccomp.json"))
	if err != nil {
		t.Fatalf("read deploy/seccomp.json: %v", err)
	}
	if !bytes.Equal(diskRaw, deploy.DefaultSeccompJSON) {
		t.Fatal("deploy/seccomp.json on disk differs from embedded deploy.DefaultSeccompJSON")
	}

	sc, err := oci.LoadDefaultSeccomp()
	if err != nil {
		t.Fatalf("LoadDefaultSeccomp failed: %v", err)
	}
	if sc.DefaultAction != "SCMP_ACT_ERRNO" {
		t.Fatalf("defaultAction = %q, want SCMP_ACT_ERRNO", sc.DefaultAction)
	}

	allowed := make(map[string]bool)
	denied := make(map[string]bool)
	for _, r := range sc.Syscalls {
		switch r.Action {
		case "SCMP_ACT_ALLOW":
			for _, name := range r.Names {
				allowed[name] = true
			}
		case "SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS":
			for _, name := range r.Names {
				denied[name] = true
			}
		}
	}

	mustDeny := []string{
		"kexec_load",
		"kexec_file_load",
		"init_module",
		"finit_module",
		"delete_module",
		"bpf",
		"perf_event_open",
		"userfaultfd",
		"keyctl",
		"add_key",
		"request_key",
		"swapon",
		"swapoff",
		"reboot",
		"open_by_handle_at",
		"clock_settime",
		"clock_settime64",
		"mount",
		"umount2",
		"pivot_root",
		"unshare",
		"setns",
	}
	for _, sys := range mustDeny {
		if allowed[sys] {
			t.Errorf("dangerous syscall %q is unexpectedly in SCMP_ACT_ALLOW", sys)
		}
		if !denied[sys] {
			t.Errorf("dangerous syscall %q is not explicitly listed in SCMP_ACT_ERRNO rule", sys)
		}
	}

	// Required syscalls for apt, dpkg, git, node, python, go, sudo (clone3 falls back via ENOSYS to filtered clone).
	mustAllow := []string{
		"openat", "openat2", "read", "write", "close",
		"execve", "execveat", "clone", "fork", "vfork",
		"mmap", "mprotect", "munmap", "brk", "futex", "rseq",
		"getdents64", "statx", "newfstatat", "readlinkat", "renameat2", "unlinkat",
		"fchownat", "fchmodat", "symlinkat", "linkat", "mkdirat", "chroot",
		"socket", "connect", "bind", "listen", "accept4", "sendto", "recvfrom",
		"epoll_create1", "epoll_ctl", "epoll_wait", "epoll_pwait",
		"setgroups", "setresuid", "setresgid", "setuid", "setgid",
		"getrandom", "clock_gettime", "nanosleep", "prlimit64", "prctl", "arch_prctl",
	}
	for _, sys := range mustAllow {
		if !allowed[sys] {
			t.Errorf("workload syscall %q (needed by apt/dpkg/git/node) missing from allowlist", sys)
		}
		if denied[sys] {
			t.Errorf("workload syscall %q must not appear in deny list", sys)
		}
	}
	if allowed["clone3"] || !denied["clone3"] {
		t.Errorf("clone3 must return ENOSYS (not unconditionally allowed) so nested CLONE_NEW* falls back to clone(2) filter")
	}
}

func TestTmpfsSizingRule(t *testing.T) {
	t.Parallel()
	cases := []struct {
		memMB int64
		want  int64
	}{
		{memMB: 0, want: 16 * 1024 * 1024},
		{memMB: 32, want: 16 * 1024 * 1024},
		{memMB: 256, want: 64 * 1024 * 1024},
		{memMB: 1024, want: 256 * 1024 * 1024},
		{memMB: 4096, want: 512 * 1024 * 1024},
		{memMB: 16384, want: 512 * 1024 * 1024},
	}
	for _, tc := range cases {
		if got := oci.TmpfsSizeBytes(tc.memMB); got != tc.want {
			t.Errorf("TmpfsSizeBytes(%d) = %d, want %d", tc.memMB, got, tc.want)
		}
	}
}

func TestGenerateHardenedBundleAndSnapshot(t *testing.T) {
	t.Parallel()

	sandboxRoot := filepath.Join(t.TempDir(), "sb_snap01")
	if err := os.MkdirAll(sandboxRoot, 0o711); err != nil {
		t.Fatal(err)
	}

	gen, err := oci.Generate(oci.BundleInput{
		SandboxID:  "sb_snap01",
		SandboxDir: sandboxRoot,
		Username:   "alice",
		UID:        10000,
		Hostname:   "dev-box",
		UIDBase:    200000,
		Limits: sandbox.Limits{
			MemoryMB: 1024,
			PIDs:     512,
		},
		Env: map[string]string{
			"EDITOR": "vim",
		},
		DNSServers: []string{"10.88.0.1"},
	})
	if err != nil {
		t.Fatalf("oci.Generate failed: %v", err)
	}
	wantArgs := []string{"/sbin/strata-init", "--username", "alice", "--uid", "10000", "--hostname", "dev-box"}
	if !slices.Equal(gen.Spec.Process.Args, wantArgs) {
		t.Fatalf("process.args = %v, want %v", gen.Spec.Process.Args, wantArgs)
	}

	// Verify /etc generated files on disk.
	hostnameBytes, err := os.ReadFile(gen.HostnamePath)
	if err != nil || string(hostnameBytes) != "dev-box\n" {
		t.Fatalf("/etc/hostname = %q, err=%v", string(hostnameBytes), err)
	}
	hostsBytes, err := os.ReadFile(gen.HostsPath)
	if err != nil || !strings.Contains(string(hostsBytes), "127.0.1.1 dev-box\n") {
		t.Fatalf("/etc/hosts missing localhost alias for sudo: %q, err=%v", string(hostsBytes), err)
	}
	resolvBytes, err := os.ReadFile(gen.ResolvConfPath)
	if err != nil || string(resolvBytes) != "nameserver 10.88.0.1\n" {
		t.Fatalf("/etc/resolv.conf = %q, err=%v", string(resolvBytes), err)
	}

	// Verify exact §9.4 capabilities, empty inheritable/ambient sets, and absence of all forbidden capabilities.
	wantCaps := oci.DefaultCapabilities()
	capSets := [][]string{
		gen.Spec.Process.Capabilities.Bounding,
		gen.Spec.Process.Capabilities.Effective,
		gen.Spec.Process.Capabilities.Permitted,
	}
	for idx, set := range capSets {
		if !slices.Equal(set, wantCaps) {
			t.Errorf("cap set %d = %v, want %v", idx, set, wantCaps)
		}
		for _, bad := range oci.ForbiddenCapabilities() {
			if slices.Contains(set, bad) {
				t.Errorf("cap set %d contains forbidden capability %s", idx, bad)
			}
		}
	}
	if len(gen.Spec.Process.Capabilities.Inheritable) != 0 || len(gen.Spec.Process.Capabilities.Ambient) != 0 {
		t.Errorf("expected empty inheritable & ambient caps so non-root exec/su processes never retain caps, got inh=%v amb=%v",
			gen.Spec.Process.Capabilities.Inheritable, gen.Spec.Process.Capabilities.Ambient)
	}

	// Verify zero host mounts outside sandboxRoot/{home,etc}.
	for _, m := range gen.Spec.Mounts {
		if m.Type == "bind" {
			allowedPrefixHome := filepath.Join(sandboxRoot, "home")
			allowedPrefixEtc := filepath.Join(sandboxRoot, "etc")
			if m.Source != allowedPrefixHome && !strings.HasPrefix(m.Source, allowedPrefixEtc+string(filepath.Separator)) {
				t.Errorf("unexpected host bind mount source %q for destination %q", m.Source, m.Destination)
			}
		}
		if m.Destination == "/tmp" {
			if !slices.Contains(m.Options, "nosuid") || !slices.Contains(m.Options, "nodev") || !slices.Contains(m.Options, "size=268435456") {
				t.Errorf("/tmp options = %v, want nosuid, nodev, size=268435456", m.Options)
			}
		}
	}

	// Verify device allowlist: rule 0 must deny all, remaining must be char devices only.
	if len(gen.Spec.Linux.Resources.Devices) != 9 || gen.Spec.Linux.Resources.Devices[0].Allow {
		t.Fatalf("unexpected device cgroup rules: %+v", gen.Spec.Linux.Resources.Devices)
	}
	for _, d := range gen.Spec.Linux.Resources.Devices[1:] {
		if !d.Allow || d.Type != "c" {
			t.Errorf("unexpected allowed device rule %+v", d)
		}
	}

	// Snapshot test with temp sandboxRoot normalized.
	normalized := strings.ReplaceAll(string(gen.ConfigJSON), sandboxRoot, "/var/lib/strata/sandboxes/sb_snap01")
	goldenPath := filepath.Join("testdata", "config.golden.json")
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, []byte(normalized), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	goldenBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden snapshot %s (run go test ./internal/oci -update to initialize): %v", goldenPath, err)
	}
	if normalized != string(goldenBytes) {
		t.Fatalf("generated config.json drifted from golden snapshot %s", goldenPath)
	}
}

func TestBundleNegativeValidationAndSymlinkDefense(t *testing.T) {
	t.Parallel()

	sbDir := filepath.Join(t.TempDir(), "sb_neg")
	if err := os.MkdirAll(sbDir, 0o755); err != nil {
		t.Fatal(err)
	}

	badCases := []struct {
		name string
		in   oci.BundleInput
	}{
		{
			name: "uid_base_root_prohibited",
			in:   oci.BundleInput{SandboxID: "sb_1", SandboxDir: sbDir, Username: "alice", Hostname: "box", UIDBase: 0},
		},
		{
			name: "uid_base_below_1000",
			in:   oci.BundleInput{SandboxID: "sb_1", SandboxDir: sbDir, Username: "alice", Hostname: "box", UIDBase: 500},
		},
		{
			name: "container_uid_below_1000",
			in:   oci.BundleInput{SandboxID: "sb_1", SandboxDir: sbDir, Username: "alice", UID: 500, Hostname: "box", UIDBase: 200000},
		},
		{
			name: "container_uid_above_60000",
			in:   oci.BundleInput{SandboxID: "sb_1", SandboxDir: sbDir, Username: "alice", UID: 65000, Hostname: "box", UIDBase: 200000},
		},
		{
			name: "reserved_username_root",
			in:   oci.BundleInput{SandboxID: "sb_1", SandboxDir: sbDir, Username: "root", Hostname: "box", UIDBase: 200000},
		},
		{
			name: "relative_sandbox_dir",
			in:   oci.BundleInput{SandboxID: "sb_1", SandboxDir: "relative/dir", Username: "alice", Hostname: "box", UIDBase: 200000},
		},
		{
			name: "traversal_netns_path",
			in:   oci.BundleInput{SandboxID: "sb_1", SandboxDir: sbDir, Username: "alice", Hostname: "box", UIDBase: 200000, NetnsPath: "/var/run/netns/../escape"},
		},
		{
			name: "invalid_dns_ip",
			in:   oci.BundleInput{SandboxID: "sb_1", SandboxDir: sbDir, Username: "alice", Hostname: "box", UIDBase: 200000, DNSServers: []string{"10.88.0.1\nevil"}},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := oci.Generate(tc.in); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}

	// Symlink escape defense: if <sbDir>/etc is a symlink pointing outside, openat2 must reject it.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(sbDir, "etc")); err != nil {
		t.Fatal(err)
	}
	_, err := oci.Generate(oci.BundleInput{
		SandboxID:  "sb_neg",
		SandboxDir: sbDir,
		Username:   "alice",
		Hostname:   "box",
		UIDBase:    200000,
	})
	if err == nil {
		t.Fatal("expected symlink escape via etc/ to be rejected")
	}
	if _, statErr := os.Stat(filepath.Join(outside, "hostname")); !os.IsNotExist(statErr) {
		t.Fatalf("outside target should remain untouched, stat err = %v", statErr)
	}
}
