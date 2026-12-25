package host

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jklqw/strata/internal/config"
)

func intPtr(v int) *int { return &v }

func healthySnapshot() Snapshot {
	mountInfo := `30 1 259:2 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
53 30 7:0 / /var/lib/strata rw,relatime shared:52 - xfs /dev/mapper/vg-crypt rw,attr2,inode64,prjquota
`
	entries := ParseMountInfo(mountInfo)
	return Snapshot{
		OS:                     "linux",
		Hostname:               "strata-node-1",
		KernelRelease:          "6.8.0-147-generic",
		Arch:                   "amd64",
		CPUCores:               4,
		MemoryTotalMB:          16384,
		DiskTotalMB:            20480,
		DiskFreeMB:             15000,
		OverlaySupported:       true,
		MountVersion:           "mount from util-linux 2.39.3 (libmount 2.39.3: selinux, smack, btrfs, verity, namespaces, idmapping, fd-based-mount)",
		IDMapProbeTried:        true,
		CgroupUnified:          true,
		CgroupControllers:      []string{"cpuset", "cpu", "io", "memory", "pids"},
		CgroupFiles:            []string{"cgroup.freeze", "cpu.max.burst", "memory.events", "memory.oom.group", "memory.swap.max"},
		DataMount:              MatchMount(entries, "/var/lib/strata"),
		XFSQuotaState:          ParseXFSQuotaState("User quota state on /var/lib/strata\n  Accounting: OFF\nProject quota state on /var/lib/strata (/dev/mapper/vg-crypt)\n  Accounting: ON\n  Enforcement: ON\n"),
		DualProjIDTried:        true,
		DualProjIDOK:           true,
		IPForward:              intPtr(1),
		PingGroupRange:         "0\t2147483647",
		MaxUserNS:              intPtr(31427),
		AppArmorRestrictUserNS: intPtr(1),
		Tools: map[string]ToolInfo{
			"crun":      {Found: true, Path: "/usr/bin/crun", Version: "crun version 1.14.1"},
			"nft":       {Found: true, Path: "/usr/sbin/nft", Version: "nftables v1.0.9"},
			"tc":        {Found: true, Path: "/usr/sbin/tc", Version: "tc utility, iproute2-6.1.0"},
			"ip":        {Found: true, Path: "/usr/sbin/ip", Version: "ip utility, iproute2-6.1.0"},
			"xfs_quota": {Found: true, Path: "/usr/sbin/xfs_quota", Version: "xfs_quota version 6.6.0"},
		},
		Encrypted:           true,
		EncryptionMethod:    "dm-crypt",
		KeysProviderChecked: true,
		KeysProviderOK:      true,
		KeysProviderMethod:  "local",
		OOMScoreAdj:         intPtr(-500),
	}
}

func checkByName(rep Report, name string) (Check, bool) {
	for _, c := range rep.Checks {
		if c.Name == name {
			return c, true
		}
	}
	return Check{}, false
}

func TestEvaluateHealthyHost(t *testing.T) {
	cfg := config.Default()
	rep := Evaluate(cfg, healthySnapshot())
	if !rep.ChecksPassed {
		t.Fatalf("expected healthy host to pass, got %+v", rep.Checks)
	}
	for _, c := range rep.Checks {
		if c.Status != StatusPass {
			t.Errorf("check %s = %s (%s), want pass", c.Name, c.Status, c.Message)
		}
	}
	if rep.Labels["apparmor_userns"] != "restricted" {
		t.Errorf("expected apparmor_userns=restricted label, got %q", rep.Labels["apparmor_userns"])
	}
	if rep.Labels["storage_encryption"] != "dm-crypt" {
		t.Errorf("expected storage_encryption=dm-crypt label, got %q", rep.Labels["storage_encryption"])
	}
}

func TestEvaluateWarningsOnlyStillPass(t *testing.T) {
	cfg := config.Default()
	snap := healthySnapshot()
	snap.Encrypted = false
	snap.EncryptionMethod = ""
	snap.IPForward = intPtr(0)
	snap.KernelRelease = "5.19.17-generic"

	rep := Evaluate(cfg, snap)
	if !rep.ChecksPassed {
		t.Fatalf("warnings-only host should keep ChecksPassed=true, got %+v", rep.Checks)
	}

	for _, name := range []string{"kernel", "sysctl_net", "storage_encryption"} {
		c, ok := checkByName(rep, name)
		if !ok || c.Status != StatusWarn {
			t.Errorf("check %s = %+v, want status=warn", name, c)
		}
	}
}

func TestEvaluateFailureFixtures(t *testing.T) {
	cases := []struct {
		name      string
		mutateCfg func(*config.Config)
		mutate    func(*Snapshot)
		failCheck string
	}{
		{
			name: "old kernel < 5.19",
			mutate: func(s *Snapshot) {
				s.KernelRelease = "5.15.0-112-generic"
			},
			failCheck: "kernel",
		},
		{
			name: "non-linux OS",
			mutate: func(s *Snapshot) {
				s.OS = "darwin"
			},
			failCheck: "kernel",
		},
		{
			name: "missing overlayfs",
			mutate: func(s *Snapshot) {
				s.OverlaySupported = false
			},
			failCheck: "overlay_idmap",
		},
		{
			name: "failed live idmap probe",
			mutate: func(s *Snapshot) {
				s.IDMapProbeTried = true
				s.IDMapProbeErr = "mount: X-mount.idmap unsupported"
			},
			failCheck: "overlay_idmap",
		},
		{
			name: "cgroup v1 / missing controllers",
			mutate: func(s *Snapshot) {
				s.CgroupControllers = []string{"memory", "cpu"}
			},
			failCheck: "cgroups_v2",
		},
		{
			name: "missing cgroup freeze file",
			mutate: func(s *Snapshot) {
				s.CgroupFiles = []string{"memory.events"}
			},
			failCheck: "cgroups_v2",
		},
		{
			name: "btrfs rejected by ADR-0004",
			mutate: func(s *Snapshot) {
				s.DataMount = &MountEntry{MountPoint: "/var/lib/strata", FSType: "btrfs", SuperOptions: []string{"rw"}}
			},
			failCheck: "filesystem_quota",
		},
		{
			name: "xfs without prjquota option",
			mutate: func(s *Snapshot) {
				s.DataMount = &MountEntry{MountPoint: "/var/lib/strata", FSType: "xfs", SuperOptions: []string{"rw", "noquota"}}
			},
			failCheck: "filesystem_quota",
		},
		{
			name: "xfs enforcement disabled",
			mutate: func(s *Snapshot) {
				s.XFSQuotaState = QuotaState{Found: true, ProjectAccounting: true, ProjectEnforcement: false}
			},
			failCheck: "filesystem_quota",
		},
		{
			name: "dual projid probe failure",
			mutate: func(s *Snapshot) {
				s.DualProjIDTried = true
				s.DualProjIDOK = false
				s.DualProjIDErr = "chattr -p failed"
			},
			failCheck: "filesystem_quota",
		},
		{
			name: "user namespaces disabled",
			mutate: func(s *Snapshot) {
				s.MaxUserNS = intPtr(0)
			},
			failCheck: "userns_apparmor",
		},
		{
			name: "missing runtime or nft binary",
			mutate: func(s *Snapshot) {
				delete(s.Tools, "crun")
			},
			failCheck: "runtime_tools",
		},
		{
			name: "keys provider unusable",
			mutate: func(s *Snapshot) {
				s.KeysProviderChecked = true
				s.KeysProviderOK = false
				s.KeysProviderMethod = "local"
				s.KeysProviderErr = "master key file permissions must be 0600 (got 0644)"
			},
			failCheck: "keys_provider",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			if tc.mutateCfg != nil {
				tc.mutateCfg(cfg)
			}
			snap := healthySnapshot()
			tc.mutate(&snap)

			rep := Evaluate(cfg, snap)
			if rep.ChecksPassed {
				t.Fatalf("expected failure for %s, got ChecksPassed=true", tc.name)
			}
			c, ok := checkByName(rep, tc.failCheck)
			if !ok || c.Status != StatusFail {
				t.Fatalf("expected check %s to fail, got %+v", tc.failCheck, c)
			}
		})
	}
}

func TestMountInfoParserAndMatch(t *testing.T) {
	raw := `23 1 0:21 / /sys rw,nosuid - sysfs sysfs rw
30 1 259:2 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
53 30 7:0 / /var/lib/strata rw,relatime shared:52 - xfs /dev/loop0 rw,attr2,inode64,prjquota
88 53 0:55 / /var/lib/strata\040test rw - ext4 /dev/loop1 rw,prjquota
`
	entries := ParseMountInfo(raw)
	if len(entries) != 4 {
		t.Fatalf("expected 4 mount entries, got %d", len(entries))
	}
	m := MatchMount(entries, "/var/lib/strata/sandboxes/sbx-1/upper")
	if m == nil || m.MountPoint != "/var/lib/strata" || m.FSType != "xfs" {
		t.Fatalf("unexpected mount match: %+v", m)
	}
	mSpace := MatchMount(entries, "/var/lib/strata test/sub")
	if mSpace == nil || mSpace.MountPoint != "/var/lib/strata test" {
		t.Fatalf("expected unescaped mount point match, got %+v", mSpace)
	}
}

func TestHostHTTPHandler(t *testing.T) {
	cfg := config.Default()
	h := NewHandler(cfg, func(context.Context, *config.Config) (Report, error) {
		return Evaluate(cfg, healthySnapshot()), nil
	})
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/host", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var got Report
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if !got.ChecksPassed || got.Hostname != "strata-node-1" || len(got.Checks) != 11 {
		t.Fatalf("unexpected report payload: %+v", got)
	}
}
