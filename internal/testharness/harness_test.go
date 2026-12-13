package testharness

import (
	"context"
	"strings"
	"testing"
)

type spyTB struct {
	testing.TB
	failed   bool
	messages []string
}

func (s *spyTB) Helper()                      {}
func (s *spyTB) Cleanup(func())               {}
func (s *spyTB) Failed() bool                 { return s.failed }
func (s *spyTB) Logf(format string, a ...any) {}
func (s *spyTB) Fatalf(format string, a ...any) {
	s.failed = true
	s.messages = append(s.messages, strings.TrimSpace(format))
}

func TestDiffDetectsAllLeakCategories(t *testing.T) {
	opts := Options{
		DataDir:         "/var/lib/strata",
		MountPrefixes:   []string{"/var/lib/strata", "/tmp/strata-it"},
		NetNSPrefixes:   []string{"strata"},
		LinkPrefixes:    []string{"strata", "st-"},
		CgroupPrefixes:  []string{"strata"},
		NFTablePrefix:   "strata",
		ProcessMarkers:  []string{"strata-init"},
		TestDirPrefixes: []string{"itest-"},
	}

	before := Snapshot{
		Mounts: ParseMountInfo(`30 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw`),
		Links:  ParseLinks(`1: lo: <LOOPBACK,UP> mtu 65536`),
	}
	after := Snapshot{
		Mounts: ParseMountInfo(`30 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
67 30 253:1 /tmp/src /tmp/random-idmap-dir rw,relatime,idmapped shared:1 - ext4 /dev/vda1 rw
68 30 0:55 / /var/lib/strata/sbx1/rootfs rw - overlay overlay rw
`),
		NetNS:     []string{"strata-net-1"},
		Links:     ParseLinks("1: lo: <LOOPBACK,UP> mtu 65536\n7: strata-veth0@if6: <BROADCAST> mtu 1500"),
		Cgroups:   []string{"/sys/fs/cgroup/strata.slice/sbx1.scope"},
		NFTRules:  ParseNFTables("table inet strata_sbx1 {\n  chain forward {\n    type filter hook forward priority 0;\n    tcp dport 25 drop\n  }\n}\n", "strata"),
		TCQdiscs:  ParseTCQdiscs("qdisc tbf 1: dev strata-veth0 root refcnt 2 rate 20Mbit"),
		Processes: []string{`pid=9999 cmd="strata-init" cgroup="0::/strata.slice/sbx1.scope"`},
		TestDirs:  []string{"/var/lib/strata/tmp/itest-leaked-1"},
		QuotaProjIDs: ParseXFSQuotaReport(`#0 1000 0 0 00 [--------] 10 0 0 00 [--------]
#250000 1024 0 2048 00 [--------] 5 0 0 00 [--------]
#250001 0 0 0 00 [--------] 0 0 0 00 [--------]`),
	}

	opts.ProbeFunc = func(context.Context, Options) (Snapshot, error) {
		return before, nil
	}
	h, err := Start(t.Context(), opts)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	opts.ProbeFunc = func(context.Context, Options) (Snapshot, error) {
		return after, nil
	}
	h.opts = opts

	spy := &spyTB{}
	h.AssertClean(spy)
	if !spy.failed {
		t.Fatal("expected spyTB to fail on leaked resources")
	}

	rep, err := h.Check(t.Context())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(rep.Mounts) != 2 || len(rep.NetNS) != 1 || len(rep.Links) != 1 ||
		len(rep.Cgroups) != 1 || len(rep.NFTRules) != 3 || len(rep.TCQdiscs) != 1 || len(rep.Processes) != 1 ||
		len(rep.TestDirs) != 1 || len(rep.QuotaProjIDs) != 1 {
		t.Fatalf("unexpected leak counts:\n%s", rep.String())
	}
	if rep.QuotaProjIDs[0] != "#250000" {
		t.Fatalf("expected #250000 quota leak only (ignoring #0 and all-zero #250001), got %+v", rep.QuotaProjIDs)
	}
	if !strings.Contains(rep.Mounts[0], "idmapped") && !strings.Contains(rep.Mounts[1], "idmapped") {
		t.Fatalf("expected idmapped bind mount to be flagged even outside MountPrefixes: %+v", rep.Mounts)
	}
}
