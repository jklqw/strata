package testharness

import (
	"context"
	"fmt"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestingTB abstracts *testing.T / *testing.B so self-tests can spy on failure reporting.
type TestingTB interface {
	Helper()
	Cleanup(func())
	Logf(format string, args ...any)
	Fatalf(format string, args ...any)
	Failed() bool
}

// Options configures host leak detection prefixes and snapshot probing.
type Options struct {
	DataDir         string
	MountPrefixes   []string
	NetNSPrefixes   []string
	LinkPrefixes    []string
	CgroupPrefixes  []string
	NFTablePrefix   string
	ProcessMarkers  []string
	TestDirPrefixes []string
	ProbeFunc       func(context.Context, Options) (Snapshot, error)
}

// DefaultOptions returns leak detection prefixes scoped to Strata's runtime resources.
func DefaultOptions() Options {
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	return Options{
		DataDir:         dataDir,
		MountPrefixes:   []string{dataDir, "/run/strata"},
		NetNSPrefixes:   []string{"strata"},
		LinkPrefixes:    []string{"strata", "st-"},
		CgroupPrefixes:  []string{"strata"},
		NFTablePrefix:   "strata",
		ProcessMarkers:  []string{"strata-init", "stratad"},
		TestDirPrefixes: []string{"itest-"},
	}
}

// MountRecord represents one mount entry relevant to leak comparison.
type MountRecord struct {
	MountID    string
	MountPoint string
	FSType     string
	Source     string
	Options    string
	IDMapped   bool
}

// Snapshot captures Strata-relevant host kernel resources at a point in time.
type Snapshot struct {
	Mounts       []MountRecord
	NetNS        []string
	Links        []string
	Cgroups      []string
	NFTRules     []string
	TCQdiscs     []string
	Processes    []string
	TestDirs     []string
	QuotaProjIDs []string
}

// LeakReport lists any host resources present in After that were absent in Before.
type LeakReport struct {
	Mounts       []string
	NetNS        []string
	Links        []string
	Cgroups      []string
	NFTRules     []string
	TCQdiscs     []string
	Processes    []string
	TestDirs     []string
	QuotaProjIDs []string
}

// HasLeaks reports whether any resource category recorded a leak.
func (r LeakReport) HasLeaks() bool {
	return len(r.Mounts) > 0 ||
		len(r.NetNS) > 0 ||
		len(r.Links) > 0 ||
		len(r.Cgroups) > 0 ||
		len(r.NFTRules) > 0 ||
		len(r.TCQdiscs) > 0 ||
		len(r.Processes) > 0 ||
		len(r.TestDirs) > 0 ||
		len(r.QuotaProjIDs) > 0
}

// String renders a multi-line summary of leaked resources grouped by category.
func (r LeakReport) String() string {
	var b strings.Builder
	writeCat := func(name string, items []string) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "- %s (%d):\n", name, len(items))
		for _, it := range items {
			fmt.Fprintf(&b, "  * %s\n", it)
		}
	}
	writeCat("mounts", r.Mounts)
	writeCat("netns", r.NetNS)
	writeCat("veths/links", r.Links)
	writeCat("cgroups", r.Cgroups)
	writeCat("nft_rules", r.NFTRules)
	writeCat("tc_qdiscs", r.TCQdiscs)
	writeCat("processes", r.Processes)
	writeCat("test_dirs", r.TestDirs)
	writeCat("quota_proj_ids", r.QuotaProjIDs)
	return strings.TrimSpace(b.String())
}

// Harness snapshots host resources before an integration test and fails on cleanup if any leak remains.
type Harness struct {
	opts   Options
	before Snapshot
}

// Require skips the test unless STRATA_ITEST=1 and running as root, then starts a Harness
// that automatically fails the test if any kernel resource leaks at cleanup.
func Require(t *testing.T, custom ...Options) *Harness {
	t.Helper()
	if os.Getenv("STRATA_ITEST") != "1" {
		t.Skip("set STRATA_ITEST=1 inside privileged Linux VM to run integration tests")
	}
	if os.Geteuid() != 0 {
		t.Skip("privileged integration tests require root")
	}
	opts := DefaultOptions()
	if len(custom) > 0 {
		opts = custom[0]
	}
	h, err := Start(context.Background(), opts)
	if err != nil {
		t.Fatalf("start testharness: %v", err)
	}
	t.Cleanup(func() {
		h.AssertClean(t)
	})
	return h
}

// Start takes a baseline host Snapshot for subsequent leak comparison.
func Start(ctx context.Context, opts Options) (*Harness, error) {
	probeFn := opts.ProbeFunc
	if probeFn == nil {
		probeFn = ProbeHost
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	before, err := probeFn(cctx, opts)
	if err != nil {
		return nil, fmt.Errorf("baseline host probe: %w", err)
	}
	return &Harness{
		opts:   opts,
		before: before,
	}, nil
}

// Check captures a fresh post-test snapshot and returns a LeakReport comparing against Before.
func (h *Harness) Check(ctx context.Context) (LeakReport, error) {
	probeFn := h.opts.ProbeFunc
	if probeFn == nil {
		probeFn = ProbeHost
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	after, err := probeFn(cctx, h.opts)
	if err != nil {
		return LeakReport{}, fmt.Errorf("post-test host probe: %w", err)
	}
	return DiffSnapshots(h.opts, h.before, after), nil
}

// AssertClean fails tb if any leaked mounts, netns, veths, cgroups, nft rules, tc qdiscs, processes,
// leftover test directories, or leaked XFS project quota IDs exist.
func (h *Harness) AssertClean(tb TestingTB) {
	tb.Helper()
	rep, err := h.Check(context.Background())
	if err != nil {
		tb.Fatalf("leak detector probe error: %v", err)
	}
	// If only XFS project quota records remain, allow a brief xfs_inodegc settle window before failing.
	if h.opts.ProbeFunc == nil &&
		len(rep.QuotaProjIDs) > 0 &&
		len(rep.Mounts) == 0 && len(rep.NetNS) == 0 && len(rep.Links) == 0 &&
		len(rep.Cgroups) == 0 && len(rep.NFTRules) == 0 && len(rep.TCQdiscs) == 0 &&
		len(rep.Processes) == 0 && len(rep.TestDirs) == 0 {
		for range 5 {
			time.Sleep(150 * time.Millisecond)
			rep, err = h.Check(context.Background())
			if err != nil || len(rep.QuotaProjIDs) == 0 {
				break
			}
		}
		if err != nil {
			tb.Fatalf("leak detector probe error: %v", err)
		}
	}
	if rep.HasLeaks() {
		tb.Fatalf("integration test left leaked host resources:\n%s", rep.String())
	}
}

// DiffSnapshots compares before and after Snapshots and reports newly leaked Strata/test resources.
func DiffSnapshots(opts Options, before, after Snapshot) LeakReport {
	var rep LeakReport

	beforeMounts := make(map[string]struct{}, len(before.Mounts))
	for _, m := range before.Mounts {
		beforeMounts[mountKey(m)] = struct{}{}
	}
	for _, m := range after.Mounts {
		if _, existed := beforeMounts[mountKey(m)]; existed {
			continue
		}
		if isRelevantMount(opts, m) {
			kind := m.FSType
			if m.IDMapped {
				kind += ",idmapped"
			}
			rep.Mounts = append(rep.Mounts, fmt.Sprintf("%s (%s src=%s)", m.MountPoint, kind, m.Source))
		}
	}

	rep.NetNS = diffFilteredStrings(before.NetNS, after.NetNS, func(s string) bool {
		return hasAnyPrefix(s, opts.NetNSPrefixes) || strings.Contains(strings.ToLower(s), "strata")
	})
	rep.Links = diffFilteredStrings(before.Links, after.Links, func(s string) bool {
		return hasAnyPrefix(s, opts.LinkPrefixes) || strings.Contains(strings.ToLower(s), "strata")
	})
	rep.Cgroups = diffFilteredStrings(before.Cgroups, after.Cgroups, func(s string) bool {
		return hasAnyPrefix(path.Base(s), opts.CgroupPrefixes) || strings.Contains(strings.ToLower(s), "strata")
	})
	rep.NFTRules = diffFilteredStrings(before.NFTRules, after.NFTRules, func(s string) bool {
		if opts.NFTablePrefix != "" && strings.Contains(s, opts.NFTablePrefix) {
			return true
		}
		return strings.Contains(strings.ToLower(s), "strata")
	})
	rep.TCQdiscs = diffFilteredStrings(before.TCQdiscs, after.TCQdiscs, func(s string) bool {
		for _, p := range opts.LinkPrefixes {
			if p != "" && strings.Contains(s, "dev "+p) {
				return true
			}
		}
		return strings.Contains(strings.ToLower(s), "strata")
	})
	rep.Processes = diffFilteredStrings(before.Processes, after.Processes, func(s string) bool {
		return true
	})
	rep.TestDirs = diffFilteredStrings(before.TestDirs, after.TestDirs, func(s string) bool {
		return true
	})
	rep.QuotaProjIDs = diffFilteredStrings(before.QuotaProjIDs, after.QuotaProjIDs, func(s string) bool {
		return true
	})

	return rep
}

func mountKey(m MountRecord) string {
	return fmt.Sprintf("%s|%s|%s|%t", m.MountID, m.MountPoint, m.FSType, m.IDMapped)
}

func isRelevantMount(opts Options, m MountRecord) bool {
	if m.IDMapped {
		return true
	}
	if m.FSType == "overlay" && (hasAnyPrefix(m.MountPoint, opts.MountPrefixes) || strings.Contains(m.MountPoint, "strata")) {
		return true
	}
	if hasAnyPrefix(m.MountPoint, opts.MountPrefixes) {
		return true
	}
	return strings.Contains(m.MountPoint, "strata")
}

func hasAnyPrefix(val string, prefixes []string) bool {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(val, p) {
			return true
		}
	}
	return false
}

func diffFilteredStrings(before, after []string, keep func(string) bool) []string {
	seen := make(map[string]struct{}, len(before))
	for _, s := range before {
		seen[s] = struct{}{}
	}
	var out []string
	for _, s := range after {
		if !keep(s) {
			continue
		}
		if _, ok := seen[s]; !ok {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// ParseMountInfo parses /proc/self/mountinfo lines into MountRecords including idmapped bind mounts.
func ParseMountInfo(raw string) []MountRecord {
	var out []MountRecord
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		sep := slices.Index(fields, "-")
		if sep < 6 || sep+3 > len(fields) {
			continue
		}
		mountOpts := strings.Split(fields[5], ",")
		var optFields []string
		if sep > 6 {
			optFields = fields[6:sep]
		}
		idmapped := slices.Contains(mountOpts, "idmapped")
		if !idmapped {
			for _, of := range optFields {
				if strings.HasPrefix(of, "idmapped") {
					idmapped = true
					break
				}
			}
		}
		out = append(out, MountRecord{
			MountID:    fields[0],
			MountPoint: unescapeOctal(fields[4]),
			Options:    fields[5],
			FSType:     fields[sep+1],
			Source:     unescapeOctal(fields[sep+2]),
			IDMapped:   idmapped,
		})
	}
	return out
}

func unescapeOctal(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] >= '0' && s[i+1] <= '7' && s[i+2] >= '0' && s[i+2] <= '7' && s[i+3] >= '0' && s[i+3] <= '7' {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ParseLinks parses `ip -o link show` output lines into interface names (stripping `@peer` suffixes).
func ParseLinks(raw string) []string {
	var links []string
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimSuffix(fields[1], ":")
		if at := strings.IndexByte(name, '@'); at > 0 {
			name = name[:at]
		}
		if name != "" {
			links = append(links, name)
		}
	}
	return links
}

// ParseNFTables extracts table and rule summary lines from `nft list ruleset` output.
func ParseNFTables(raw string, prefix string) []string {
	var out []string
	var curTable string
	var curChain string
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || line == "}" {
			continue
		}
		if strings.HasPrefix(line, "table ") {
			curTable = strings.TrimSuffix(line, " {")
			curChain = ""
			if prefix == "" || strings.Contains(curTable, prefix) {
				out = append(out, curTable)
			}
			continue
		}
		if curTable != "" && (prefix == "" || strings.Contains(curTable, prefix)) {
			if strings.HasPrefix(line, "chain ") {
				curChain = strings.TrimSuffix(line, " {")
				out = append(out, curTable+" -> "+curChain)
			} else if curChain != "" && !strings.HasPrefix(line, "type ") && !strings.HasPrefix(line, "policy ") {
				out = append(out, curTable+" -> "+curChain+" -> "+line)
			}
		}
	}
	return out
}

// ParseTCQdiscs parses `tc qdisc show` lines.
func ParseTCQdiscs(raw string) []string {
	var out []string
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// ParseXFSQuotaReport extracts active non-zero project quota IDs (blocks/inodes used or limits set)
// from `xfs_quota -x -c 'report -p -bi -N' <dir>` output.
func ParseXFSQuotaReport(raw string) []string {
	var out []string
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || !strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		idVal, err := strconv.ParseUint(strings.TrimPrefix(fields[0], "#"), 10, 32)
		if err != nil || idVal == 0 {
			continue
		}
		blkUsed, _ := strconv.ParseUint(fields[1], 10, 64)
		blkSoft, _ := strconv.ParseUint(fields[2], 10, 64)
		blkHard, _ := strconv.ParseUint(fields[3], 10, 64)
		inoUsed, _ := strconv.ParseUint(fields[6], 10, 64)
		inoSoft, _ := strconv.ParseUint(fields[7], 10, 64)
		inoHard, _ := strconv.ParseUint(fields[8], 10, 64)
		if blkUsed > 0 || blkSoft > 0 || blkHard > 0 || inoUsed > 0 || inoSoft > 0 || inoHard > 0 {
			out = append(out, fmt.Sprintf("#%d", idVal))
		}
	}
	return out
}
