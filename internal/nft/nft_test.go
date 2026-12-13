package nft

import (
	"errors"
	"strings"
	"testing"

	"github.com/jklqw/strata/internal/config"
)

func TestRenderRulesetDeterministicAndScoped(t *testing.T) {
	t.Parallel()

	spec := RulesetSpec{
		SubnetCIDR:   "10.88.0.0/16",
		BlockedPorts: []int{587, 25, 465, 25},
		AllowPrivate: []string{"172.16.10.0/24", "10.99.0.0/16"},
		MaxConntrack: 256,
		ConnRatePerS: 40,
		Entries: []RuleEntry{
			{
				SandboxID: "sbx-b",
				HostVeth:  "st-bbbbbbbbbbbb",
				PeerMAC:   "02:73:74:bb:bb:bb",
				IPAddr:    "10.88.0.3",
			},
			{
				SandboxID: "sbx-a",
				HostVeth:  "st-aaaaaaaaaaaa",
				PeerMAC:   "02:73:74:aa:aa:aa",
				IPAddr:    "10.88.0.2",
			},
		},
	}

	script, err := RenderRuleset(spec)
	if err != nil {
		t.Fatalf("RenderRuleset: %v", err)
	}

	// Never flush ruleset globally; only manage our own `table inet strata`.
	if strings.Contains(script, "flush ruleset") {
		t.Fatalf("ruleset must never contain global flush ruleset:\n%s", script)
	}
	if !strings.Contains(script, "add table inet strata\ndelete table inet strata\ntable inet strata {") {
		t.Fatalf("missing atomic table replace header:\n%s", script)
	}

	// Sorted veths and ports.
	idxA := strings.Index(script, `iifname "st-aaaaaaaaaaaa"`)
	idxB := strings.Index(script, `iifname "st-bbbbbbbbbbbb"`)
	if idxA < 0 || idxB < 0 || idxA > idxB {
		t.Fatalf("expected deterministic veth ordering, got idxA=%d idxB=%d", idxA, idxB)
	}

	for _, want := range []string{
		`iifname @strata_veths meta nfproto != ipv4 counter drop`,
		`iifname "st-aaaaaaaaaaaa" ether saddr != 02:73:74:aa:aa:aa counter drop`,
		`iifname "st-aaaaaaaaaaaa" ip saddr != 10.88.0.2 counter drop`,
		`iifname "st-aaaaaaaaaaaa" ct state new limit rate over 40/second burst 80 packets counter drop`,
		`iifname "st-aaaaaaaaaaaa" ct state new add @strata_connlimit { ip saddr ct count over 256 } counter drop`,
		`iifname @strata_veths ip daddr 10.88.0.1 tcp dport 53 counter accept`,
		`iifname @strata_veths ip daddr 10.88.0.1 udp dport 53 counter accept`,
		`iifname @strata_veths counter drop`,
		`iifname @strata_veths oifname @strata_veths counter drop`,
		`iifname @strata_veths tcp dport { 25, 465, 587 } counter drop`,
		`iifname @strata_veths udp dport { 25, 465, 587 } counter drop`,
		`iifname @strata_veths oifname != @strata_veths ip daddr { 10.99.0.0/16, 172.16.10.0/24 } counter accept`,
		`169.254.0.0/16`,
		`ip saddr 10.88.0.0/16 oifname != @strata_veths masquerade`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("rendered ruleset missing %q:\n%s", want, script)
		}
	}

	// Ensure sandbox->sandbox drop and blocked_ports precede allow_private and generic private drops.
	idxSbxDrop := strings.Index(script, "iifname @strata_veths oifname @strata_veths counter drop")
	idxPortDrop := strings.Index(script, "tcp dport { 25, 465, 587 } counter drop")
	idxAllowPriv := strings.Index(script, "10.99.0.0/16, 172.16.10.0/24")
	idxPrivDrop := strings.Index(script, "169.254.0.0/16")
	if idxSbxDrop >= idxPortDrop || idxPortDrop >= idxAllowPriv || idxAllowPriv >= idxPrivDrop {
		t.Fatalf("forward rule precedence invalid: sbx=%d port=%d allow=%d priv=%d", idxSbxDrop, idxPortDrop, idxAllowPriv, idxPrivDrop)
	}
}

func TestRenderRulesetValidationNegatives(t *testing.T) {
	t.Parallel()

	base := RulesetSpec{
		SubnetCIDR: "10.88.0.0/16",
		Entries: []RuleEntry{
			{
				SandboxID: "sbx-1",
				HostVeth:  "st-111111111111",
				PeerMAC:   "02:73:74:11:11:11",
				IPAddr:    "10.88.0.2",
			},
		},
	}

	cases := []struct {
		name string
		edit func(*RulesetSpec)
	}{
		{
			name: "invalid table name",
			edit: func(s *RulesetSpec) { s.TableName = "strata; flush ruleset" },
		},
		{
			name: "invalid subnet",
			edit: func(s *RulesetSpec) { s.SubnetCIDR = "not-a-cidr" },
		},
		{
			name: "invalid gateway IP",
			edit: func(s *RulesetSpec) { s.GatewayIP = "::1" },
		},
		{
			name: "invalid port zero",
			edit: func(s *RulesetSpec) { s.BlockedPorts = []int{0} },
		},
		{
			name: "invalid port over 65535",
			edit: func(s *RulesetSpec) { s.BlockedPorts = []int{70000} },
		},
		{
			name: "invalid allow_private ipv6",
			edit: func(s *RulesetSpec) { s.AllowPrivate = []string{"fd00::/8"} },
		},
		{
			name: "invalid sandbox id",
			edit: func(s *RulesetSpec) { s.Entries[0].SandboxID = "../bad" },
		},
		{
			name: "invalid host_veth injection",
			edit: func(s *RulesetSpec) { s.Entries[0].HostVeth = "st-1\nflush" },
		},
		{
			name: "invalid host_veth too long",
			edit: func(s *RulesetSpec) { s.Entries[0].HostVeth = "st-123456789012345" },
		},
		{
			name: "invalid mac",
			edit: func(s *RulesetSpec) { s.Entries[0].PeerMAC = "zz:zz:zz:zz:zz:zz" },
		},
		{
			name: "ip outside subnet",
			edit: func(s *RulesetSpec) { s.Entries[0].IPAddr = "192.168.1.5" },
		},
		{
			name: "gateway ip assigned to sandbox entry",
			edit: func(s *RulesetSpec) { s.Entries[0].IPAddr = "10.88.0.1" },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spec := RulesetSpec{
				SubnetCIDR:   base.SubnetCIDR,
				BlockedPorts: append([]int(nil), base.BlockedPorts...),
				AllowPrivate: append([]string(nil), base.AllowPrivate...),
				Entries:      append([]RuleEntry(nil), base.Entries...),
			}
			tc.edit(&spec)
			if _, err := RenderRuleset(spec); !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("expected ErrInvalidPolicy for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestRenderTeardown(t *testing.T) {
	t.Parallel()

	s, err := RenderTeardown("")
	if err != nil {
		t.Fatalf("RenderTeardown: %v", err)
	}
	if s != "add table inet strata\ndelete table inet strata\n" {
		t.Fatalf("unexpected teardown script %q", s)
	}
	if _, err := RenderTeardown("bad table!"); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected ErrInvalidPolicy for bad table name, got %v", err)
	}
}

func TestComputeTCBurstBytes(t *testing.T) {
	t.Parallel()

	if got := ComputeTCBurstBytes(100); got != MinTCBurstBytes {
		t.Fatalf("low rate burst = %d, want %d", got, MinTCBurstBytes)
	}
	if got := ComputeTCBurstBytes(100_000); got <= MinTCBurstBytes {
		t.Fatalf("100mbit burst = %d, expected > %d", got, MinTCBurstBytes)
	}
}

func TestNewManagerValidation(t *testing.T) {
	t.Parallel()

	if _, err := NewManager(Options{}); err == nil {
		t.Fatal("expected error for nil config")
	}
	cfg := config.Default()
	cfg.Net.CIDR = "bad-cidr"
	if _, err := NewManager(Options{Config: cfg}); err == nil {
		t.Fatal("expected error for invalid cidr")
	}
	cfg = config.Default()
	mgr, err := NewManager(Options{Config: cfg})
	if err != nil {
		t.Fatalf("NewManager default: %v", err)
	}
	if mgr == nil {
		t.Fatal("expected non-nil manager")
	}
}
