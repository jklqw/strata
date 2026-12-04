package nft

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/jklqw/strata/internal/config"
	stratanet "github.com/jklqw/strata/internal/net"
	"github.com/jklqw/strata/internal/sandbox"
)

const (
	// DefaultTableName is the sole nftables table owned and managed by stratad.
	DefaultTableName = "strata"
	// DefaultMaxConntrack caps concurrent tracked connections per sandbox IP.
	DefaultMaxConntrack = 512
	// DefaultConnRatePerS caps new outbound connections per second per sandbox.
	DefaultConnRatePerS = 100
	// MinTCBurstBytes ensures tc TBF/police burst exceeds Ethernet MTU at low rates.
	MinTCBurstBytes int64 = 32 * 1024
)

var (
	// ErrInvalidPolicy indicates malformed firewall or traffic-shaping inputs.
	ErrInvalidPolicy = errors.New("invalid network policy")
)

// Options configures the nftables and tc Manager.
type Options struct {
	Config       *config.Config
	MaxConntrack int
	ConnRatePerS int
	NFTBin       string
	TCBin        string
	Logger       *slog.Logger
}

// RuleEntry captures one active sandbox's verified interface, MAC, IP, and shaping budget.
type RuleEntry struct {
	SandboxID     string
	HostVeth      string
	PeerMAC       string
	IPAddr        string
	GatewayIP     string
	NetEgressKBps int64
}

// RulesetSpec parameterizes a complete atomic render of `table inet strata`.
type RulesetSpec struct {
	TableName    string
	SubnetCIDR   string
	GatewayIP    string
	BlockedPorts []int
	AllowPrivate []string
	MaxConntrack int
	ConnRatePerS int
	Entries      []RuleEntry
}

// RenderRuleset validates spec and emits a deterministic, atomic `nft -f -` script
// owning only `table inet strata` (never flushing or touching foreign tables).
func RenderRuleset(spec RulesetSpec) (string, error) {
	tableName := strings.TrimSpace(spec.TableName)
	if tableName == "" {
		tableName = DefaultTableName
	}
	if err := validateIdent(tableName); err != nil {
		return "", err
	}

	nr, err := stratanet.ParseNetworkCIDR(spec.SubnetCIDR)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidPolicy, err)
	}
	gwIP := nr.GatewayIP
	if strings.TrimSpace(spec.GatewayIP) != "" {
		parsedGW, pErr := netip.ParseAddr(strings.TrimSpace(spec.GatewayIP))
		if pErr != nil || !parsedGW.Unmap().Is4() {
			return "", fmt.Errorf("%w: invalid gateway IP %q", ErrInvalidPolicy, spec.GatewayIP)
		}
		gwIP = parsedGW.Unmap()
	}

	ports, err := normalizePorts(spec.BlockedPorts)
	if err != nil {
		return "", err
	}
	allowPriv, err := normalizeCIDRs(spec.AllowPrivate)
	if err != nil {
		return "", err
	}

	maxConn := spec.MaxConntrack
	if maxConn <= 0 {
		maxConn = DefaultMaxConntrack
	}
	connRate := spec.ConnRatePerS
	if connRate <= 0 {
		connRate = DefaultConnRatePerS
	}
	connBurst := max(connRate*2, 20)

	entries := make([]RuleEntry, 0, len(spec.Entries))
	seenVeth := make(map[string]bool, len(spec.Entries))
	for _, e := range spec.Entries {
		if err := validateRuleEntry(&e, nr); err != nil {
			return "", err
		}
		if seenVeth[e.HostVeth] {
			continue
		}
		seenVeth[e.HostVeth] = true
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].HostVeth < entries[j].HostVeth
	})

	var b strings.Builder
	// Atomic transaction: create-if-missing, delete previous owned table, then install fresh ruleset.
	fmt.Fprintf(&b, "add table inet %s\n", tableName)
	fmt.Fprintf(&b, "delete table inet %s\n", tableName)
	fmt.Fprintf(&b, "table inet %s {\n", tableName)

	b.WriteString("  set strata_veths {\n")
	b.WriteString("    type ifname\n")
	if len(entries) > 0 {
		b.WriteString("    elements = { ")
		for i, e := range entries {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "%q", e.HostVeth)
		}
		b.WriteString(" }\n")
	}
	b.WriteString("  }\n")

	b.WriteString("  set strata_connlimit {\n")
	b.WriteString("    type ipv4_addr\n")
	b.WriteString("    flags dynamic\n")
	b.WriteString("  }\n")

	// Prerouting (-150): strict MAC/IP anti-spoof, drop IPv6/non-IPv4, rate & conntrack caps.
	b.WriteString("  chain prerouting {\n")
	b.WriteString("    type filter hook prerouting priority -150; policy accept;\n")
	b.WriteString("    iifname @strata_veths meta nfproto != ipv4 counter drop\n")
	for _, e := range entries {
		fmt.Fprintf(&b, "    iifname %q ether saddr != %s counter drop\n", e.HostVeth, e.PeerMAC)
		fmt.Fprintf(&b, "    iifname %q ip saddr != %s counter drop\n", e.HostVeth, e.IPAddr)
		fmt.Fprintf(&b, "    iifname %q ct state new limit rate over %d/second burst %d packets counter drop\n", e.HostVeth, connRate, connBurst)
		fmt.Fprintf(&b, "    iifname %q ct state new add @strata_connlimit { ip saddr ct count over %d } counter drop\n", e.HostVeth, maxConn)
	}
	b.WriteString("  }\n")

	// Input (-10): drop all sandbox->host traffic except DNS (53/udp, 53/tcp) on gateway IP.
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority -10; policy accept;\n")
	b.WriteString("    iifname @strata_veths ct state established,related counter accept\n")
	fmt.Fprintf(&b, "    iifname @strata_veths ip daddr %s tcp dport 53 counter accept\n", gwIP.String())
	fmt.Fprintf(&b, "    iifname @strata_veths ip daddr %s udp dport 53 counter accept\n", gwIP.String())
	b.WriteString("    iifname @strata_veths counter drop\n")
	b.WriteString("  }\n")

	// Forward (-10): block sandbox->sandbox, blocked ports (SMTP default), private/metadata unless allow_private, allow internet egress.
	b.WriteString("  chain forward {\n")
	b.WriteString("    type filter hook forward priority -10; policy accept;\n")
	b.WriteString("    ct state established,related counter accept\n")
	b.WriteString("    iifname @strata_veths oifname @strata_veths counter drop\n")
	if len(ports) > 0 {
		portList := joinInts(ports)
		fmt.Fprintf(&b, "    iifname @strata_veths tcp dport { %s } counter drop\n", portList)
		fmt.Fprintf(&b, "    iifname @strata_veths udp dport { %s } counter drop\n", portList)
	}
	if len(allowPriv) > 0 {
		fmt.Fprintf(&b, "    iifname @strata_veths oifname != @strata_veths ip daddr { %s } counter accept\n", strings.Join(allowPriv, ", "))
	}
	b.WriteString("    iifname @strata_veths ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } counter drop\n")
	b.WriteString("    iifname @strata_veths oifname != @strata_veths counter accept\n")
	b.WriteString("  }\n")

	// Postrouting (100 / srcnat): masquerade outbound internet traffic leaving non-sandbox interfaces.
	b.WriteString("  chain postrouting {\n")
	b.WriteString("    type nat hook postrouting priority 100; policy accept;\n")
	fmt.Fprintf(&b, "    ip saddr %s oifname != @strata_veths masquerade\n", nr.Prefix.String())
	b.WriteString("  }\n")

	b.WriteString("}\n")
	return b.String(), nil
}

// RenderTeardown returns an atomic nft script removing only `table inet strata`.
func RenderTeardown(tableName string) (string, error) {
	if strings.TrimSpace(tableName) == "" {
		tableName = DefaultTableName
	}
	if err := validateIdent(tableName); err != nil {
		return "", err
	}
	return fmt.Sprintf("add table inet %s\ndelete table inet %s\n", tableName, tableName), nil
}

// ComputeTCBurstBytes calculates a kernel-safe tc TBF/police burst buffer size in bytes for rateKBps.
func ComputeTCBurstBytes(rateKBps int64) int64 {
	if rateKBps <= 0 {
		return MinTCBurstBytes
	}
	// 25 ms worth of tokens at rateKBps (kbit/s -> bytes/sec = rateKBps * 125)
	burst := (rateKBps * 125) / 40
	if burst < MinTCBurstBytes {
		return MinTCBurstBytes
	}
	return burst
}

func validateIdent(s string) error {
	if len(s) == 0 || len(s) > 32 {
		return fmt.Errorf("%w: invalid identifier %q", ErrInvalidPolicy, s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return fmt.Errorf("%w: invalid character %q in identifier %q", ErrInvalidPolicy, c, s)
	}
	return nil
}

func validateRuleEntry(e *RuleEntry, nr stratanet.NetworkRange) error {
	if err := sandbox.ValidateID(e.SandboxID); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidPolicy, err)
	}
	if len(e.HostVeth) == 0 || len(e.HostVeth) > 15 {
		return fmt.Errorf("%w: invalid host_veth %q", ErrInvalidPolicy, e.HostVeth)
	}
	for i := 0; i < len(e.HostVeth); i++ {
		c := e.HostVeth[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return fmt.Errorf("%w: invalid character in host_veth %q", ErrInvalidPolicy, e.HostVeth)
	}
	hw, err := net.ParseMAC(strings.TrimSpace(e.PeerMAC))
	if err != nil || len(hw) != 6 {
		return fmt.Errorf("%w: invalid peer_mac %q", ErrInvalidPolicy, e.PeerMAC)
	}
	e.PeerMAC = hw.String()

	ip, err := netip.ParseAddr(strings.TrimSpace(e.IPAddr))
	if err != nil || !nr.ContainsAllocatable(ip) {
		return fmt.Errorf("%w: invalid sandbox ip %q outside %s", ErrInvalidPolicy, e.IPAddr, nr.Prefix.String())
	}
	e.IPAddr = ip.Unmap().String()
	return nil
}

func normalizePorts(ports []int) ([]int, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	seen := make(map[int]bool, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("%w: invalid blocked port %d", ErrInvalidPolicy, p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out, nil
}

func normalizeCIDRs(cidrs []string) ([]string, error) {
	if len(cidrs) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(cidrs))
	out := make([]string, 0, len(cidrs))
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("%w: invalid allow_private IPv4 CIDR %q", ErrInvalidPolicy, raw)
		}
		s := p.Masked().String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

func joinInts(nums []int) string {
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ", ")
}
