package net

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

const (
	// DefaultNetnsPrefix prefixes every per-sandbox named Linux network namespace in /run/netns.
	DefaultNetnsPrefix = "strata-"
	// DefaultVethPrefix prefixes every host-side sandbox veth device (st-<12hex>, total 15 chars <= IFNAMSIZ).
	DefaultVethPrefix = "st-"
)

// PolicyApplier configures and reconciles per-sandbox firewall/shaping rules (implemented in S038).
type PolicyApplier interface {
	ApplySandbox(ctx context.Context, snet SandboxNet, limits sandbox.Limits) error
	RemoveSandbox(ctx context.Context, sandboxID, hostVeth string) error
	Reconcile(ctx context.Context, active []SandboxNet) error
	TeardownAll(ctx context.Context) error
}

// BandwidthUpdater optionally updates live tc shaping on an active sandbox veth.
type BandwidthUpdater interface {
	UpdateBandwidth(ctx context.Context, sandboxID, hostVeth string, netEgressKBps int64) error
}

// Options configures the host network, IPAM, and DNS Manager.
type Options struct {
	Config       *config.Config
	DB           *store.Store
	Logger       *slog.Logger
	SandboxesDir string
	IPBin        string
	SysctlBin    string
	DNSPort      int
	DNSRateQPS   float64
	DNSRateBurst float64
	Policy       PolicyApplier
}

// SandboxNet captures resolved runtime network parameters for one sandbox.
type SandboxNet struct {
	SandboxID  string
	NetnsName  string
	NetnsPath  string
	HostVeth   string
	PeerMAC    string
	HostMAC    string
	IPAddr     string
	GatewayIP  string
	DNSServers []string
	TCKbps     int64
}

// HostVethName returns the deterministic, <= 15-char Linux interface name ("st-" + 12 hex) for sandboxID.
func HostVethName(sandboxID string) string {
	sum := sha256.Sum256([]byte(sandboxID))
	return DefaultVethPrefix + hex.EncodeToString(sum[:6])
}

// NetnsName returns the Linux network namespace name ("strata-" + sandboxID).
func NetnsName(sandboxID string) string {
	return DefaultNetnsPrefix + sandboxID
}

// NetnsPath returns the bind-mounted network namespace path under /run/netns.
func NetnsPath(sandboxID string) string {
	return "/run/netns/" + NetnsName(sandboxID)
}

// DeriveMAC produces a deterministic unicast locally-administered Ethernet MAC address for tag + sandboxID.
func DeriveMAC(tag, sandboxID string) string {
	sum := sha256.Sum256([]byte(tag + ":" + sandboxID))
	var b [6]byte
	copy(b[:], sum[:6])
	b[0] = (b[0] & 0xfe) | 0x02 // clear multicast bit, set local bit
	return net.HardwareAddr(b[:]).String()
}

func validateInterfaceName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > 15 {
		return fmt.Errorf("%w: interface name %q must be 1..15 chars", ErrInvalidConfig, name)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return fmt.Errorf("%w: interface name %q contains disallowed character %q", ErrInvalidConfig, name, c)
	}
	return nil
}

func validateIPv4Addr(raw string, netRange NetworkRange) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: invalid IP %q: %w", ErrInvalidConfig, raw, err)
	}
	addr = addr.Unmap()
	if !netRange.ContainsAllocatable(addr) {
		return netip.Addr{}, fmt.Errorf("%w: sandbox IP %s outside allocatable range %s..%s",
			ErrInvalidConfig, addr.String(), netRange.FirstHostIP.String(), netRange.LastHostIP.String())
	}
	return addr, nil
}
