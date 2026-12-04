//go:build linux

package nft

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/config"
	stratanet "github.com/jklqw/strata/internal/net"
	"github.com/jklqw/strata/internal/sandbox"
)

const toolTimeout = 10 * time.Second

// Manager applies atomic nftables policy in `table inet strata` and per-veth `tc` bandwidth limits on Linux.
type Manager struct {
	cfg          *config.Config
	maxConntrack int
	connRatePerS int
	nftBin       string
	tcBin        string
	logger       *slog.Logger

	mu      sync.Mutex
	entries map[string]RuleEntry
}

var _ stratanet.PolicyApplier = (*Manager)(nil)

// NewManager constructs an nftables/tc policy Manager.
func NewManager(opts Options) (*Manager, error) {
	if opts.Config == nil {
		return nil, errors.New("nft manager requires non-nil config")
	}
	if _, err := stratanet.ParseNetworkCIDR(opts.Config.Net.CIDR); err != nil {
		return nil, err
	}
	maxConn := opts.MaxConntrack
	if maxConn <= 0 {
		maxConn = DefaultMaxConntrack
	}
	connRate := opts.ConnRatePerS
	if connRate <= 0 {
		connRate = opts.Config.Abuse.ConnRatePerS
	}
	if connRate <= 0 {
		connRate = DefaultConnRatePerS
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{
		cfg:          opts.Config,
		maxConntrack: maxConn,
		connRatePerS: connRate,
		nftBin:       strings.TrimSpace(opts.NFTBin),
		tcBin:        strings.TrimSpace(opts.TCBin),
		logger:       logger,
		entries:      make(map[string]RuleEntry),
	}, nil
}

// ApplySandbox installs per-sandbox anti-spoofing, conntrack, isolation, NAT, and tc rate limits.
func (m *Manager) ApplySandbox(ctx context.Context, snet stratanet.SandboxNet, limits sandbox.Limits) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.ensureBinariesLocked(); err != nil {
		return err
	}

	kbps := limits.NetEgressKBps
	if kbps <= 0 {
		kbps = m.cfg.Limits.Max.NetEgressKBps
	}

	prev, hadPrev := m.entries[snet.SandboxID]
	m.entries[snet.SandboxID] = RuleEntry{
		SandboxID:     snet.SandboxID,
		HostVeth:      snet.HostVeth,
		PeerMAC:       snet.PeerMAC,
		IPAddr:        snet.IPAddr,
		GatewayIP:     snet.GatewayIP,
		NetEgressKBps: kbps,
	}

	if err := m.applyRulesLocked(ctx); err != nil {
		if hadPrev {
			m.entries[snet.SandboxID] = prev
		} else {
			delete(m.entries, snet.SandboxID)
		}
		return err
	}

	if kbps > 0 {
		if err := m.applyTCLocked(ctx, snet.HostVeth, kbps); err != nil {
			if hadPrev {
				m.entries[snet.SandboxID] = prev
			} else {
				delete(m.entries, snet.SandboxID)
			}
			_ = m.applyRulesLocked(context.WithoutCancel(ctx))
			return err
		}
	}

	return nil
}

// UpdateBandwidth updates live tc egress/ingress shaping on hostVeth for a running sandbox.
func (m *Manager) UpdateBandwidth(ctx context.Context, sandboxID, hostVeth string, netEgressKBps int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.ensureBinariesLocked(); err != nil {
		return err
	}
	kbps := netEgressKBps
	if kbps <= 0 {
		kbps = m.cfg.Limits.Max.NetEgressKBps
	}
	if kbps <= 0 {
		return m.removeTCLocked(ctx, hostVeth)
	}
	if err := m.applyTCLocked(ctx, hostVeth, kbps); err != nil {
		return err
	}
	if rec, ok := m.entries[sandboxID]; ok {
		rec.NetEgressKBps = kbps
		m.entries[sandboxID] = rec
	}
	return nil
}

// RemoveSandbox strips tc qdiscs from hostVeth and removes sandboxID from `table inet strata`.
func (m *Manager) RemoveSandbox(ctx context.Context, sandboxID, hostVeth string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.ensureBinariesLocked(); err != nil {
		return err
	}

	var errs []error
	if hostVeth != "" {
		if err := m.removeTCLocked(ctx, hostVeth); err != nil {
			errs = append(errs, err)
		}
	}
	delete(m.entries, sandboxID)
	if len(m.entries) == 0 {
		if err := m.teardownTableLocked(ctx); err != nil {
			errs = append(errs, err)
		}
	} else {
		if err := m.applyRulesLocked(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Reconcile atomically synchronizes `table inet strata` and active `tc` qdiscs to match active sandboxes.
func (m *Manager) Reconcile(ctx context.Context, active []stratanet.SandboxNet) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.ensureBinariesLocked(); err != nil {
		return err
	}

	next := make(map[string]RuleEntry, len(active))
	for _, snet := range active {
		kbps := snet.TCKbps
		if kbps <= 0 {
			kbps = m.cfg.Limits.Max.NetEgressKBps
		}
		next[snet.SandboxID] = RuleEntry{
			SandboxID:     snet.SandboxID,
			HostVeth:      snet.HostVeth,
			PeerMAC:       snet.PeerMAC,
			IPAddr:        snet.IPAddr,
			GatewayIP:     snet.GatewayIP,
			NetEgressKBps: kbps,
		}
	}
	m.entries = next

	var errs []error
	if len(m.entries) == 0 {
		if err := m.teardownTableLocked(ctx); err != nil {
			errs = append(errs, err)
		}
	} else {
		if err := m.applyRulesLocked(ctx); err != nil {
			errs = append(errs, err)
		}
		for _, e := range m.entries {
			if e.NetEgressKBps > 0 {
				if err := m.applyTCLocked(ctx, e.HostVeth, e.NetEgressKBps); err != nil {
					errs = append(errs, fmt.Errorf("reconcile tc on %s: %w", e.HostVeth, err))
				}
			}
		}
	}
	return errors.Join(errs...)
}

// TeardownAll deletes only `table inet strata`, leaving foreign firewall tables intact.
func (m *Manager) TeardownAll(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.ensureBinariesLocked(); err != nil {
		return err
	}
	clear(m.entries)
	return m.teardownTableLocked(ctx)
}

func (m *Manager) applyRulesLocked(ctx context.Context) error {
	list := make([]RuleEntry, 0, len(m.entries))
	for e := range maps.Values(m.entries) {
		list = append(list, e)
	}
	script, err := RenderRuleset(RulesetSpec{
		TableName:    DefaultTableName,
		SubnetCIDR:   m.cfg.Net.CIDR,
		BlockedPorts: m.cfg.Net.BlockedPorts,
		AllowPrivate: m.cfg.Net.AllowPrivate,
		MaxConntrack: m.maxConntrack,
		ConnRatePerS: m.connRatePerS,
		Entries:      list,
	})
	if err != nil {
		return err
	}
	return m.runNFTBatch(ctx, script)
}

func (m *Manager) teardownTableLocked(ctx context.Context) error {
	script, err := RenderTeardown(DefaultTableName)
	if err != nil {
		return err
	}
	return m.runNFTBatch(ctx, script)
}

func (m *Manager) runNFTBatch(ctx context.Context, script string) error {
	cctx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, m.nftBin, "-f", "-") // #nosec G204 -- fixed nft binary invoked via -f - with validated ruleset
	cmd.Stdin = strings.NewReader(script)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("apply nft ruleset: %w (%s)", err, strings.TrimSpace(buf.String()))
	}
	return nil
}

func (m *Manager) applyTCLocked(ctx context.Context, hostVeth string, kbps int64) error {
	burstBytes := ComputeTCBurstBytes(kbps)
	rateArg := strconv.FormatInt(kbps, 10) + "kbit"
	burstArg := strconv.FormatInt(burstBytes, 10)

	// Host veth egress shaping (traffic entering sandbox).
	if _, err := m.runTC(ctx, "qdisc", "replace", "dev", hostVeth, "root", "tbf",
		"rate", rateArg, "burst", burstArg, "latency", "50ms"); err != nil {
		return fmt.Errorf("tc root tbf on %s: %w", hostVeth, err)
	}
	// Host veth ingress policing (traffic leaving sandbox = net_egress_kbps).
	if _, err := m.runTC(ctx, "qdisc", "replace", "dev", hostVeth, "ingress"); err != nil {
		return fmt.Errorf("tc ingress qdisc on %s: %w", hostVeth, err)
	}
	if _, err := m.runTC(ctx, "filter", "replace", "dev", hostVeth,
		"parent", "ffff:", "protocol", "ip", "u32", "match", "u32", "0", "0",
		"police", "rate", rateArg, "burst", burstArg, "drop", "flowid", ":1"); err != nil {
		return fmt.Errorf("tc ingress police on %s: %w", hostVeth, err)
	}
	return nil
}

func (m *Manager) removeTCLocked(ctx context.Context, hostVeth string) error {
	var errs []error
	for _, args := range [][]string{
		{"qdisc", "del", "dev", hostVeth, "root"},
		{"qdisc", "del", "dev", hostVeth, "ingress"},
	} {
		out, err := m.runTC(ctx, args...)
		if err != nil && !isTCNotFound(out, err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) runTC(ctx context.Context, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, m.tcBin, args...) // #nosec G204 -- fixed tc binary invoked with validated argv
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	if err != nil {
		return buf.String(), fmt.Errorf("tc %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(buf.String()))
	}
	return buf.String(), nil
}

func (m *Manager) ensureBinariesLocked() error {
	if m.nftBin == "" {
		resolved, err := resolveTool("nft")
		if err != nil {
			return fmt.Errorf("resolve nft binary: %w", err)
		}
		m.nftBin = resolved
	}
	if m.tcBin == "" {
		resolved, err := resolveTool("tc")
		if err != nil {
			return fmt.Errorf("resolve tc binary: %w", err)
		}
		m.tcBin = resolved
	}
	return nil
}

func resolveTool(name string) (string, error) {
	if resolved, err := exec.LookPath(name); err == nil {
		return resolved, nil
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		cand := filepath.Join(dir, name)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() { // #nosec G304 -- fixed system binary path
			return cand, nil
		}
	}
	return "", fmt.Errorf("%q not found in PATH or standard sbin/bin", name)
}

func isTCNotFound(out string, err error) bool {
	lower := strings.ToLower(out + " " + err.Error())
	return strings.Contains(lower, "cannot find device") ||
		strings.Contains(lower, "cannot delete qdisc with handle of zero") ||
		strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "invalid handle")
}
