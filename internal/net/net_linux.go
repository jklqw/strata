//go:build linux

package net

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

const cmdTimeout = 10 * time.Second

// Manager orchestrates Linux host L3 networking (dummy gateway interface, per-sandbox /32 P2P veths,
// persistent IPAM, host-local DNS forwarding, reversible ip_forward, and crash-safe orphan reconcile).
type Manager struct {
	cfg       *config.Config
	db        *store.Store
	ipam      *IPAM
	logger    *slog.Logger
	hostIface string
	ipBin     string
	sysctlBin string
	dnsPort   int
	dnsQPS    float64
	dnsBurst  float64
	policy    PolicyApplier

	mu             sync.Mutex
	dns            *DNSForwarder
	hostReady      bool
	changedForward bool
	origForward    string
}

// NewManager validates configuration, initializes IPAM, and prepares the host network manager.
func NewManager(opts Options) (*Manager, error) {
	if opts.Config == nil {
		return nil, errors.New("net manager requires non-nil config")
	}
	if opts.DB == nil {
		return nil, errors.New("net manager requires non-nil sqlite store")
	}
	hostIface := strings.TrimSpace(opts.Config.Net.Bridge)
	if err := validateInterfaceName(hostIface); err != nil {
		return nil, err
	}
	sandboxesDir := strings.TrimSpace(opts.SandboxesDir)
	if sandboxesDir == "" {
		sandboxesDir = opts.Config.SandboxesDir()
	}
	ipam, err := NewIPAM(IPAMOptions{
		DB:           opts.DB,
		CIDR:         opts.Config.Net.CIDR,
		SandboxesDir: sandboxesDir,
	})
	if err != nil {
		return nil, err
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Manager{
		cfg:       opts.Config,
		db:        opts.DB,
		ipam:      ipam,
		logger:    logger,
		hostIface: hostIface,
		ipBin:     strings.TrimSpace(opts.IPBin),
		sysctlBin: strings.TrimSpace(opts.SysctlBin),
		dnsPort:   opts.DNSPort,
		dnsQPS:    opts.DNSRateQPS,
		dnsBurst:  opts.DNSRateBurst,
		policy:    opts.Policy,
	}, nil
}

// IPAM returns the persistent SQLite IP address allocator.
func (m *Manager) IPAM() *IPAM { return m.ipam }

// SetPolicyApplier wires the S038 firewall/shaping PolicyApplier.
func (m *Manager) SetPolicyApplier(p PolicyApplier) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policy = p
}

// DNSServers returns the configured gateway DNS server IP list for sandbox /etc/resolv.conf.
func (m *Manager) DNSServers() []string {
	return []string{m.ipam.Range().GatewayIP.String()}
}

// GatewayIP returns the host gateway IPv4 address on hostIface.
func (m *Manager) GatewayIP() string {
	return m.ipam.Range().GatewayIP.String()
}

// HostInterface returns the dummy L3 interface name (default "strata0").
func (m *Manager) HostInterface() string {
	return m.hostIface
}

// DNSStats returns DNS forwarder metrics if running.
func (m *Manager) DNSStats() DNSStats {
	m.mu.Lock()
	dns := m.dns
	m.mu.Unlock()
	if dns == nil {
		return DNSStats{}
	}
	return dns.Stats()
}

// InitHost idempotently configures the dummy L3 gateway interface (ADR-0011), reversibly enables
// net.ipv4.ip_forward, starts the host-local DNS forwarder bound strictly to <gwIP>:53, and
// delegates global firewall table initialization if PolicyApplier is attached.
func (m *Manager) InitHost(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.ensureBinariesLocked(); err != nil {
		return err
	}

	gwIP := m.ipam.Range().GatewayIP.String()

	// Ensure dummy L3 anchor exists and has NOT collided with an unexpected foreign device type.
	if out, err := m.runTool(ctx, m.ipBin, "-o", "-d", "link", "show", "dev", m.hostIface); err == nil {
		if !strings.Contains(out, "dummy") {
			return fmt.Errorf("%w: interface %q exists and is not a dummy L3 device (ADR-0011)", ErrInvalidConfig, m.hostIface)
		}
	} else {
		if _, addErr := m.runTool(ctx, m.ipBin, "link", "add", m.hostIface, "type", "dummy"); addErr != nil {
			return fmt.Errorf("create dummy gateway interface %s: %w", m.hostIface, addErr)
		}
	}

	rollbackIface := !m.hostReady
	cleanupOnErr := func() {
		if rollbackIface {
			_, _ = m.runTool(context.WithoutCancel(ctx), m.ipBin, "link", "del", m.hostIface)
		}
		if m.changedForward {
			_ = writeProcSys("net/ipv4/ip_forward", m.origForward)
			m.changedForward = false
		}
		if m.dns != nil {
			_ = m.dns.Close()
			m.dns = nil
		}
	}

	if _, err := m.runTool(ctx, m.ipBin, "addr", "replace", gwIP+"/32", "dev", m.hostIface); err != nil {
		cleanupOnErr()
		return fmt.Errorf("assign gateway IP %s on %s: %w", gwIP, m.hostIface, err)
	}
	if err := writeProcSysOptional("net/ipv6/conf/"+m.hostIface+"/disable_ipv6", "1"); err != nil {
		cleanupOnErr()
		return fmt.Errorf("disable ipv6 on %s: %w", m.hostIface, err)
	}
	if _, err := m.runTool(ctx, m.ipBin, "link", "set", "dev", m.hostIface, "up"); err != nil {
		cleanupOnErr()
		return fmt.Errorf("bring up %s: %w", m.hostIface, err)
	}

	curFwd, err := readProcSys("net/ipv4/ip_forward")
	if err != nil {
		cleanupOnErr()
		return fmt.Errorf("read net.ipv4.ip_forward: %w", err)
	}
	if curFwd != "1" {
		if !m.changedForward {
			m.origForward = curFwd
			m.changedForward = true
		}
		if err := writeProcSys("net/ipv4/ip_forward", "1"); err != nil {
			cleanupOnErr()
			return fmt.Errorf("enable net.ipv4.ip_forward: %w", err)
		}
	}

	if m.dns == nil {
		dnsPort := m.dnsPort
		if dnsPort == 0 {
			dnsPort = DefaultDNSPort
		}
		dns, err := StartDNSForwarder(DNSOptions{
			Range:     m.ipam.Range(),
			ListenIP:  m.ipam.Range().GatewayIP,
			Port:      dnsPort,
			Upstreams: m.cfg.Net.DNSUpstreams,
			RateQPS:   m.dnsQPS,
			RateBurst: m.dnsBurst,
			Logger:    m.logger,
		})
		if err != nil {
			cleanupOnErr()
			return fmt.Errorf("start host DNS forwarder: %w", err)
		}
		m.dns = dns
	}

	m.hostReady = true
	return nil
}

// SetupSandbox creates the per-sandbox netns and L3 /32 point-to-point veth pair,
// installs permanent ARP neighbors, disables IPv6, configures per-netns ping_group_range,
// records state in SQLite sandbox_net, and rolls back cleanly on any failure (R10).
func (m *Manager) SetupSandbox(ctx context.Context, sb *sandbox.Sandbox) (*SandboxNet, error) {
	if sb == nil {
		return nil, errors.New("sandbox must not be nil")
	}
	if err := sandbox.ValidateID(sb.ID); err != nil {
		return nil, err
	}

	m.mu.Lock()
	if !m.hostReady {
		m.mu.Unlock()
		if err := m.InitHost(ctx); err != nil {
			return nil, err
		}
		m.mu.Lock()
	}
	policy := m.policy
	m.mu.Unlock()

	if err := m.ensureBinariesLocked(); err != nil {
		return nil, err
	}

	ipStr := strings.TrimSpace(sb.IPAddr)
	if ipStr == "" {
		var err error
		ipStr, err = m.ipam.AllocateIP(ctx, sb.ID)
		if err != nil {
			return nil, fmt.Errorf("allocate ip for sandbox %s: %w", sb.ID, err)
		}
		sb.IPAddr = ipStr
	}
	sbIP, err := validateIPv4Addr(ipStr, m.ipam.Range())
	if err != nil {
		return nil, err
	}

	netnsName := NetnsName(sb.ID)
	netnsPath := NetnsPath(sb.ID)
	hostVeth := HostVethName(sb.ID)
	if err := validateInterfaceName(hostVeth); err != nil {
		return nil, err
	}
	peerMAC := DeriveMAC("peer", sb.ID)
	hostMAC := DeriveMAC("host", sb.ID)
	gwIP := m.ipam.Range().GatewayIP.String()

	// Ensure /run/netns exists and clear any stale leftover netns/veth from prior crashes.
	if err := os.MkdirAll("/run/netns", 0o755); err != nil { // #nosec G301 -- standard iproute2 netns runtime dir
		return nil, fmt.Errorf("ensure /run/netns: %w", err)
	}
	m.bestEffortDeleteInterfaces(ctx, netnsName, hostVeth)

	nowNS := time.Now().UTC().UnixNano()
	if err := m.upsertNetRecord(ctx, SandboxNet{
		SandboxID: sb.ID,
		NetnsName: netnsName,
		NetnsPath: netnsPath,
		HostVeth:  hostVeth,
		PeerMAC:   peerMAC,
		HostMAC:   hostMAC,
		IPAddr:    sbIP.String(),
		GatewayIP: gwIP,
		TCKbps:    sb.Limits.NetEgressKBps,
	}, false, nowNS); err != nil {
		return nil, fmt.Errorf("record sandbox_net intent: %w", err)
	}

	armed := true
	var rollbacks []func()
	defer func() {
		if !armed {
			return
		}
		cctx := context.WithoutCancel(ctx)
		for i := len(rollbacks) - 1; i >= 0; i-- {
			rollbacks[i]()
		}
		_ = m.deleteNetRecord(cctx, sb.ID)
	}()

	if _, err := m.runTool(ctx, m.ipBin, "netns", "add", netnsName); err != nil {
		return nil, fmt.Errorf("create netns %s: %w", netnsName, err)
	}
	rollbacks = append(rollbacks, func() {
		_, _ = m.runTool(context.WithoutCancel(ctx), m.ipBin, "netns", "del", netnsName)
	})

	if _, err := m.runTool(ctx, m.ipBin, "link", "add", hostVeth, "type", "veth", "peer", "name", "eth0", "netns", netnsName); err != nil {
		return nil, fmt.Errorf("create veth pair %s: %w", hostVeth, err)
	}
	rollbacks = append(rollbacks, func() {
		_, _ = m.runTool(context.WithoutCancel(ctx), m.ipBin, "link", "del", hostVeth)
	})

	// Host veth configuration (ADR-0011): static LAA MAC, strict rp_filter, no ARP learning, IPv6 off, /32 P2P route + permanent neighbor.
	if _, err := m.runTool(ctx, m.ipBin, "link", "set", "dev", hostVeth, "address", hostMAC); err != nil {
		return nil, fmt.Errorf("set host veth %s MAC: %w", hostVeth, err)
	}
	if err := writeProcSys("net/ipv4/conf/"+hostVeth+"/rp_filter", "1"); err != nil {
		return nil, fmt.Errorf("enable rp_filter on %s: %w", hostVeth, err)
	}
	if err := writeProcSys("net/ipv4/conf/"+hostVeth+"/arp_accept", "0"); err != nil {
		return nil, fmt.Errorf("disable arp_accept on %s: %w", hostVeth, err)
	}
	if err := writeProcSys("net/ipv4/conf/"+hostVeth+"/route_localnet", "0"); err != nil {
		return nil, fmt.Errorf("disable route_localnet on %s: %w", hostVeth, err)
	}
	if err := writeProcSysOptional("net/ipv6/conf/"+hostVeth+"/disable_ipv6", "1"); err != nil {
		return nil, fmt.Errorf("disable ipv6 on %s: %w", hostVeth, err)
	}
	if _, err := m.runTool(ctx, m.ipBin, "addr", "replace", gwIP, "peer", sbIP.String()+"/32", "dev", hostVeth); err != nil {
		return nil, fmt.Errorf("assign host peer route %s -> %s: %w", hostVeth, sbIP.String(), err)
	}
	if _, err := m.runTool(ctx, m.ipBin, "link", "set", "dev", hostVeth, "up"); err != nil {
		return nil, fmt.Errorf("bring up host veth %s: %w", hostVeth, err)
	}
	if _, err := m.runTool(ctx, m.ipBin, "neigh", "replace", sbIP.String(), "lladdr", peerMAC, "dev", hostVeth, "nud", "permanent"); err != nil {
		return nil, fmt.Errorf("pin permanent neighbor %s on %s: %w", sbIP.String(), hostVeth, err)
	}

	// Sandbox netns configuration: loopback, fixed eth0 MAC, /32 P2P IP, default route via gateway, permanent GW ARP, sysctls.
	netnsSteps := [][]string{
		{"-n", netnsName, "link", "set", "dev", "lo", "up"},
		{"-n", netnsName, "link", "set", "dev", "eth0", "address", peerMAC},
		{"-n", netnsName, "addr", "replace", sbIP.String(), "peer", gwIP + "/32", "dev", "eth0"},
		{"-n", netnsName, "link", "set", "dev", "eth0", "up"},
		{"-n", netnsName, "route", "replace", "default", "via", gwIP, "dev", "eth0"},
		{"-n", netnsName, "neigh", "replace", gwIP, "lladdr", hostMAC, "dev", "eth0", "nud", "permanent"},
	}
	for _, args := range netnsSteps {
		if _, err := m.runTool(ctx, m.ipBin, args...); err != nil {
			return nil, fmt.Errorf("configure netns %s (%v): %w", netnsName, args, err)
		}
	}

	if _, err := m.runTool(ctx, m.ipBin,
		"netns", "exec", netnsName,
		m.sysctlBin, "-q", "-e", "-w",
		"net.ipv4.ping_group_range=0 2147483647",
		"net.ipv6.conf.all.disable_ipv6=1",
		"net.ipv6.conf.default.disable_ipv6=1",
		"net.ipv6.conf.lo.disable_ipv6=1",
	); err != nil {
		return nil, fmt.Errorf("configure sysctls in netns %s: %w", netnsName, err)
	}

	dnsServers := m.DNSServers()
	if m.dns != nil {
		dnsServers = []string{m.dns.ListenAddr().Addr().String()}
	}
	snet := &SandboxNet{
		SandboxID:  sb.ID,
		NetnsName:  netnsName,
		NetnsPath:  netnsPath,
		HostVeth:   hostVeth,
		PeerMAC:    peerMAC,
		HostMAC:    hostMAC,
		IPAddr:     sbIP.String(),
		GatewayIP:  gwIP,
		DNSServers: dnsServers,
		TCKbps:     sb.Limits.NetEgressKBps,
	}

	nftActive := false
	if policy != nil {
		if err := policy.ApplySandbox(ctx, *snet, sb.Limits); err != nil {
			return nil, fmt.Errorf("apply sandbox network policy: %w", err)
		}
		nftActive = true
		rollbacks = append(rollbacks, func() {
			_ = policy.RemoveSandbox(context.WithoutCancel(ctx), sb.ID, hostVeth)
		})
	}
	_ = m.upsertNetRecord(ctx, *snet, nftActive, time.Now().UTC().UnixNano())

	armed = false
	return snet, nil
}

// TeardownSandbox removes firewall/shaping rules, host veth, named netns, and sandbox_net row
// idempotently while keeping the persistent IPAM allocation intact until Purge.
func (m *Manager) TeardownSandbox(ctx context.Context, sandboxID string) error {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return err
	}
	if err := m.ensureBinariesLocked(); err != nil {
		return err
	}

	netnsName := NetnsName(sandboxID)
	hostVeth := HostVethName(sandboxID)
	if rec, ok, err := m.getNetRecord(ctx, sandboxID); err == nil && ok {
		if rec.NetnsName != "" {
			netnsName = rec.NetnsName
		}
		if rec.HostVeth != "" {
			hostVeth = rec.HostVeth
		}
	}

	var errs []error
	m.mu.Lock()
	policy := m.policy
	m.mu.Unlock()
	if policy != nil {
		if err := policy.RemoveSandbox(ctx, sandboxID, hostVeth); err != nil {
			errs = append(errs, err)
		}
	}

	if err := m.deleteLinkIfExists(ctx, hostVeth); err != nil {
		errs = append(errs, err)
	}
	if err := m.deleteNetnsIfExists(ctx, netnsName); err != nil {
		errs = append(errs, err)
	}
	if err := m.deleteNetRecord(ctx, sandboxID); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// ApplyLimits dynamically updates tc bandwidth shaping when limits.net_egress_kbps changes on a running sandbox.
func (m *Manager) ApplyLimits(ctx context.Context, sandboxID string, limits sandbox.Limits) error {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return err
	}
	rec, ok, err := m.getNetRecord(ctx, sandboxID)
	if err != nil || !ok {
		return err
	}
	m.mu.Lock()
	policy := m.policy
	m.mu.Unlock()
	if policy != nil {
		if updater, has := policy.(BandwidthUpdater); has && rec.HostVeth != "" {
			if err := updater.UpdateBandwidth(ctx, sandboxID, rec.HostVeth, limits.NetEgressKBps); err != nil {
				return err
			}
		}
	}
	_, err = m.db.DB().ExecContext(ctx, `UPDATE sandbox_net SET tc_kbps = ?, updated_at = ? WHERE sandbox_id = ?`,
		limits.NetEgressKBps, time.Now().UTC().UnixNano(), sandboxID)
	return err
}

// Reconcile cleans up leaked sandbox_net DB rows, orphan strata-* netns files, and orphan st-* veths,
// and ensures host firewall policy matches active sandboxes.
func (m *Manager) Reconcile(ctx context.Context, activeIDs map[string]bool) error {
	return m.ReconcileWithGuard(ctx, activeIDs, nil)
}

// ReconcileWithGuard reconciles sandbox network resources using acquireSweep per sandbox
// so concurrently starting/stopping sandboxes are skipped cleanly without global locking.
func (m *Manager) ReconcileWithGuard(
	ctx context.Context,
	activeIDs map[string]bool,
	acquireSweep func(sandboxID string) (unlock func(), ok bool),
) error {
	if err := m.ensureBinariesLocked(); err != nil {
		return err
	}

	var errs []error
	rows, err := m.listNetRecords(ctx)
	if err != nil {
		errs = append(errs, fmt.Errorf("list sandbox_net during reconcile: %w", err))
	}

	activeVeths := make(map[string]bool)
	activeNetns := make(map[string]bool)
	activeBySB := make(map[string]bool)
	var activeNets []SandboxNet
	recordActiveNet := func(rec SandboxNet) {
		if activeBySB[rec.SandboxID] {
			return
		}
		activeBySB[rec.SandboxID] = true
		activeNets = append(activeNets, rec)
		if rec.HostVeth != "" {
			activeVeths[rec.HostVeth] = true
		}
		if rec.NetnsName != "" {
			activeNetns[rec.NetnsName] = true
		}
	}

	for _, rec := range rows {
		if activeIDs[rec.SandboxID] {
			recordActiveNet(rec)
			continue
		}
		var unlock func()
		if acquireSweep != nil {
			var ok bool
			unlock, ok = acquireSweep(rec.SandboxID)
			if !ok {
				recordActiveNet(rec)
				continue
			}
		}
		if tErr := m.TeardownSandbox(ctx, rec.SandboxID); tErr != nil {
			errs = append(errs, fmt.Errorf("teardown stale net %s: %w", rec.SandboxID, tErr))
		}
		if unlock != nil {
			unlock()
		}
	}

	// Ensure deterministic names for any active IDs lacking a DB row match aren't prematurely deleted.
	for id, active := range activeIDs {
		if active {
			activeVeths[HostVethName(id)] = true
			activeNetns[NetnsName(id)] = true
		}
	}

	// Sweep orphan strata-* netns entries in /run/netns (re-checking DB/guard first against concurrent Start).
	if entries, rErr := os.ReadDir("/run/netns"); rErr == nil {
		for _, ent := range entries {
			name := ent.Name()
			if !strings.HasPrefix(name, DefaultNetnsPrefix) || activeNetns[name] {
				continue
			}
			var sbID string
			if m.ipam != nil && m.ipam.db != nil {
				if qErr := m.ipam.db.DB().QueryRowContext(ctx, `SELECT sandbox_id FROM sandbox_net WHERE netns_name = ? LIMIT 1`, name).Scan(&sbID); qErr == nil && sbID != "" {
					if activeIDs[sbID] {
						continue
					}
					if acquireSweep != nil {
						unlock, ok := acquireSweep(sbID)
						if !ok {
							continue
						}
						dErr := m.deleteNetnsIfExists(ctx, name)
						unlock()
						if dErr != nil {
							errs = append(errs, fmt.Errorf("delete orphan netns %s: %w", name, dErr))
						}
						continue
					}
				}
			}
			if dErr := m.deleteNetnsIfExists(ctx, name); dErr != nil {
				errs = append(errs, fmt.Errorf("delete orphan netns %s: %w", name, dErr))
			}
		}
	}

	// Sweep orphan st-* host veth links (re-checking DB/guard first against concurrent Start).
	if out, lErr := m.runTool(ctx, m.ipBin, "-o", "link", "show"); lErr == nil {
		for _, ifName := range parseLinkNames(out) {
			if !strings.HasPrefix(ifName, DefaultVethPrefix) || activeVeths[ifName] {
				continue
			}
			var sbID string
			if m.ipam != nil && m.ipam.db != nil {
				if qErr := m.ipam.db.DB().QueryRowContext(ctx, `SELECT sandbox_id FROM sandbox_net WHERE host_veth = ? LIMIT 1`, ifName).Scan(&sbID); qErr == nil && sbID != "" {
					if activeIDs[sbID] {
						continue
					}
					if acquireSweep != nil {
						unlock, ok := acquireSweep(sbID)
						if !ok {
							continue
						}
						dErr := m.deleteLinkIfExists(ctx, ifName)
						unlock()
						if dErr != nil {
							errs = append(errs, fmt.Errorf("delete orphan veth %s: %w", ifName, dErr))
						}
						continue
					}
				}
			}
			if dErr := m.deleteLinkIfExists(ctx, ifName); dErr != nil {
				errs = append(errs, fmt.Errorf("delete orphan veth %s: %w", ifName, dErr))
			}
		}
	}

	// Include any new sandbox_net rows started concurrently before rewriting table inet strata.
	if acquireSweep != nil {
		if latestRows, lErr := m.listNetRecords(ctx); lErr == nil {
			for _, rec := range latestRows {
				if activeIDs[rec.SandboxID] || activeBySB[rec.SandboxID] {
					continue
				}
				if unlock, ok := acquireSweep(rec.SandboxID); ok {
					unlock()
				} else {
					recordActiveNet(rec)
				}
			}
		}
	}

	m.mu.Lock()
	policy := m.policy
	m.mu.Unlock()
	if policy != nil {
		if pErr := policy.Reconcile(ctx, activeNets); pErr != nil {
			errs = append(errs, fmt.Errorf("reconcile network policy: %w", pErr))
		}
	}

	return errors.Join(errs...)
}

// Close stops the host DNS forwarder and, if no sandboxes remain active, removes strata0,
// tears down daemon firewall tables, and restores net.ipv4.ip_forward if this instance modified it.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var errs []error
	if m.dns != nil {
		if err := m.dns.Close(); err != nil {
			errs = append(errs, err)
		}
		m.dns = nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	remaining, err := m.countActiveRecords(ctx)
	hasActive := err != nil || remaining > 0
	if err != nil {
		errs = append(errs, err)
	}

	if !hasActive && m.hostReady {
		if m.policy != nil {
			if pErr := m.policy.TeardownAll(ctx); pErr != nil {
				errs = append(errs, pErr)
			}
		}
		if m.ipBin != "" {
			if lErr := m.deleteLinkIfExists(ctx, m.hostIface); lErr != nil {
				errs = append(errs, lErr)
			}
		}
		if m.changedForward {
			if fErr := writeProcSys("net/ipv4/ip_forward", m.origForward); fErr != nil {
				errs = append(errs, fmt.Errorf("restore net.ipv4.ip_forward=%s: %w", m.origForward, fErr))
			}
			m.changedForward = false
		}
		m.hostReady = false
	}
	return errors.Join(errs...)
}

func (m *Manager) ensureBinariesLocked() error {
	if m.ipBin == "" {
		resolved, err := resolveToolBinary("ip")
		if err != nil {
			return fmt.Errorf("resolve ip binary: %w", err)
		}
		m.ipBin = resolved
	}
	if m.sysctlBin == "" {
		resolved, err := resolveToolBinary("sysctl")
		if err != nil {
			return fmt.Errorf("resolve sysctl binary: %w", err)
		}
		m.sysctlBin = resolved
	}
	return nil
}

func (m *Manager) bestEffortDeleteInterfaces(ctx context.Context, netnsName, hostVeth string) {
	_ = m.deleteLinkIfExists(ctx, hostVeth)
	_ = m.deleteNetnsIfExists(ctx, netnsName)
}

func (m *Manager) deleteLinkIfExists(ctx context.Context, ifName string) error {
	if strings.TrimSpace(ifName) == "" {
		return nil
	}
	out, err := m.runTool(ctx, m.ipBin, "link", "del", ifName)
	if err != nil && !isNotExistNetworkOutput(out, err) {
		return fmt.Errorf("ip link del %s: %w (%s)", ifName, err, strings.TrimSpace(out))
	}
	return nil
}

func (m *Manager) deleteNetnsIfExists(ctx context.Context, netnsName string) error {
	if strings.TrimSpace(netnsName) == "" {
		return nil
	}
	out, err := m.runTool(ctx, m.ipBin, "netns", "del", netnsName)
	if err != nil && !isNotExistNetworkOutput(out, err) {
		return fmt.Errorf("ip netns del %s: %w (%s)", netnsName, err, strings.TrimSpace(out))
	}
	return nil
}

func (m *Manager) runTool(ctx context.Context, bin string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...) // #nosec G204 -- resolved system tool binary + fixed/validated argv
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	if err != nil {
		return buf.String(), fmt.Errorf("%s %s: %w (%s)", filepath.Base(bin), strings.Join(args, " "), err, strings.TrimSpace(buf.String()))
	}
	return buf.String(), nil
}

func (m *Manager) upsertNetRecord(ctx context.Context, rec SandboxNet, nftActive bool, nowNS int64) error {
	nftInt := 0
	if nftActive {
		nftInt = 1
	}
	_, err := m.db.DB().ExecContext(ctx, `
		INSERT INTO sandbox_net (
			sandbox_id, netns_name, netns_path, host_veth, peer_mac, host_mac,
			ip_addr, gateway_ip, nft_active, tc_kbps, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(sandbox_id) DO UPDATE SET
			netns_name = excluded.netns_name,
			netns_path = excluded.netns_path,
			host_veth  = excluded.host_veth,
			peer_mac   = excluded.peer_mac,
			host_mac   = excluded.host_mac,
			ip_addr    = excluded.ip_addr,
			gateway_ip = excluded.gateway_ip,
			nft_active = excluded.nft_active,
			tc_kbps    = excluded.tc_kbps,
			updated_at = excluded.updated_at`,
		rec.SandboxID, rec.NetnsName, rec.NetnsPath, rec.HostVeth, rec.PeerMAC, rec.HostMAC,
		rec.IPAddr, rec.GatewayIP, nftInt, rec.TCKbps, nowNS, nowNS,
	)
	return err
}

func (m *Manager) getNetRecord(ctx context.Context, sandboxID string) (SandboxNet, bool, error) {
	var rec SandboxNet
	var nftActive int
	err := m.db.DB().QueryRowContext(ctx, `
		SELECT sandbox_id, netns_name, netns_path, host_veth, peer_mac, host_mac, ip_addr, gateway_ip, nft_active, tc_kbps
		FROM sandbox_net WHERE sandbox_id = ?`, sandboxID).Scan(
		&rec.SandboxID, &rec.NetnsName, &rec.NetnsPath, &rec.HostVeth,
		&rec.PeerMAC, &rec.HostMAC, &rec.IPAddr, &rec.GatewayIP, &nftActive, &rec.TCKbps,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return SandboxNet{}, false, nil
	}
	if err != nil {
		return SandboxNet{}, false, err
	}
	return rec, true, nil
}

func (m *Manager) listNetRecords(ctx context.Context) ([]SandboxNet, error) {
	rows, err := m.db.DB().QueryContext(ctx, `
		SELECT sandbox_id, netns_name, netns_path, host_veth, peer_mac, host_mac, ip_addr, gateway_ip, tc_kbps
		FROM sandbox_net`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []SandboxNet
	for rows.Next() {
		var rec SandboxNet
		if err := rows.Scan(
			&rec.SandboxID, &rec.NetnsName, &rec.NetnsPath, &rec.HostVeth,
			&rec.PeerMAC, &rec.HostMAC, &rec.IPAddr, &rec.GatewayIP, &rec.TCKbps,
		); err != nil {
			return nil, err
		}
		rec.DNSServers = m.DNSServers()
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (m *Manager) deleteNetRecord(ctx context.Context, sandboxID string) error {
	_, err := m.db.DB().ExecContext(ctx, `DELETE FROM sandbox_net WHERE sandbox_id = ?`, sandboxID)
	return err
}

func (m *Manager) countActiveRecords(ctx context.Context) (int, error) {
	var count int
	err := m.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sandbox_net`).Scan(&count)
	return count, err
}

func resolveToolBinary(name string) (string, error) {
	if resolved, err := exec.LookPath(name); err == nil {
		return resolved, nil
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		cand := filepath.Join(dir, name)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() { // #nosec G304 -- fixed system binary directory
			return cand, nil
		}
	}
	return "", fmt.Errorf("%q not found in PATH or standard sbin/bin directories", name)
}

func isNotExistNetworkOutput(out string, err error) bool {
	lower := strings.ToLower(out + " " + err.Error())
	return strings.Contains(lower, "cannot find device") ||
		strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "does not exist") ||
		strings.Contains(lower, "cannot remove namespace file")
}

func parseLinkNames(ipOut string) []string {
	var names []string
	for _, line := range strings.Split(ipOut, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Format: "<idx>: <ifname>@<peer>: <flags>..."
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 2 {
			continue
		}
		ifField := strings.TrimSpace(parts[1])
		if at := strings.IndexByte(ifField, '@'); at >= 0 {
			ifField = ifField[:at]
		}
		if ifField != "" {
			names = append(names, ifField)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func readProcSys(rel string) (string, error) {
	fd, err := openProcSys(rel, unix.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer func() { _ = fd.Close() }()
	raw, err := io.ReadAll(io.LimitReader(fd, 128))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func writeProcSysOptional(rel, val string) error {
	err := writeProcSys(rel, val)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func writeProcSys(rel, val string) error {
	fd, err := openProcSys(rel, unix.O_WRONLY|unix.O_TRUNC)
	if err != nil {
		return err
	}
	if _, wErr := fd.WriteString(val + "\n"); wErr != nil {
		_ = fd.Close()
		return wErr
	}
	return fd.Close()
}

func openProcSys(rel string, flags int) (*os.File, error) {
	if strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") || strings.ContainsRune(rel, '\x00') {
		return nil, fmt.Errorf("unsafe proc/sys relative path %q", rel)
	}
	rootFD, err := unix.Open("/proc/sys", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(rootFD) }()

	fd, err := unix.Openat2(rootFD, rel, &unix.OpenHow{
		Flags:   uint64(flags | unix.O_CLOEXEC), // #nosec G115 -- valid POSIX open flags
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "/proc/sys/"+rel), nil // #nosec G115 -- valid non-negative file descriptor from openat2
}
