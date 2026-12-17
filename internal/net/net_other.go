//go:build !linux

package net

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

var errLinuxOnly = errors.New("sandbox host networking requires Linux")

// Manager manages host L3 networking, IPAM, and DNS on Linux; non-Linux builds expose IPAM only.
type Manager struct {
	ipam       *IPAM
	dnsServers []string
	logger     *slog.Logger
	mu         sync.Mutex
}

// NewManager validates configuration and constructs a non-Linux stub Manager.
func NewManager(opts Options) (*Manager, error) {
	if opts.Config == nil {
		return nil, errors.New("net manager requires non-nil config")
	}
	if opts.DB == nil {
		return nil, errors.New("net manager requires non-nil sqlite store")
	}
	sandboxesDir := opts.SandboxesDir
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
		ipam:       ipam,
		dnsServers: []string{ipam.Range().GatewayIP.String()},
		logger:     logger,
	}, nil
}

func (m *Manager) IPAM() *IPAM          { return m.ipam }
func (m *Manager) DNSServers() []string { return append([]string(nil), m.dnsServers...) }
func (m *Manager) GatewayIP() string    { return m.ipam.Range().GatewayIP.String() }
func (m *Manager) Close() error         { return nil }
func (m *Manager) InitHost(context.Context) error {
	return errLinuxOnly
}
func (m *Manager) SetupSandbox(context.Context, *sandbox.Sandbox) (*SandboxNet, error) {
	return nil, errLinuxOnly
}
func (m *Manager) TeardownSandbox(context.Context, string) error {
	return nil
}
func (m *Manager) Reconcile(context.Context, map[string]bool) error {
	return nil
}
func (m *Manager) ReconcileWithGuard(context.Context, map[string]bool, func(string) (func(), bool)) error {
	return nil
}
func (m *Manager) ApplyLimits(context.Context, string, sandbox.Limits) error {
	return nil
}
func (m *Manager) DB() *store.Store { return m.ipam.db }
