//go:build !linux

package nft

import (
	"context"
	"errors"

	stratanet "github.com/jklqw/strata/internal/net"
	"github.com/jklqw/strata/internal/sandbox"
)

var errLinuxOnly = errors.New("nftables and tc policy requires Linux")

// Manager stub for non-Linux client builds.
type Manager struct{}

var _ stratanet.PolicyApplier = (*Manager)(nil)

func NewManager(opts Options) (*Manager, error) {
	if opts.Config == nil {
		return nil, errors.New("nft manager requires non-nil config")
	}
	return &Manager{}, nil
}

func (m *Manager) ApplySandbox(context.Context, stratanet.SandboxNet, sandbox.Limits) error {
	return errLinuxOnly
}
func (m *Manager) UpdateBandwidth(context.Context, string, string, int64) error { return errLinuxOnly }
func (m *Manager) RemoveSandbox(context.Context, string, string) error         { return nil }
func (m *Manager) Reconcile(context.Context, []stratanet.SandboxNet) error     { return nil }
func (m *Manager) TeardownAll(context.Context) error                           { return nil }
