package main

import (
	"context"

	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/idle"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/snapshot"
)

type daemonIdleDeps struct {
	sandboxes   *sandbox.Manager
	ctrl        *runtime.Controller
	checkpoints *checkpoint.Service
}

func (d *daemonIdleDeps) ListSandboxes(ctx context.Context) ([]*sandbox.Sandbox, error) {
	return d.sandboxes.List(ctx, sandbox.ListFilter{})
}

func (d *daemonIdleDeps) ActivityChecks(_ context.Context, _ string) idle.Checks {
	return idle.Checks{}
}

func (d *daemonIdleDeps) FreezeSandbox(ctx context.Context, sandboxID string) error {
	_, err := d.ctrl.Pause(ctx, sandboxID)
	return err
}

func (d *daemonIdleDeps) FinalCheckpoint(ctx context.Context, sandboxID string) error {
	if d.checkpoints == nil {
		return nil
	}
	_, err := d.checkpoints.CreateSync(ctx, sandboxID, checkpoint.CreateRequest{
		Scope: checkpoint.ScopeBoth,
		Kind:  checkpoint.KindAuto,
		Mode:  snapshot.ModeConsistent,
	})
	return err
}

func (d *daemonIdleDeps) StopSandbox(ctx context.Context, sandboxID string) error {
	_, err := d.ctrl.Stop(ctx, sandboxID)
	return err
}

func (d *daemonIdleDeps) EvictSandbox(ctx context.Context, sandboxID string) error {
	_, err := d.ctrl.Evict(ctx, sandboxID, runtime.EvictOptions{})
	return err
}
