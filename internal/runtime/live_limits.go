package runtime

import (
	"context"
	"fmt"

	"github.com/jklqw/strata/internal/sandbox"
)

// ApplyLiveLimits atomically updates a running/paused sandbox's limits across:
//  1. Scheduler reservation (if configured)
//  2. Cgroup v2 (memory/cpu/pids)
//  3. Quota manager (disk_mb)
//  4. Network egress rate (if configured)
//
// On any step failure, previously applied scheduler/kernel changes are rolled
// back to prevLimits so DB, scheduler, and kernel never drift (§S076).
func (c *Controller) ApplyLiveLimits(ctx context.Context, sb *sandbox.Sandbox, prevLimits, nextLimits sandbox.Limits) error {
	if sb == nil {
		return nil
	}
	isActive := sb.State == sandbox.StateRunning || sb.State == sandbox.StatePaused
	if !isActive {
		return nil
	}

	nextSB := *sb
	nextSB.Limits = nextLimits
	prevSB := *sb
	prevSB.Limits = prevLimits

	reserved := false
	if c.scheduler != nil {
		if err := c.scheduler.Reserve(ctx, &nextSB); err != nil {
			return err
		}
		reserved = true
	}

	netLimiter, hasNetLimiter := c.net.(interface {
		ApplyLimits(context.Context, string, sandbox.Limits) error
	})

	rollback := func() {
		bg := context.WithoutCancel(ctx)
		if hasNetLimiter {
			_ = netLimiter.ApplyLimits(bg, sb.ID, prevLimits)
		}
		if c.cgroups != nil {
			_ = c.cgroups.ApplyLimits(bg, sb.ID, prevLimits)
		}
		if c.quota != nil {
			_ = c.quota.EnsureSandbox(bg, &prevSB)
		}
		if reserved && c.scheduler != nil {
			_ = c.scheduler.Reserve(bg, &prevSB)
		}
	}

	if c.cgroups != nil {
		if err := c.cgroups.ApplyLimits(ctx, sb.ID, nextLimits); err != nil {
			rollback()
			return fmt.Errorf("apply live cgroup limits: %w", err)
		}
	}
	if c.quota != nil {
		if err := c.quota.EnsureSandbox(ctx, &nextSB); err != nil {
			rollback()
			return fmt.Errorf("apply live disk quota: %w", err)
		}
	}
	if hasNetLimiter {
		if err := netLimiter.ApplyLimits(ctx, sb.ID, nextLimits); err != nil {
			rollback()
			return fmt.Errorf("apply live net egress limits: %w", err)
		}
	}
	return nil
}
