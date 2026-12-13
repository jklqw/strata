package quota

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

// ProjectQuotaState captures kernel per-project block and inode accounting and limits.
type ProjectQuotaState struct {
	BytesUsed    uint64
	InodesUsed   uint64
	BlkSoftBytes uint64
	BlkHardBytes uint64
	InoSoft      uint64
	InoHard      uint64
	Active       bool
}

// Backend abstracts OS-level project ID inheritance and kernel quotactl calls.
type Backend interface {
	SetProjectIDRecursive(baseDir string, relPath string, projID uint32) error
	GetProjectQuota(mountPath string, projID uint32) (ProjectQuotaState, error)
	SetProjectQuota(mountPath string, projID uint32, blkSoftBB, blkHardBB, inoSoft, inoHard uint64) error
	ClearProjectQuota(mountPath string, projID uint32) error
}

// SandboxLookup retrieves persisted sandbox spec/state for quota enforcement.
type SandboxLookup interface {
	Get(ctx context.Context, id string) (*sandbox.Sandbox, error)
	List(ctx context.Context, filter sandbox.ListFilter) ([]*sandbox.Sandbox, error)
}

// Options configures a quota Manager.
type Options struct {
	Mode              string
	DataDir           string
	SandboxesDir      string
	ProjIDBase        uint32
	RebalanceInterval time.Duration
	DB                *store.Store
	Bus               *events.Bus
	Sandboxes         SandboxLookup
	Backend           Backend
	Logger            *slog.Logger
}

// Manager implements persistent dual project ID allocation, kernel XFS/ext4 quota enforcement,
// ADR-0012 elastic rebalancing, O(1) usage reporting, threshold events, and dev soft-du fallback.
type Manager struct {
	mode              string
	dataDir           string
	sandboxesDir      string
	projIDBase        uint32
	rebalanceInterval time.Duration
	db                *store.Store
	bus               *events.Bus
	sandboxes         SandboxLookup
	backend           Backend
	logger            *slog.Logger

	softDUWarnOnce sync.Once

	sbMu sync.Mutex
	sb   map[string]*sync.Mutex

	loopMu   sync.Mutex
	wg       sync.WaitGroup
	closed   bool
	closedCh chan struct{}
}

// NewManager validates options and constructs a quota Manager.
func NewManager(opts Options) (*Manager, error) {
	if opts.DB == nil {
		return nil, fmt.Errorf("%w: sqlite store is required", ErrInvalidConfig)
	}
	mode := strings.TrimSpace(opts.Mode)
	if mode == "" {
		mode = ModeXFSPrjQuota
	}
	switch mode {
	case ModeXFSPrjQuota, ModeExt4PrjQuota, ModeSoftDU:
	default:
		return nil, fmt.Errorf("%w: unsupported quota.mode %q", ErrInvalidConfig, mode)
	}
	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir == "" {
		return nil, fmt.Errorf("%w: data_dir is required", ErrInvalidConfig)
	}
	sandboxesDir := strings.TrimSpace(opts.SandboxesDir)
	if sandboxesDir == "" {
		sandboxesDir = filepath.Join(dataDir, "sandboxes")
	}
	projBase := opts.ProjIDBase
	if projBase == 0 {
		projBase = DefaultProjIDBase
	}
	interval := opts.RebalanceInterval
	if interval <= 0 {
		interval = DefaultRebalanceInterval
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	backend := opts.Backend
	if backend == nil {
		backend = newKernelBackend()
	}

	m := &Manager{
		mode:              mode,
		dataDir:           filepath.Clean(dataDir),
		sandboxesDir:      filepath.Clean(sandboxesDir),
		projIDBase:        projBase,
		rebalanceInterval: interval,
		db:                opts.DB,
		bus:               opts.Bus,
		sandboxes:         opts.Sandboxes,
		backend:           backend,
		logger:            logger,
		sb:                make(map[string]*sync.Mutex),
		closedCh:          make(chan struct{}),
	}
	if mode == ModeSoftDU {
		m.warnSoftDU()
	}
	return m, nil
}

// SetSandboxes wires sandbox lookup after Manager construction (breaks create-time init cycles).
func (m *Manager) SetSandboxes(lookup SandboxLookup) {
	m.sandboxes = lookup
}

// Mode returns the configured quota driver mode.
func (m *Manager) Mode() string {
	return m.mode
}

func (m *Manager) driverUsesKernelQuota() bool {
	return m.mode == ModeXFSPrjQuota || m.mode == ModeExt4PrjQuota
}

func (m *Manager) warnSoftDU() {
	m.softDUWarnOnce.Do(func() {
		m.logger.Warn("quota.mode=soft-du is active (DEV ONLY): kernel hard ENOSPC disk limits are disabled; using O(N) upper+home directory scans")
	})
}

func (m *Manager) lockSandbox(sandboxID string) func() {
	m.sbMu.Lock()
	l, ok := m.sb[sandboxID]
	if !ok {
		l = &sync.Mutex{}
		m.sb[sandboxID] = l
	}
	m.sbMu.Unlock()
	l.Lock()
	return l.Unlock
}

// EnsureSandbox applies inheritable project IDs to upper+work (shared proj_id_sys) and home (proj_id_home)
// and enforces combined limits via elastic rebalancing.
func (m *Manager) EnsureSandbox(ctx context.Context, sb *sandbox.Sandbox) error {
	if sb == nil {
		return fmt.Errorf("%w: nil sandbox", ErrInvalidConfig)
	}
	unlock := m.lockSandbox(sb.ID)
	defer unlock()

	return m.ensureSandboxLocked(ctx, sb)
}

func (m *Manager) ensureSandboxLocked(ctx context.Context, sb *sandbox.Sandbox) error {
	if m.mode == ModeSoftDU {
		m.warnSoftDU()
		_, err := m.rebalanceLocked(ctx, sb)
		return err
	}

	alloc, err := m.GetAllocation(ctx, sb.ID)
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		if _, _, aErr := m.Allocate(ctx, sb.ID); aErr != nil {
			return aErr
		}
		alloc, err = m.GetAllocation(ctx, sb.ID)
		if err != nil {
			return err
		}
	}

	// ADR-0004: upper/ AND work/ MUST share proj_id_sys so overlayfs copy-up never returns EXDEV.
	if err := m.ensureDirProjID(sb.ID, "upper", alloc.ProjIDSys); err != nil {
		return fmt.Errorf("label sandbox upper proj_id=%d: %w", alloc.ProjIDSys, err)
	}
	if err := m.ensureDirProjID(sb.ID, "work", alloc.ProjIDSys); err != nil {
		return fmt.Errorf("label sandbox work proj_id=%d: %w", alloc.ProjIDSys, err)
	}
	if err := m.ensureDirProjID(sb.ID, "home", alloc.ProjIDHome); err != nil {
		return fmt.Errorf("label sandbox home proj_id=%d: %w", alloc.ProjIDHome, err)
	}

	_, err = m.rebalanceWithAllocLocked(ctx, sb, alloc)
	return err
}

func (m *Manager) ensureDirProjID(sandboxID, sub string, projID uint32) error {
	rel := filepath.Join(sandboxID, sub)
	if err := m.backend.SetProjectIDRecursive(m.sandboxesDir, rel, projID); err != nil {
		if os.IsNotExist(err) {
			return err
		}
		return err
	}
	return nil
}

// RebalanceSandbox queries current sys/home usage and updates dynamic hard limits + threshold events.
func (m *Manager) RebalanceSandbox(ctx context.Context, sandboxID string) (*Usage, error) {
	if m.sandboxes == nil {
		return nil, fmt.Errorf("%w: sandbox lookup is not configured", ErrInvalidConfig)
	}
	sb, err := m.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	unlock := m.lockSandbox(sandboxID)
	defer unlock()
	return m.rebalanceLocked(ctx, sb)
}

// ApplyLimits implements sandbox.LiveLimitsApplier for live disk_mb PATCH updates.
func (m *Manager) ApplyLimits(ctx context.Context, sandboxID string, limits sandbox.Limits) error {
	var sb *sandbox.Sandbox
	if m.sandboxes != nil {
		var err error
		sb, err = m.sandboxes.Get(ctx, sandboxID)
		if err != nil {
			return err
		}
		sb.Limits.DiskMB = limits.DiskMB
	} else {
		sb = &sandbox.Sandbox{ID: sandboxID, Limits: limits}
	}
	unlock := m.lockSandbox(sandboxID)
	defer unlock()
	return m.ensureSandboxLocked(ctx, sb)
}

// Usage reports live system_diff_bytes, home_bytes, combined budget, and current per-project limits.
func (m *Manager) Usage(ctx context.Context, sandboxID string) (*Usage, error) {
	if m.sandboxes == nil {
		return nil, fmt.Errorf("%w: sandbox lookup is not configured", ErrInvalidConfig)
	}
	sb, err := m.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	unlock := m.lockSandbox(sandboxID)
	defer unlock()
	return m.measureLocked(ctx, sb)
}

// BeforeWrite guarantees project ID inheritance and fresh elastic headroom prior to a Home API upload,
// and checks soft-du caps before staging writes.
func (m *Manager) BeforeWrite(ctx context.Context, sb *sandbox.Sandbox) error {
	if sb == nil {
		return nil
	}
	unlock := m.lockSandbox(sb.ID)
	defer unlock()

	if err := m.ensureSandboxLocked(ctx, sb); err != nil {
		return err
	}
	u, err := m.measureLocked(ctx, sb)
	if err != nil {
		return err
	}
	if m.mode == ModeSoftDU && u.LimitBytes > 0 && u.TotalBytes >= u.LimitBytes {
		return quotaExceededError{msg: fmt.Sprintf("combined disk usage %d bytes >= limit %d bytes (soft-du)", u.TotalBytes, u.LimitBytes)}
	}
	return nil
}

type quotaExceededError struct {
	msg string
}

func (e quotaExceededError) Error() string {
	return ErrQuotaExceeded.Error() + ": " + e.msg
}

func (e quotaExceededError) Unwrap() error {
	return ErrQuotaExceeded
}

func (e quotaExceededError) QuotaExceeded() bool {
	return true
}

// AfterMutation triggers a fast rebalance and threshold check after a Home API write or delete.
func (m *Manager) AfterMutation(ctx context.Context, sandboxID string) {
	if _, err := m.RebalanceSandbox(ctx, sandboxID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		m.logger.Debug("post-home-mutation quota rebalance failed",
			slog.String("sandbox_id", sandboxID),
			slog.String("error", err.Error()),
		)
	}
}

func (m *Manager) rebalanceLocked(ctx context.Context, sb *sandbox.Sandbox) (*Usage, error) {
	alloc, err := m.GetAllocation(ctx, sb.ID)
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		if _, _, aErr := m.Allocate(ctx, sb.ID); aErr != nil {
			return nil, aErr
		}
		alloc, err = m.GetAllocation(ctx, sb.ID)
		if err != nil {
			return nil, err
		}
	}
	return m.rebalanceWithAllocLocked(ctx, sb, alloc)
}

func (m *Manager) rebalanceWithAllocLocked(ctx context.Context, sb *sandbox.Sandbox, alloc Allocation) (*Usage, error) {
	usage, err := m.measureWithAlloc(sb, alloc)
	if err != nil {
		return nil, err
	}
	budgetBytes := BudgetBytesFromMB(sb.Limits.DiskMB)
	budgetInodes := BudgetInodesFromMB(sb.Limits.DiskMB)
	plan := ComputeRebalance(
		budgetBytes,
		budgetInodes,
		usage.SystemDiffBytes,
		usage.HomeBytes,
		usage.SystemInodes,
		usage.HomeInodes,
	)

	if m.driverUsesKernelQuota() {
		if err := m.backend.SetProjectQuota(m.dataDir, alloc.ProjIDSys, plan.SysBlkSoftBB, plan.SysBlkHardBB, plan.SysInoSoft, plan.SysInoHard); err != nil {
			return nil, err
		}
		if err := m.backend.SetProjectQuota(m.dataDir, alloc.ProjIDHome, plan.HomeBlkSoftBB, plan.HomeBlkHardBB, plan.HomeInoSoft, plan.HomeInoHard); err != nil {
			return nil, err
		}
	}

	usage.SysHardBytes = plan.SysBlkHardBB * BBSize
	usage.HomeHardBytes = plan.HomeBlkHardBB * BBSize
	m.updateThresholds(ctx, sb, alloc, usage)
	return usage, nil
}

func (m *Manager) measureLocked(ctx context.Context, sb *sandbox.Sandbox) (*Usage, error) {
	alloc, err := m.GetAllocation(ctx, sb.ID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			alloc = Allocation{
				SandboxID:  sb.ID,
				ProjIDSys:  sb.ProjIDSys,
				ProjIDHome: sb.ProjIDHome,
			}
		} else {
			return nil, err
		}
	}
	return m.measureWithAlloc(sb, alloc)
}

func (m *Manager) measureWithAlloc(sb *sandbox.Sandbox, alloc Allocation) (*Usage, error) {
	budgetBytes := BudgetBytesFromMB(sb.Limits.DiskMB)
	budgetInodes := BudgetInodesFromMB(sb.Limits.DiskMB)
	u := &Usage{
		SandboxID:  sb.ID,
		ProjIDSys:  alloc.ProjIDSys,
		ProjIDHome: alloc.ProjIDHome,
		LimitBytes: budgetBytes,
		InodeLimit: budgetInodes,
		Mode:       m.mode,
	}

	if m.driverUsesKernelQuota() {
		sysQ, err := m.backend.GetProjectQuota(m.dataDir, alloc.ProjIDSys)
		if err != nil {
			return nil, err
		}
		homeQ, err := m.backend.GetProjectQuota(m.dataDir, alloc.ProjIDHome)
		if err != nil {
			return nil, err
		}
		u.SystemDiffBytes = sysQ.BytesUsed
		u.HomeBytes = homeQ.BytesUsed
		u.SystemInodes = sysQ.InodesUsed
		u.HomeInodes = homeQ.InodesUsed
		u.SysHardBytes = sysQ.BlkHardBytes
		u.HomeHardBytes = homeQ.BlkHardBytes
	} else {
		upBytes, upInodes, err := MeasureTreeSoftDU(m.sandboxesDir, filepath.Join(sb.ID, "upper"))
		if err != nil {
			return nil, err
		}
		wkBytes, wkInodes, err := MeasureTreeSoftDU(m.sandboxesDir, filepath.Join(sb.ID, "work"))
		if err != nil {
			return nil, err
		}
		hmBytes, hmInodes, err := MeasureTreeSoftDU(m.sandboxesDir, filepath.Join(sb.ID, "home"))
		if err != nil {
			return nil, err
		}
		u.SystemDiffBytes = saturatingAdd(upBytes, wkBytes)
		u.HomeBytes = hmBytes
		u.SystemInodes = saturatingAdd(upInodes, wkInodes)
		u.HomeInodes = hmInodes
		u.SysHardBytes = budgetBytes
		u.HomeHardBytes = budgetBytes
	}

	u.TotalBytes = saturatingAdd(u.SystemDiffBytes, u.HomeBytes)
	pct, _ := ThresholdForUsage(u.TotalBytes, budgetBytes)
	u.UsagePct = pct
	return u, nil
}

func (m *Manager) updateThresholds(ctx context.Context, sb *sandbox.Sandbox, alloc Allocation, usage *Usage) {
	pct, bucket := ThresholdForUsage(usage.TotalBytes, usage.LimitBytes)
	usage.UsagePct = pct
	if bucket == alloc.LastThreshold {
		return
	}
	if err := m.setLastThreshold(ctx, sb.ID, bucket); err != nil {
		m.logger.Debug("update quota threshold watermark failed",
			slog.String("sandbox_id", sb.ID),
			slog.String("error", err.Error()),
		)
	}
	if bucket <= alloc.LastThreshold || m.bus == nil {
		return
	}
	for _, milestone := range []int{80, 95, 100} {
		if milestone > alloc.LastThreshold && milestone <= bucket {
			payload, _ := json.Marshal(map[string]any{
				"threshold_pct":     milestone,
				"usage_pct":         pct,
				"home_bytes":        usage.HomeBytes,
				"system_diff_bytes": usage.SystemDiffBytes,
				"total_bytes":       usage.TotalBytes,
				"limit_bytes":       usage.LimitBytes,
				"mode":              usage.Mode,
			})
			_, _ = m.bus.Publish(ctx, events.Event{
				Type:      events.EventQuotaDiskThreshold,
				OwnerID:   sb.OwnerID,
				SandboxID: sb.ID,
				Payload:   payload,
			})
		}
	}
}

// StartLoop launches the background periodic elastic rebalancing ticker for running/paused sandboxes.
func (m *Manager) StartLoop(ctx context.Context) {
	m.loopMu.Lock()
	if m.closed {
		m.loopMu.Unlock()
		return
	}
	m.wg.Add(1)
	m.loopMu.Unlock()

	go func() {
		defer m.wg.Done()
		ticker := time.NewTicker(m.rebalanceInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.closedCh:
				return
			case <-ticker.C:
				m.rebalanceActiveOnce(ctx)
			}
		}
	}()
}

// Close stops the periodic rebalance loop and waits for exit.
func (m *Manager) Close() error {
	m.loopMu.Lock()
	if !m.closed {
		m.closed = true
		close(m.closedCh)
	}
	m.loopMu.Unlock()
	m.wg.Wait()
	return nil
}

func (m *Manager) rebalanceActiveOnce(ctx context.Context) {
	if m.sandboxes == nil {
		return
	}
	list, err := m.sandboxes.List(ctx, sandbox.ListFilter{})
	if err != nil {
		return
	}
	for _, sb := range list {
		if sb.State != sandbox.StateRunning && sb.State != sandbox.StatePaused {
			continue
		}
		unlock := m.lockSandbox(sb.ID)
		_, rErr := m.rebalanceLocked(ctx, sb)
		unlock()
		if rErr != nil && !errors.Is(rErr, ErrNotFound) {
			m.logger.Debug("periodic quota rebalance failed",
				slog.String("sandbox_id", sb.ID),
				slog.String("error", rErr.Error()),
			)
		}
	}
}
