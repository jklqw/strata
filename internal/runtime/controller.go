package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/cgroup"
	"github.com/jklqw/strata/internal/events"
	stratalog "github.com/jklqw/strata/internal/log"
	stratanet "github.com/jklqw/strata/internal/net"
	"github.com/jklqw/strata/internal/oci"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/snapshot"
	"github.com/jklqw/strata/internal/store"
)

// CgroupManager abstracts per-sandbox cgroups v2 lifecycle controls (implemented by *cgroup.Manager).
type CgroupManager interface {
	RelativePath(sandboxID string) string
	Prepare(ctx context.Context, sandboxID string, limits sandbox.Limits) error
	ApplyLimits(ctx context.Context, sandboxID string, limits sandbox.Limits) error
	Freeze(ctx context.Context, sandboxID string) error
	Thaw(ctx context.Context, sandboxID string) error
	WatchOOM(ownerID, sandboxID string) error
	UnwatchOOM(sandboxID string)
	Destroy(ctx context.Context, sandboxID string) error
	ListScopes(ctx context.Context) ([]string, error)
	Close() error
}

// NetworkManager abstracts per-sandbox host/netns L3 networking, firewalling, and shaping (implemented by *stratanet.Manager).
type NetworkManager interface {
	SetupSandbox(ctx context.Context, sb *sandbox.Sandbox) (*stratanet.SandboxNet, error)
	TeardownSandbox(ctx context.Context, sandboxID string) error
	Reconcile(ctx context.Context, activeIDs map[string]bool) error
}

type guardedNetReconciler interface {
	ReconcileWithGuard(ctx context.Context, activeIDs map[string]bool, acquireSweep func(sandboxID string) (func(), bool)) error
}

// QuotaManager ensures per-sandbox project ID inheritance and XFS/ext4/soft-du limits (S042).
type QuotaManager interface {
	EnsureSandbox(ctx context.Context, sb *sandbox.Sandbox) error
}

// Scheduler performs atomic capacity reservations on sandbox start and releases on stop/crash (S071).
type Scheduler interface {
	Reserve(ctx context.Context, sb *sandbox.Sandbox) error
	Release(ctx context.Context, sandboxID string) error
	Reconcile(ctx context.Context, activeIDs map[string]bool) (int, error)
}

// HookManager handles lock-free signed pre_start and post_stop webhook execution and eviction gating (S060).
type HookManager interface {
	RunPreStart(ctx context.Context, sb *sandbox.Sandbox) error
	EnqueuePostStop(ctx context.Context, sb *sandbox.Sandbox) (string, error)
	DeliverOnce(ctx context.Context, sb *sandbox.Sandbox, deliveryID string) error
	EnsurePostStopReadyForEvict(ctx context.Context, sb *sandbox.Sandbox) error
	PostStop(ctx context.Context, sb *sandbox.Sandbox) error
}

var (
	_ CgroupManager  = (*cgroup.Manager)(nil)
	_ NetworkManager = (*stratanet.Manager)(nil)
)

// ControllerOptions configures runtime coordination across overlays, cgroups, networking, OCI bundles, and driver.
type ControllerOptions struct {
	DB           *store.Store
	Sandboxes    *sandbox.Manager
	Overlays     *overlay.Manager
	Cgroups      CgroupManager
	Net          NetworkManager
	Quota        QuotaManager
	Scheduler    Scheduler
	Driver       Driver
	Bus          *events.Bus
	Logger       *slog.Logger
	SandboxesDir string

	// Extension slots for Phase S4 hooks/checkpoints (nil until wired).
	Hooks             HookManager
	PreStartHook      func(ctx context.Context, sb *sandbox.Sandbox) error
	PreStopHook       func(ctx context.Context, sb *sandbox.Sandbox) error
	Checkpoints       CheckpointManager
	Restorer          RestoreManager
	PostStopHook      PostStopHook
	CloneHandler      func(w http.ResponseWriter, r *http.Request, sandboxID string)
	RebaseHandler     func(w http.ResponseWriter, r *http.Request, sandboxID string)
	EvictTrashMinutes int
	Now               func() time.Time

	// FaultHook allows deterministic unit testing of mid-operation crash/rollback paths.
	FaultHook func(step, sandboxID string) error
}

// Controller orchestrates sandbox lifecycle across overlay, cgroups, networking, OCI bundle generation,
// runtime driver calls, and crash-safe startup/periodic reconciliation.
type Controller struct {
	db                *store.Store
	sandboxes         *sandbox.Manager
	overlays          *overlay.Manager
	cgroups           CgroupManager
	net               NetworkManager
	quota             QuotaManager
	scheduler         Scheduler
	driver            Driver
	bus               *events.Bus
	logger            *slog.Logger
	sandboxesDir      string
	preStartHook      func(ctx context.Context, sb *sandbox.Sandbox) error
	preStopHook       func(ctx context.Context, sb *sandbox.Sandbox) error
	hooks             HookManager
	checkpoints       CheckpointManager
	restorer          RestoreManager
	postStopHook      PostStopHook
	cloneHandler      func(w http.ResponseWriter, r *http.Request, sandboxID string)
	rebaseHandler     func(w http.ResponseWriter, r *http.Request, sandboxID string)
	fileIndex         *snapshot.FileIndexStore
	evictTrashMinutes int
	now               func() time.Time
	faultHook         func(step, sandboxID string) error

	mu              sync.Mutex
	locks           map[string]*sync.Mutex
	preStartMu      sync.Mutex
	activePreStarts map[string]int
	activeNetOps    map[string]int
	reconcileMu     sync.Mutex

	stopHooksMu sync.Mutex
	stopHooks   []func(sandboxID string)

	loopMu   sync.Mutex
	wg       sync.WaitGroup
	closed   bool
	closedCh chan struct{}
}

// NewController constructs a runtime Controller.
func NewController(opts ControllerOptions) (*Controller, error) {
	if opts.DB == nil || opts.Sandboxes == nil || opts.Overlays == nil || opts.Driver == nil {
		return nil, fmt.Errorf("%w: controller requires db, sandboxes, overlays, and driver", ErrInvalidConfig)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	fi, _ := snapshot.NewFileIndexStore(opts.DB)
	trashMin := opts.EvictTrashMinutes
	if trashMin < 0 {
		trashMin = 0
	}
	postStopHook := opts.PostStopHook
	if postStopHook == nil && opts.Hooks != nil {
		postStopHook = opts.Hooks
	}
	return &Controller{
		db:                opts.DB,
		sandboxes:         opts.Sandboxes,
		overlays:          opts.Overlays,
		cgroups:           opts.Cgroups,
		net:               opts.Net,
		quota:             opts.Quota,
		scheduler:         opts.Scheduler,
		driver:            opts.Driver,
		bus:               opts.Bus,
		logger:            logger,
		sandboxesDir:      strings.TrimSpace(opts.SandboxesDir),
		hooks:             opts.Hooks,
		preStartHook:      opts.PreStartHook,
		preStopHook:       opts.PreStopHook,
		checkpoints:       opts.Checkpoints,
		restorer:          opts.Restorer,
		postStopHook:      postStopHook,
		cloneHandler:      opts.CloneHandler,
		rebaseHandler:     opts.RebaseHandler,
		fileIndex:         fi,
		evictTrashMinutes: trashMin,
		now:               opts.Now,
		faultHook:         opts.FaultHook,
		locks:             make(map[string]*sync.Mutex),
		activePreStarts:   make(map[string]int),
		activeNetOps:      make(map[string]int),
		closedCh:          make(chan struct{}),
	}, nil
}

// Driver returns the active OCI runtime Driver.
func (c *Controller) Driver() Driver {
	return c.driver
}

// Close waits for background reconcile loops and releases cgroup watchers cleanly.
func (c *Controller) Close() error {
	c.loopMu.Lock()
	if !c.closed {
		c.closed = true
		close(c.closedCh)
	}
	c.loopMu.Unlock()
	c.wg.Wait()
	if c.cgroups != nil {
		return c.cgroups.Close()
	}
	return nil
}

func (c *Controller) lockSandbox(id string) func() {
	l := c.sandboxMutex(id)
	l.Lock()
	return l.Unlock
}

func (c *Controller) tryLockSandbox(id string) (func(), bool) {
	l := c.sandboxMutex(id)
	if !l.TryLock() {
		return nil, false
	}
	return l.Unlock, true
}

func (c *Controller) sandboxMutex(id string) *sync.Mutex {
	c.mu.Lock()
	l, ok := c.locks[id]
	if !ok {
		l = &sync.Mutex{}
		c.locks[id] = l
	}
	c.mu.Unlock()
	return l
}

func (c *Controller) fault(step, sandboxID string) error {
	if c.faultHook != nil {
		return c.faultHook(step, sandboxID)
	}
	return nil
}

func (c *Controller) setPreStartActive(sandboxID string, active bool) {
	c.preStartMu.Lock()
	defer c.preStartMu.Unlock()
	if active {
		c.activePreStarts[sandboxID]++
		return
	}
	if n := c.activePreStarts[sandboxID]; n <= 1 {
		delete(c.activePreStarts, sandboxID)
	} else {
		c.activePreStarts[sandboxID] = n - 1
	}
}

func (c *Controller) isPreStartActive(sandboxID string) bool {
	c.preStartMu.Lock()
	defer c.preStartMu.Unlock()
	return c.activePreStarts[sandboxID] > 0
}

func (c *Controller) setNetOpActive(sandboxID string, active bool) {
	c.preStartMu.Lock()
	defer c.preStartMu.Unlock()
	if active {
		c.activeNetOps[sandboxID]++
		return
	}
	if n := c.activeNetOps[sandboxID]; n <= 1 {
		delete(c.activeNetOps, sandboxID)
	} else {
		c.activeNetOps[sandboxID] = n - 1
	}
}

func (c *Controller) isNetOpActive(sandboxID string) bool {
	c.preStartMu.Lock()
	defer c.preStartMu.Unlock()
	return c.activeNetOps[sandboxID] > 0
}

// tryLockIdleSandbox acquires the per-sandbox mutex without blocking and verifies that no
// concurrent lifecycle/hook/network operation or active DB state owns sandboxID.
func (c *Controller) tryLockIdleSandbox(ctx context.Context, sandboxID string) (func(), bool) {
	unlock, ok := c.tryLockSandbox(sandboxID)
	if !ok {
		return nil, false
	}
	if c.isPreStartActive(sandboxID) || c.isNetOpActive(sandboxID) {
		unlock()
		return nil, false
	}
	fresh, err := c.sandboxes.Get(ctx, sandboxID)
	if err == nil {
		switch fresh.State {
		case sandbox.StateRunning, sandbox.StatePaused, sandbox.StateStarting,
			sandbox.StatePausing, sandbox.StateStopping, sandbox.StateEvicting, sandbox.StateHydrating:
			unlock()
			return nil, false
		}
	} else if !errors.Is(err, sandbox.ErrNotFound) {
		unlock()
		return nil, false
	}
	return unlock, true
}

// Start runs any pre_start hook lock-free, hydrates cold sandboxes, mounts verified overlay layers,
// prepares cgroups v2, renders the hardened OCI bundle, creates & starts the container, starts OOM
// watching, and rolls back all resources on any failure (R10).
func (c *Controller) Start(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	unlock := c.lockSandbox(sandboxID)
	sbLocked := true
	defer func() {
		if sbLocked {
			unlock()
		}
	}()

	if c.isNetOpActive(sandboxID) {
		return nil, fmt.Errorf("%w: concurrent checkpoint/hydrate operation in progress on sandbox %s", sandbox.ErrConflict, sandboxID)
	}
	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	if sb.State == sandbox.StateRunning {
		if st, sErr := c.driver.State(ctx, sandboxID); sErr == nil && st.Status == StatusRunning {
			return sb, nil
		}
		// Persisted running state without live container: recover cleanly before starting.
		sbDir, _ := c.sandboxes.SandboxDir(sandboxID)
		c.cleanupSandboxResources(ctx, sandboxID, sbDir)
		if sb, err = c.sandboxes.TransitionState(ctx, sandboxID, sandbox.StateRunning, sandbox.StateStopped); err != nil {
			return nil, err
		}
		c.emitCrashedEvent(ctx, sb.OwnerID, sb.ID, sandbox.StateRunning, "container missing prior to start")
	}

	hasPreStart := (c.hooks != nil && strings.TrimSpace(sb.Hooks.PreStart) != "") || c.preStartHook != nil
	if hasPreStart {
		if sb.State != sandbox.StateStopped && sb.State != sandbox.StateError && sb.State != sandbox.StateCold {
			return nil, fmt.Errorf("%w: cannot start sandbox in state %q", sandbox.ErrConflict, sb.State)
		}
		origState := sb.State
		if _, err := c.sandboxes.TransitionState(ctx, sandboxID, origState, sandbox.StateStarting); err != nil {
			return nil, err
		}
		c.setPreStartActive(sandboxID, true)

		// Release sandbox mutex before network hook I/O so slow endpoints never stall status reads,
		// unrelated sandboxes, or periodic reconcile.
		unlock()
		sbLocked = false

		var hookErr error
		if c.hooks != nil && strings.TrimSpace(sb.Hooks.PreStart) != "" {
			hookErr = c.hooks.RunPreStart(ctx, sb)
		}
		if hookErr == nil && c.preStartHook != nil {
			hookErr = c.preStartHook(ctx, sb)
		}

		unlock = c.lockSandbox(sandboxID)
		sbLocked = true
		c.setPreStartActive(sandboxID, false)

		if hookErr != nil {
			_, _ = c.sandboxes.TransitionState(context.WithoutCancel(ctx), sandboxID, sandbox.StateStarting, origState)
			return nil, fmt.Errorf("pre_start hook failed: %w", hookErr)
		}
		if origState == sandbox.StateCold {
			if _, err := c.sandboxes.TransitionState(ctx, sandboxID, sandbox.StateStarting, sandbox.StateCold); err != nil {
				return nil, err
			}
		} else {
			return c.startFromStartingLocked(ctx, sb)
		}
	}

	if sb.State == sandbox.StateCold {
		sb, err = c.hydrateLocked(ctx, sandboxID, &unlock, &sbLocked)
		if err != nil {
			return nil, err
		}
	}
	if sb.State != sandbox.StateStopped && sb.State != sandbox.StateError {
		return nil, fmt.Errorf("%w: cannot start sandbox in state %q", sandbox.ErrConflict, sb.State)
	}
	if _, err := c.sandboxes.TransitionState(ctx, sandboxID, sb.State, sandbox.StateStarting); err != nil {
		return nil, err
	}
	return c.startFromStartingLocked(ctx, sb)
}

func (c *Controller) startFromStartingLocked(ctx context.Context, sb *sandbox.Sandbox) (*sandbox.Sandbox, error) {
	sandboxID := sb.ID
	sbDir, err := c.sandboxes.SandboxDir(sandboxID)
	if err != nil {
		_, _ = c.sandboxes.TransitionState(context.WithoutCancel(ctx), sandboxID, sandbox.StateStarting, sandbox.StateStopped)
		return nil, err
	}

	var rollbacks []func()
	armed := true
	defer func() {
		if !armed {
			return
		}
		for i := len(rollbacks) - 1; i >= 0; i-- {
			rollbacks[i]()
		}
		_, _ = c.sandboxes.TransitionState(context.WithoutCancel(ctx), sandboxID, sandbox.StateStarting, sandbox.StateStopped)
	}()

	if err := c.fault("start.after_transition", sb.ID); err != nil {
		return nil, err
	}

	if c.quota != nil {
		if qErr := c.quota.EnsureSandbox(ctx, sb); qErr != nil {
			return nil, fmt.Errorf("ensure sandbox disk quota: %w", qErr)
		}
	}

	// 1. Verify sealed layers and mount idmapped lowers + overlay rootfs.
	if _, err := c.overlays.Mount(ctx, overlay.MountRequest{
		SandboxID:  sb.ID,
		SandboxDir: sbDir,
		ImageRef:   sb.Image,
		Toolchains: sb.Toolchains,
		UIDBase:    sb.UsernsUIDBase,
	}); err != nil {
		return nil, fmt.Errorf("mount sandbox overlay: %w", err)
	}
	rollbacks = append(rollbacks, func() {
		_ = c.overlays.UnmountSandbox(context.WithoutCancel(ctx), sb.ID, sbDir)
	})
	if err := c.fault("start.after_overlay", sb.ID); err != nil {
		return nil, err
	}

	// 2. Prepare per-sandbox cgroup v2 scope & resource limits (if cgroups manager is wired).
	cgroupsPath := ""
	if c.cgroups != nil {
		if err := c.cgroups.Prepare(ctx, sb.ID, sb.Limits); err != nil {
			return nil, fmt.Errorf("prepare cgroup: %w", err)
		}
		cgroupsPath = c.cgroups.RelativePath(sb.ID)
		rollbacks = append(rollbacks, func() {
			_ = c.cgroups.Destroy(context.WithoutCancel(ctx), sb.ID)
		})
	}
	if err := c.fault("start.after_cgroup", sb.ID); err != nil {
		return nil, err
	}

	var (
		netnsPath  string
		dnsServers []string
	)
	if c.net != nil {
		snet, netErr := c.net.SetupSandbox(ctx, sb)
		if netErr != nil {
			return nil, fmt.Errorf("setup sandbox network: %w", netErr)
		}
		netnsPath = snet.NetnsPath
		dnsServers = snet.DNSServers
		rollbacks = append(rollbacks, func() {
			_ = c.net.TeardownSandbox(context.WithoutCancel(ctx), sb.ID)
		})
	}
	if err := c.fault("start.after_net", sb.ID); err != nil {
		return nil, err
	}

	// 3. Render hardened OCI bundle/config.json and /etc/{hostname,hosts,resolv.conf}.
	bundle, err := oci.Generate(oci.BundleInput{
		SandboxID:   sb.ID,
		SandboxDir:  sbDir,
		Username:    sb.Username,
		UID:         sb.UID,
		Hostname:    sb.Name,
		UIDBase:     sb.UsernsUIDBase,
		Limits:      sb.Limits,
		Env:         sb.Env,
		NetnsPath:   netnsPath,
		CgroupsPath: cgroupsPath,
		DNSServers:  dnsServers,
	})
	if err != nil {
		return nil, fmt.Errorf("generate OCI bundle: %w", err)
	}

	pidFile := filepath.Join(sbDir, "logs", "init.pid")
	consoleLog := filepath.Join(sbDir, "logs", "console.log")
	readyMarker := filepath.Join(sbDir, "logs", ".strata-init-ready")
	_ = os.Remove(readyMarker)
	consoleOffset := fileSizeOrZero(consoleLog)
	nowNS := time.Now().UTC().UnixNano()

	// 0. Atomic scheduler capacity reservation (released on every unwind/error path).
	if c.scheduler != nil {
		if err := c.scheduler.Reserve(ctx, sb); err != nil {
			return nil, err
		}
		rollbacks = append(rollbacks, func() {
			_ = c.scheduler.Release(context.WithoutCancel(ctx), sb.ID)
		})
	}

	// 4. Record runtime_containers intent BEFORE invoking external runtime CLI (crash recovery).
	if err := c.upsertRuntimeRecord(ctx, sb.ID, bundle.BundleDir, pidFile, consoleLog, 0, StatusCreating, nowNS); err != nil {
		return nil, fmt.Errorf("record runtime container intent: %w", err)
	}
	rollbacks = append(rollbacks, func() {
		_ = os.Remove(readyMarker)
		_ = c.driver.Kill(context.WithoutCancel(ctx), sb.ID, syscall.SIGKILL)
		_ = c.driver.Delete(context.WithoutCancel(ctx), sb.ID, true)
		_ = c.deleteRuntimeRecord(context.WithoutCancel(ctx), sb.ID)
	})

	// 5. Create & start OCI container.
	if err := c.driver.Create(ctx, CreateOptions{
		ContainerID:    sb.ID,
		BundleDir:      bundle.BundleDir,
		PidFile:        pidFile,
		ConsoleLogPath: consoleLog,
	}); err != nil {
		return nil, fmt.Errorf("create container: %w", err)
	}
	_ = c.upsertRuntimeRecord(ctx, sb.ID, bundle.BundleDir, pidFile, consoleLog, 0, StatusCreated, time.Now().UTC().UnixNano())
	if err := c.fault("start.after_create", sb.ID); err != nil {
		return nil, err
	}

	if err := c.driver.Start(ctx, sb.ID); err != nil {
		return nil, fmt.Errorf("start container: %w", err)
	}
	if err := c.fault("start.after_start", sb.ID); err != nil {
		return nil, err
	}

	if err := c.waitForInitReady(ctx, sb.ID, consoleLog, consoleOffset); err != nil {
		return nil, err
	}

	if c.cgroups != nil {
		// Re-apply cgroup limits after OCI create/start in case runtime adjusted defaults, and attach OOM watcher.
		if err := c.cgroups.ApplyLimits(ctx, sb.ID, sb.Limits); err != nil {
			return nil, fmt.Errorf("apply cgroup limits after start: %w", err)
		}
		if err := c.cgroups.WatchOOM(sb.OwnerID, sb.ID); err != nil {
			return nil, fmt.Errorf("start OOM watcher: %w", err)
		}
		rollbacks = append(rollbacks, func() {
			c.cgroups.UnwatchOOM(sb.ID)
		})
	}

	pid := 0
	if st, sErr := c.driver.State(ctx, sb.ID); sErr == nil {
		pid = st.PID
	}
	if pid > 0 {
		_ = os.WriteFile(readyMarker, []byte(strconv.Itoa(pid)), 0o600)
	}
	if err := c.upsertRuntimeRecord(ctx, sb.ID, bundle.BundleDir, pidFile, consoleLog, pid, StatusRunning, time.Now().UTC().UnixNano()); err != nil {
		return nil, fmt.Errorf("update running container state: %w", err)
	}

	updated, err := c.sandboxes.TransitionState(ctx, sb.ID, sandbox.StateStarting, sandbox.StateRunning)
	if err != nil {
		return nil, err
	}
	armed = false
	return updated, nil
}

// Stop terminates the sandbox container, removes OCI state, destroys cgroups, unmounts overlay/idmaps,
// marks stopped(warm), and runs any post_stop webhook lock-free.
func (c *Controller) Stop(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	unlock := c.lockSandbox(sandboxID)
	sbLocked := true
	defer func() {
		if sbLocked {
			unlock()
		}
	}()

	if c.isNetOpActive(sandboxID) {
		return nil, fmt.Errorf("%w: concurrent checkpoint/hydrate operation in progress on sandbox %s", sandbox.ErrConflict, sandboxID)
	}
	stoppedSb, err := c.stopLocked(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	var deliveryID string
	if c.hooks != nil && strings.TrimSpace(stoppedSb.Hooks.PostStop) != "" {
		deliveryID, err = c.hooks.EnqueuePostStop(ctx, stoppedSb)
		if err != nil {
			return nil, err
		}
	}

	// Release per-sandbox lock before webhook network I/O.
	unlock()
	sbLocked = false

	if deliveryID != "" {
		if dErr := c.hooks.DeliverOnce(ctx, stoppedSb, deliveryID); dErr != nil && c.logger != nil {
			c.logger.Warn("post_stop hook failed; sandbox remains stopped(warm) and eviction blocked until retry succeeds",
				slog.String("sandbox_id", stoppedSb.ID),
				slog.String("delivery_id", deliveryID),
				slog.String("error", stratalog.RedactText(dErr.Error())),
			)
		}
	}
	return stoppedSb, nil
}

func (c *Controller) stopLocked(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	switch sb.State {
	case sandbox.StateCold, sandbox.StateDeleting, sandbox.StateDeleted, sandbox.StateEvicting, sandbox.StateHydrating:
		return nil, fmt.Errorf("%w: cannot stop sandbox in state %q", sandbox.ErrConflict, sb.State)
	}
	sbDir, _ := c.sandboxes.SandboxDir(sandboxID)

	curState := sb.State
	if curState != sandbox.StateStopped && curState != sandbox.StateStopping {
		updated, tErr := c.sandboxes.TransitionState(ctx, sandboxID, curState, sandbox.StateStopping)
		if tErr != nil {
			return nil, tErr
		}
		curState = updated.State
	}

	c.runStopHooks(sandboxID)

	if c.cgroups != nil {
		c.cgroups.UnwatchOOM(sandboxID)
		_ = c.cgroups.Thaw(ctx, sandboxID)
	}

	var stopErrs []string
	if st, sErr := c.driver.State(ctx, sandboxID); sErr == nil && (st.Status == StatusRunning || st.Status == StatusPaused || st.Status == StatusCreated) {
		_ = c.driver.Kill(ctx, sandboxID, syscall.SIGTERM)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			cur, cErr := c.driver.State(ctx, sandboxID)
			if cErr != nil || cur.Status == StatusStopped {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		_ = c.driver.Kill(ctx, sandboxID, syscall.SIGKILL)
	}
	if err := c.fault("stop.after_kill", sandboxID); err != nil {
		stopErrs = append(stopErrs, err.Error())
	}
	if err := c.driver.Delete(ctx, sandboxID, true); err != nil {
		stopErrs = append(stopErrs, err.Error())
	}
	if err := c.deleteRuntimeRecord(ctx, sandboxID); err != nil {
		stopErrs = append(stopErrs, err.Error())
	}
	if c.cgroups != nil {
		if err := c.cgroups.Destroy(ctx, sandboxID); err != nil {
			stopErrs = append(stopErrs, err.Error())
		}
	}
	if c.net != nil {
		if err := c.net.TeardownSandbox(ctx, sandboxID); err != nil {
			stopErrs = append(stopErrs, err.Error())
		}
	}
	if c.overlays != nil {
		if err := c.overlays.UnmountSandbox(ctx, sandboxID, sbDir); err != nil {
			stopErrs = append(stopErrs, err.Error())
		}
	}
	if c.scheduler != nil {
		if err := c.scheduler.Release(context.WithoutCancel(ctx), sandboxID); err != nil {
			stopErrs = append(stopErrs, fmt.Sprintf("release scheduler reservation: %v", err))
		}
	}
	if c.preStopHook != nil {
		if hErr := c.preStopHook(ctx, sb); hErr != nil {
			stopErrs = append(stopErrs, fmt.Sprintf("post_stop hook: %v", hErr))
		}
	}

	if len(stopErrs) > 0 {
		_, _ = c.sandboxes.UpdateState(context.WithoutCancel(ctx), sandboxID, sandbox.StateError)
		return nil, fmt.Errorf("stop sandbox %s incomplete: %s", sandboxID, strings.Join(stopErrs, "; "))
	}

	if curState == sandbox.StateStopped {
		return sb, nil
	}
	return c.sandboxes.TransitionState(ctx, sandboxID, curState, sandbox.StateStopped)
}

// Pause freezes a running sandbox via cgroup v2 (`running -> pausing -> paused`).
func (c *Controller) Pause(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	unlock := c.lockSandbox(sandboxID)
	defer unlock()
	if c.isNetOpActive(sandboxID) {
		return nil, fmt.Errorf("%w: concurrent checkpoint/hydrate operation in progress on sandbox %s", sandbox.ErrConflict, sandboxID)
	}

	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	if sb.State == sandbox.StatePaused {
		return sb, nil
	}
	if sb.State != sandbox.StateRunning {
		return nil, fmt.Errorf("%w: cannot pause sandbox in state %q", sandbox.ErrConflict, sb.State)
	}
	if c.cgroups == nil {
		return nil, fmt.Errorf("%w: cgroup manager is required to pause sandbox", ErrInvalidConfig)
	}

	if st, sErr := c.driver.State(ctx, sandboxID); sErr != nil || (st.Status != StatusRunning && st.Status != StatusPaused) {
		sbDir, _ := c.sandboxes.SandboxDir(sandboxID)
		c.cleanupSandboxResources(ctx, sandboxID, sbDir)
		_, _ = c.sandboxes.TransitionState(ctx, sandboxID, sandbox.StateRunning, sandbox.StateStopped)
		c.emitCrashedEvent(ctx, sb.OwnerID, sb.ID, sandbox.StateRunning, "container exited before pause")
		return nil, fmt.Errorf("%w: sandbox %s container exited before pause", sandbox.ErrConflict, sandboxID)
	}

	if _, err := c.sandboxes.TransitionState(ctx, sandboxID, sandbox.StateRunning, sandbox.StatePausing); err != nil {
		return nil, err
	}
	restoreRunning := true
	defer func() {
		if !restoreRunning {
			return
		}
		_ = c.cgroups.Thaw(context.WithoutCancel(ctx), sandboxID)
		_, _ = c.sandboxes.TransitionState(context.WithoutCancel(ctx), sandboxID, sandbox.StatePausing, sandbox.StateRunning)
	}()

	if err := c.fault("pause.after_transition", sandboxID); err != nil {
		return nil, err
	}
	if err := c.cgroups.Freeze(ctx, sandboxID); err != nil {
		return nil, fmt.Errorf("freeze sandbox %s: %w", sandboxID, err)
	}
	if err := c.fault("pause.after_freeze", sandboxID); err != nil {
		return nil, err
	}

	updated, err := c.sandboxes.TransitionState(ctx, sandboxID, sandbox.StatePausing, sandbox.StatePaused)
	if err != nil {
		return nil, err
	}
	restoreRunning = false
	return updated, nil
}

// Resume unfreezes a paused sandbox via cgroup v2 (`paused -> running`).
func (c *Controller) Resume(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	unlock := c.lockSandbox(sandboxID)
	defer unlock()
	if c.isNetOpActive(sandboxID) {
		return nil, fmt.Errorf("%w: concurrent checkpoint/hydrate operation in progress on sandbox %s", sandbox.ErrConflict, sandboxID)
	}

	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	if sb.State == sandbox.StateRunning {
		return sb, nil
	}
	if sb.State != sandbox.StatePaused {
		return nil, fmt.Errorf("%w: cannot resume sandbox in state %q", sandbox.ErrConflict, sb.State)
	}
	if c.cgroups == nil {
		return nil, fmt.Errorf("%w: cgroup manager is required to resume sandbox", ErrInvalidConfig)
	}

	if st, sErr := c.driver.State(ctx, sandboxID); sErr != nil || (st.Status != StatusRunning && st.Status != StatusPaused) {
		sbDir, _ := c.sandboxes.SandboxDir(sandboxID)
		c.cleanupSandboxResources(ctx, sandboxID, sbDir)
		_, _ = c.sandboxes.TransitionState(ctx, sandboxID, sandbox.StatePaused, sandbox.StateStopped)
		c.emitCrashedEvent(ctx, sb.OwnerID, sb.ID, sandbox.StatePaused, "container exited while paused")
		return nil, fmt.Errorf("%w: sandbox %s container exited while paused", sandbox.ErrConflict, sandboxID)
	}

	if err := c.cgroups.Thaw(ctx, sandboxID); err != nil {
		return nil, fmt.Errorf("thaw sandbox %s: %w", sandboxID, err)
	}
	if err := c.cgroups.WatchOOM(sb.OwnerID, sb.ID); err != nil {
		c.logger.Warn("failed to re-attach OOM watcher on resume",
			slog.String("sandbox_id", sandboxID),
			slog.String("error", err.Error()),
		)
	}
	return c.sandboxes.TransitionState(ctx, sandboxID, sandbox.StatePaused, sandbox.StateRunning)
}

// EnsureRunning auto-thaws a paused sandbox transparently under the per-sandbox lock (S074).
// Concurrent callers serialize cleanly so only one cgroup thaw occurs.
func (c *Controller) EnsureRunning(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	unlock := c.lockSandbox(sandboxID)
	defer unlock()
	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	if sb.State == sandbox.StateRunning {
		return sb, nil
	}
	if sb.State != sandbox.StatePaused {
		return nil, fmt.Errorf("%w: sandbox %s is in state %q (expected running or paused)", sandbox.ErrConflict, sandboxID, sb.State)
	}
	if c.cgroups == nil {
		return nil, fmt.Errorf("%w: cgroup manager is required to thaw sandbox", ErrInvalidConfig)
	}
	if err := c.cgroups.Thaw(ctx, sandboxID); err != nil {
		return nil, fmt.Errorf("auto-thaw sandbox %s: %w", sandboxID, err)
	}
	updated, err := c.sandboxes.TransitionState(ctx, sandboxID, sandbox.StatePaused, sandbox.StateRunning)
	if err != nil {
		return nil, err
	}
	_ = c.sandboxes.TouchActivity(ctx, sandboxID, time.Now().UTC())
	return updated, nil
}

// Restart stops (when running/paused/stopping/error/stopped) and starts a sandbox,
// running post_stop and pre_start hooks lock-free between the two transitions.
func (c *Controller) Restart(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	if _, err := c.Stop(ctx, sandboxID); err != nil {
		return nil, err
	}
	return c.Start(ctx, sandboxID)
}

// Reconcile compares persisted DB state against live containers, cgroup scopes, and mounts (§11.4).
// Surviving running/paused containers remain running and re-attach OOM watchers; dead containers transition
// to stopped with sandbox.crashed; interrupted transitions and unlabeled/orphan strata resources are cleaned up.
func (c *Controller) Reconcile(ctx context.Context) error {
	c.reconcileMu.Lock()
	defer c.reconcileMu.Unlock()

	allSandboxes, err := c.sandboxes.ListAll(ctx)
	if err != nil {
		return fmt.Errorf("reconcile list sandboxes: %w", err)
	}

	activeIDs := make(map[string]bool)
	var errs []error

	for _, sb := range allSandboxes {
		unlock, ok := c.tryLockSandbox(sb.ID)
		if !ok {
			// Operation in progress on sb.ID: never block other sandboxes or sweep its resources.
			activeIDs[sb.ID] = true
			continue
		}
		if recErr := c.reconcileOneLocked(ctx, sb, activeIDs); recErr != nil {
			errs = append(errs, recErr)
		}
		unlock()
	}

	// Clean up stray runtime_containers DB rows whose sandbox is not actively surviving.
	if dbIDs, dErr := c.listRuntimeRecordIDs(ctx); dErr != nil {
		errs = append(errs, dErr)
	} else {
		for _, id := range dbIDs {
			if activeIDs[id] {
				continue
			}
			unlock, ok := c.tryLockIdleSandbox(ctx, id)
			if !ok {
				activeIDs[id] = true
				continue
			}
			_ = c.driver.Kill(ctx, id, syscall.SIGKILL)
			_ = c.driver.Delete(ctx, id, true)
			if err := c.deleteRuntimeRecord(ctx, id); err != nil {
				errs = append(errs, err)
			}
			unlock()
		}
	}

	// Sweep orphan runtime containers inside driver's RootDir (never touches non-strata containers).
	if liveContainers, lErr := c.driver.List(ctx); lErr != nil {
		errs = append(errs, fmt.Errorf("list runtime containers during reconcile: %w", lErr))
	} else {
		for _, st := range liveContainers {
			if activeIDs[st.ID] {
				continue
			}
			unlock, ok := c.tryLockIdleSandbox(ctx, st.ID)
			if !ok {
				activeIDs[st.ID] = true
				continue
			}
			_ = c.driver.Kill(ctx, st.ID, syscall.SIGKILL)
			if err := c.driver.Delete(ctx, st.ID, true); err != nil {
				errs = append(errs, fmt.Errorf("delete orphan container %s: %w", st.ID, err))
			}
			_ = c.deleteRuntimeRecord(ctx, st.ID)
			unlock()
		}
	}

	// Sweep orphan cgroup scopes inside strata.slice (never touches unrelated cgroups).
	if c.cgroups != nil {
		if scopes, sErr := c.cgroups.ListScopes(ctx); sErr != nil {
			errs = append(errs, fmt.Errorf("list cgroup scopes during reconcile: %w", sErr))
		} else {
			for _, scopeID := range scopes {
				if activeIDs[scopeID] {
					continue
				}
				unlock, ok := c.tryLockIdleSandbox(ctx, scopeID)
				if !ok {
					activeIDs[scopeID] = true
					continue
				}
				if err := c.cgroups.Destroy(ctx, scopeID); err != nil {
					errs = append(errs, fmt.Errorf("destroy orphan cgroup scope %s: %w", scopeID, err))
				}
				unlock()
			}
		}
	}

	sweepGuard := func(sandboxID string) (func(), bool) {
		return c.tryLockIdleSandbox(ctx, sandboxID)
	}

	// Sweep tracked & untracked network namespaces, veths, and firewall/tc policy for idle sandboxes.
	if c.net != nil {
		var netErr error
		if gr, ok := c.net.(guardedNetReconciler); ok {
			netErr = gr.ReconcileWithGuard(ctx, activeIDs, sweepGuard)
		} else {
			netErr = c.net.Reconcile(ctx, activeIDs)
		}
		if netErr != nil {
			errs = append(errs, fmt.Errorf("reconcile net: %w", netErr))
		}
	}

	// Sweep tracked & untracked mounts under sandboxesDir for idle sandboxes.
	sandboxesDir := c.resolveSandboxesDir(allSandboxes)
	if err := c.overlays.ReconcileWithGuard(ctx, sandboxesDir, activeIDs, sweepGuard); err != nil {
		errs = append(errs, fmt.Errorf("reconcile overlays: %w", err))
	}

	if err := c.sweepExpiredEvictTrash(ctx); err != nil {
		errs = append(errs, fmt.Errorf("sweep expired evict trash: %w", err))
	}

	return errors.Join(errs...)
}

func (c *Controller) reconcileOneLocked(ctx context.Context, sb *sandbox.Sandbox, activeIDs map[string]bool) error {

	fresh, gErr := c.sandboxes.Get(ctx, sb.ID)
	if gErr != nil {
		if errors.Is(gErr, sandbox.ErrNotFound) {
			return nil
		}
		return gErr
	}
	sb = fresh
	if c.isNetOpActive(sb.ID) {
		activeIDs[sb.ID] = true
		return nil
	}

	sbDir, _ := c.sandboxes.SandboxDir(sb.ID)
	st, stErr := c.driver.State(ctx, sb.ID)
	alive := stErr == nil && (st.Status == StatusRunning || st.Status == StatusPaused)

	switch sb.State {
	case sandbox.StateRunning, sandbox.StatePaused:
		if alive {
			activeIDs[sb.ID] = true
			pidFile := filepath.Join(sbDir, "logs", "init.pid")
			consoleLog := filepath.Join(sbDir, "logs", "console.log")
			bundleDir := filepath.Join(sbDir, "bundle")
			_ = c.upsertRuntimeRecord(ctx, sb.ID, bundleDir, pidFile, consoleLog, st.PID, st.Status, time.Now().UTC().UnixNano())
			if c.cgroups != nil {
				if wErr := c.cgroups.WatchOOM(sb.OwnerID, sb.ID); wErr != nil {
					c.logger.Warn("reconcile could not re-attach OOM watcher",
						slog.String("sandbox_id", sb.ID),
						slog.String("error", wErr.Error()),
					)
				}
				if sb.State == sandbox.StatePaused {
					_ = c.cgroups.Freeze(ctx, sb.ID)
				} else if st.Status == StatusPaused {
					_ = c.cgroups.Thaw(ctx, sb.ID)
				}
			}
			return nil
		}

		// Container died while DB believed it was active: clean up and emit sandbox.crashed.
		c.cleanupSandboxResources(ctx, sb.ID, sbDir)
		if _, err := c.sandboxes.TransitionState(ctx, sb.ID, sb.State, sandbox.StateStopped); err != nil {
			return fmt.Errorf("reconcile crashed sandbox %s state update: %w", sb.ID, err)
		}
		reason := "container process exited"
		if stErr != nil {
			reason = stErr.Error()
		}
		c.emitCrashedEvent(ctx, sb.OwnerID, sb.ID, sb.State, reason)
		return nil

	case sandbox.StateStarting, sandbox.StatePausing, sandbox.StateStopping:
		if sb.State == sandbox.StateStarting && c.isPreStartActive(sb.ID) {
			return nil
		}
		// Daemon crashed mid-transition: unwind partial runtime/cgroup/overlay cleanly to cold (if no local warm data) or stopped.
		c.cleanupSandboxResources(ctx, sb.ID, sbDir)
		targetState := sandbox.StateStopped
		if sb.State == sandbox.StateStarting && !warmDirsPresent(sbDir) {
			targetState = sandbox.StateCold
		}
		if _, err := c.sandboxes.TransitionState(ctx, sb.ID, sb.State, targetState); err != nil {
			return fmt.Errorf("reconcile interrupted %s sandbox %s: %w", sb.State, sb.ID, err)
		}
		return nil

	case sandbox.StateCreating:
		c.cleanupSandboxResources(ctx, sb.ID, sbDir)
		if _, err := c.sandboxes.TransitionState(ctx, sb.ID, sandbox.StateCreating, sandbox.StateError); err != nil {
			return fmt.Errorf("reconcile interrupted create sandbox %s: %w", sb.ID, err)
		}
		return nil

	case sandbox.StateEvicting:
		return c.reconcileEvictingLocked(ctx, sb, sbDir)

	case sandbox.StateHydrating:
		return c.reconcileHydratingLocked(ctx, sb, sbDir)

	default:
		// Warm stopped / cold / deleting / error sandboxes must not hold active runtime/cgroup state.
		if stErr == nil || alive {
			c.cleanupSandboxResources(ctx, sb.ID, sbDir)
		} else {
			if c.cgroups != nil {
				c.cgroups.UnwatchOOM(sb.ID)
				_ = c.cgroups.Destroy(ctx, sb.ID)
			}
			_ = c.deleteRuntimeRecord(ctx, sb.ID)
		}
		return nil
	}
}

func warmDirsPresent(sbDir string) bool {
	if sbDir == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join(sbDir, "upper")); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(sbDir, "home")); err == nil {
		return true
	}
	return false
}

// RunReconcileLoop periodically runs Reconcile until ctx is cancelled.
func (c *Controller) RunReconcileLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	c.loopMu.Lock()
	if c.closed {
		c.loopMu.Unlock()
		return
	}
	c.wg.Add(1)
	c.loopMu.Unlock()

	go func() {
		defer c.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.closedCh:
				return
			case <-ticker.C:
				recCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				if err := c.Reconcile(recCtx); err != nil {
					c.logger.Warn("periodic runtime reconcile reported errors", slog.String("error", err.Error()))
				}
				cancel()
			}
		}
	}()
}

// RegisterStopHook registers a callback invoked whenever a sandbox is stopped or cleaned up.
func (c *Controller) RegisterStopHook(fn func(sandboxID string)) {
	if fn == nil {
		return
	}
	c.stopHooksMu.Lock()
	c.stopHooks = append(c.stopHooks, fn)
	c.stopHooksMu.Unlock()
}

func (c *Controller) runStopHooks(sandboxID string) {
	c.stopHooksMu.Lock()
	hooks := append([]func(string){}, c.stopHooks...)
	c.stopHooksMu.Unlock()
	for _, fn := range hooks {
		fn(sandboxID)
	}
}

func (c *Controller) cleanupSandboxResources(ctx context.Context, sandboxID, sbDir string) {
	c.runStopHooks(sandboxID)
	if c.cgroups != nil {
		c.cgroups.UnwatchOOM(sandboxID)
		_ = c.cgroups.Thaw(ctx, sandboxID)
	}
	_ = c.driver.Kill(ctx, sandboxID, syscall.SIGKILL)
	_ = c.driver.Delete(ctx, sandboxID, true)
	_ = c.deleteRuntimeRecord(ctx, sandboxID)
	if c.cgroups != nil {
		_ = c.cgroups.Destroy(ctx, sandboxID)
	}
	if c.net != nil {
		_ = c.net.TeardownSandbox(ctx, sandboxID)
	}
	_ = c.overlays.UnmountSandbox(ctx, sandboxID, sbDir)
	if c.scheduler != nil {
		_ = c.scheduler.Release(ctx, sandboxID)
	}
}

func (c *Controller) emitCrashedEvent(ctx context.Context, ownerID, sandboxID string, prevState sandbox.State, reason string) {
	if c.bus == nil {
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"previous_state": prevState,
		"reason":         reason,
	})
	pubCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_, _ = c.bus.Publish(pubCtx, events.Event{
		Type:      events.EventSandboxCrashed,
		OwnerID:   ownerID,
		SandboxID: sandboxID,
		Payload:   payload,
	})
}

func (c *Controller) resolveSandboxesDir(all []*sandbox.Sandbox) string {
	if c.sandboxesDir != "" {
		return c.sandboxesDir
	}
	for _, sb := range all {
		if sbDir, err := c.sandboxes.SandboxDir(sb.ID); err == nil {
			return filepath.Dir(sbDir)
		}
	}
	return ""
}

// Exec runs a synchronous command inside a running sandbox container after verifying
// container state and strata-init readiness, retrying only on proven transient runtime races.
func (c *Controller) Exec(ctx context.Context, sandboxID string, opts ExecOptions) (ExecResult, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return ExecResult{}, err
	}
	if err := c.waitForExecReady(ctx, sandboxID); err != nil {
		return ExecResult{}, err
	}
	opts.ContainerID = sandboxID

	const maxAttempts = 4
	backoff := 25 * time.Millisecond
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		res, err := c.driver.Exec(ctx, opts)
		if err == nil || !errors.Is(err, ErrTransient) {
			return res, err
		}
		if attempt == maxAttempts || ctx.Err() != nil {
			return res, err
		}
		// Only retry when persisted + live state confirm the sandbox container is still running.
		if rErr := c.waitForExecReady(ctx, sandboxID); rErr != nil {
			return ExecResult{}, err
		}
		select {
		case <-ctx.Done():
			return ExecResult{}, ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
	}
	return ExecResult{}, fmt.Errorf("exec %s: exhausted retries", sandboxID)
}

// ExecPTY starts an interactive PTY process inside a running sandbox after verifying runtime readiness.
func (c *Controller) ExecPTY(ctx context.Context, sandboxID string, opts PTYOptions) (PTYSession, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	ptyDrv, ok := c.driver.(PTYDriver)
	if !ok {
		return nil, fmt.Errorf("%w: runtime driver %s does not support interactive PTY", ErrInvalidConfig, c.driver.Name())
	}
	if err := c.waitForExecReady(ctx, sandboxID); err != nil {
		return nil, err
	}
	opts.ContainerID = sandboxID

	const maxAttempts = 4
	backoff := 25 * time.Millisecond
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		sess, err := ptyDrv.ExecPTY(ctx, opts)
		if err == nil || !errors.Is(err, ErrTransient) {
			return sess, err
		}
		if attempt == maxAttempts || ctx.Err() != nil {
			return nil, err
		}
		if rErr := c.waitForExecReady(ctx, sandboxID); rErr != nil {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
	}
	return nil, fmt.Errorf("exec pty %s: exhausted retries", sandboxID)
}

func (c *Controller) waitForExecReady(ctx context.Context, sandboxID string) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		sb, err := c.sandboxes.Get(ctx, sandboxID)
		if err != nil {
			return err
		}
		if sb.State == sandbox.StateRunning {
			if st, sErr := c.driver.State(ctx, sandboxID); sErr == nil {
				switch st.Status {
				case StatusRunning:
					if sbDir, dErr := c.sandboxes.SandboxDir(sandboxID); dErr == nil {
						readyMarker := filepath.Join(sbDir, "logs", ".strata-init-ready")
						if st.PID > 0 {
							if raw, rErr := os.ReadFile(filepath.Clean(readyMarker)); rErr == nil && strings.TrimSpace(string(raw)) == strconv.Itoa(st.PID) { // #nosec G304 -- daemon-owned marker
								return nil
							}
						}
						consoleLog := filepath.Join(sbDir, "logs", "console.log")
						if _, statErr := os.Stat(consoleLog); statErr == nil {
							if rErr := c.waitForInitReady(ctx, sandboxID, consoleLog, 0); rErr != nil {
								return rErr
							}
							if st.PID > 0 {
								_ = os.WriteFile(readyMarker, []byte(strconv.Itoa(st.PID)), 0o600)
							}
						}
					}
					return nil
				case StatusStopped, StatusPaused:
					return fmt.Errorf("%w: sandbox %s runtime status is %s", sandbox.ErrConflict, sandboxID, st.Status)
				}
			} else if errors.Is(sErr, ErrNotFound) {
				return fmt.Errorf("%w: sandbox %s container is not present in runtime root", sandbox.ErrConflict, sandboxID)
			}
		} else if sb.State != sandbox.StateStarting {
			return fmt.Errorf("%w: sandbox %s is %s (must be running)", sandbox.ErrConflict, sandboxID, sb.State)
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("%w: timed out waiting for sandbox %s exec readiness (state=%s)", ErrTimeout, sandboxID, sb.State)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// HandleLifecycle implements sandbox.LifecycleHandler for POST /v1/sandboxes/{id}:start|stop|restart|pause|resume.
func (c *Controller) HandleLifecycle(w http.ResponseWriter, r *http.Request, sandboxID, action string) {
	var (
		sb  *sandbox.Sandbox
		err error
	)
	switch action {
	case "start":
		sb, err = c.Start(r.Context(), sandboxID)
	case "stop":
		sb, err = c.Stop(r.Context(), sandboxID)
	case "restart":
		sb, err = c.Restart(r.Context(), sandboxID)
	case "pause":
		sb, err = c.Pause(r.Context(), sandboxID)
	case "resume":
		sb, err = c.Resume(r.Context(), sandboxID)
	case "evict":
		var opts EvictOptions
		if r.ContentLength != 0 {
			if !api.DecodeJSON(w, r, &opts) {
				return
			}
		}
		sb, err = c.Evict(r.Context(), sandboxID, opts)
	case "hydrate":
		sb, err = c.Hydrate(r.Context(), sandboxID)
	case "clone":
		if c.cloneHandler == nil {
			api.WriteError(w, r, http.StatusServiceUnavailable, "clone_unavailable", "clone service is not configured", nil)
			return
		}
		c.cloneHandler(w, r, sandboxID)
		return
	case "rebase":
		if c.rebaseHandler == nil {
			api.WriteError(w, r, http.StatusServiceUnavailable, "rebase_unavailable", "rebase service is not configured", nil)
			return
		}
		c.rebaseHandler(w, r, sandboxID)
		return
	default:
		api.WriteError(w, r, http.StatusNotImplemented, "not_implemented", "lifecycle action not yet wired", map[string]string{
			"action": action,
		})
		return
	}
	if err != nil {
		writeControllerError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, sb)
}

func (c *Controller) upsertRuntimeRecord(ctx context.Context, sandboxID, bundleDir, pidFile, consoleLog string, pid int, status ContainerStatus, nowNS int64) error {
	_, err := c.db.DB().ExecContext(ctx, `
		INSERT INTO runtime_containers (
			sandbox_id, driver, runtime_root, bundle_dir, pid_file, console_log_path, pid, status, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(sandbox_id) DO UPDATE SET
			driver = excluded.driver,
			runtime_root = excluded.runtime_root,
			bundle_dir = excluded.bundle_dir,
			pid_file = excluded.pid_file,
			console_log_path = excluded.console_log_path,
			pid = excluded.pid,
			status = excluded.status,
			updated_at = excluded.updated_at`,
		sandboxID, c.driver.Name(), c.driver.RootDir(), bundleDir, pidFile, consoleLog, pid, string(status), nowNS, nowNS,
	)
	return err
}

func (c *Controller) deleteRuntimeRecord(ctx context.Context, sandboxID string) error {
	_, err := c.db.DB().ExecContext(ctx, `DELETE FROM runtime_containers WHERE sandbox_id = ?`, sandboxID)
	return err
}

func (c *Controller) listRuntimeRecordIDs(ctx context.Context) ([]string, error) {
	rows, err := c.db.DB().QueryContext(ctx, `SELECT sandbox_id FROM runtime_containers`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func writeControllerError(w http.ResponseWriter, r *http.Request, err error) {
	var capErr interface{ CapacityDetails() (string, any) }
	if errors.As(err, &capErr) {
		code, details := capErr.CapacityDetails()
		api.WriteError(w, r, http.StatusConflict, code, err.Error(), details)
		return
	}
	switch {
	case errors.Is(err, sandbox.ErrNotFound), errors.Is(err, ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "sandbox_not_found", err.Error(), nil)
	case errors.Is(err, sandbox.ErrConflict):
		api.WriteError(w, r, http.StatusConflict, "sandbox_conflict", err.Error(), nil)
	case errors.Is(err, sandbox.ErrInvalidSpec), errors.Is(err, oci.ErrInvalidBundleInput):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_spec", err.Error(), nil)
	case errors.Is(err, ErrTimeout), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		api.WriteError(w, r, http.StatusRequestTimeout, "runtime_timeout", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "runtime_error", err.Error(), nil)
	}
}

func fileSizeOrZero(path string) int64 {
	if st, err := os.Stat(filepath.Clean(path)); err == nil { // #nosec G304 -- daemon-owned sandbox console log
		return st.Size()
	}
	return 0
}

func (c *Controller) waitForInitReady(ctx context.Context, sandboxID, consoleLog string, offset int64) error {
	deadline := time.Now().Add(10 * time.Second)
	for {
		delta := readLogDelta(consoleLog, offset, 16384)
		if strings.Contains(delta, "strata-init: ready") {
			return nil
		}
		st, err := c.driver.State(ctx, sandboxID)
		if err != nil {
			delta = readLogDelta(consoleLog, offset, 16384)
			if strings.Contains(delta, "strata-init: ready") {
				return nil
			}
			if delta != "" {
				return fmt.Errorf("strata-init exited before ready (%w): %s", err, delta)
			}
			return fmt.Errorf("strata-init exited before ready: %w", err)
		}
		if st.Status == StatusStopped {
			delta = readLogDelta(consoleLog, offset, 16384)
			if strings.Contains(delta, "strata-init: ready") {
				return nil
			}
			if delta != "" {
				return fmt.Errorf("strata-init failed before ready: %s", delta)
			}
			return errors.New("strata-init stopped before becoming ready")
		}
		if time.Now().After(deadline) {
			delta = readLogDelta(consoleLog, offset, 16384)
			if delta != "" {
				return fmt.Errorf("%w: timed out waiting for strata-init ready (%s)", ErrTimeout, delta)
			}
			return fmt.Errorf("%w: timed out waiting for strata-init ready", ErrTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// VerifiedInitPID returns the sandbox container's live PID 1 after verifying DB state, runtime state,
// and /proc/<pid>/comm + /proc/<pid>/cmdline belong to this sandbox's strata-init process.
func (c *Controller) VerifiedInitPID(ctx context.Context, sandboxID string) (int, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return 0, err
	}
	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return 0, err
	}
	if sb.State != sandbox.StateRunning {
		return 0, fmt.Errorf("%w: sandbox %s is %s (must be running)", sandbox.ErrConflict, sandboxID, sb.State)
	}
	st, err := c.driver.State(ctx, sandboxID)
	if err != nil {
		return 0, fmt.Errorf("%w: query container state for %s: %w", sandbox.ErrConflict, sandboxID, err)
	}
	if st.Status != StatusRunning || st.PID <= 0 {
		return 0, fmt.Errorf("%w: sandbox %s runtime status=%s pid=%d", sandbox.ErrConflict, sandboxID, st.Status, st.PID)
	}

	pidStr := strconv.Itoa(st.PID)
	commRaw, err := os.ReadFile(filepath.Join("/proc", pidStr, "comm")) // #nosec G304 -- trusted runtime PID
	if err != nil {
		return 0, fmt.Errorf("%w: read pid %d comm: %w", sandbox.ErrConflict, st.PID, err)
	}
	if strings.TrimSpace(string(commRaw)) != "strata-init" {
		return 0, fmt.Errorf("%w: pid %d comm %q is not strata-init", sandbox.ErrConflict, st.PID, strings.TrimSpace(string(commRaw)))
	}
	cmdRaw, err := os.ReadFile(filepath.Join("/proc", pidStr, "cmdline")) // #nosec G304 -- trusted runtime PID
	if err != nil {
		return 0, fmt.Errorf("%w: read pid %d cmdline: %w", sandbox.ErrConflict, st.PID, err)
	}
	parts := strings.Split(strings.TrimRight(string(cmdRaw), "\x00"), "\x00")
	if len(parts) == 0 || filepath.Base(parts[0]) != "strata-init" {
		return 0, fmt.Errorf("%w: pid %d cmdline mismatch", sandbox.ErrConflict, st.PID)
	}
	return st.PID, nil
}
