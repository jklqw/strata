package runtime

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/cgroup"
	"github.com/jklqw/strata/internal/oci"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/sandbox"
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

var _ CgroupManager = (*cgroup.Manager)(nil)

// ControllerOptions configures runtime coordination across overlays, cgroups, OCI bundles, and driver.
type ControllerOptions struct {
	DB        *store.Store
	Sandboxes *sandbox.Manager
	Overlays  *overlay.Manager
	Cgroups   CgroupManager
	Driver    Driver
}

// Controller orchestrates sandbox lifecycle across overlay, cgroups, OCI bundle generation, and Driver calls.
type Controller struct {
	db        *store.Store
	sandboxes *sandbox.Manager
	overlays  *overlay.Manager
	cgroups   CgroupManager
	driver    Driver

	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

// NewController constructs a runtime Controller.
func NewController(opts ControllerOptions) (*Controller, error) {
	if opts.DB == nil || opts.Sandboxes == nil || opts.Overlays == nil || opts.Driver == nil {
		return nil, fmt.Errorf("%w: controller requires db, sandboxes, overlays, and driver", ErrInvalidConfig)
	}
	return &Controller{
		db:        opts.DB,
		sandboxes: opts.Sandboxes,
		overlays:  opts.Overlays,
		cgroups:   opts.Cgroups,
		driver:    opts.Driver,
		locks:     make(map[string]*sync.Mutex),
	}, nil
}

// Driver returns the active OCI runtime Driver.
func (c *Controller) Driver() Driver {
	return c.driver
}

// Close releases background controller resources (such as cgroup OOM watchers).
func (c *Controller) Close() error {
	if c.cgroups != nil {
		return c.cgroups.Close()
	}
	return nil
}

func (c *Controller) lockSandbox(id string) func() {
	c.mu.Lock()
	l, ok := c.locks[id]
	if !ok {
		l = &sync.Mutex{}
		c.locks[id] = l
	}
	c.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// Start mounts verified overlay layers, prepares cgroups v2, renders the hardened OCI bundle,
// creates & starts the container, starts OOM watching, and rolls back all resources on any failure (R10).
func (c *Controller) Start(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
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
		if st, sErr := c.driver.State(ctx, sandboxID); sErr == nil && st.Status == StatusRunning {
			return sb, nil
		}
	}
	if sb.State != sandbox.StateStopped && sb.State != sandbox.StateError {
		return nil, fmt.Errorf("%w: cannot start sandbox in state %q", sandbox.ErrConflict, sb.State)
	}

	sbDir, err := c.sandboxes.SandboxDir(sandboxID)
	if err != nil {
		return nil, err
	}

	if _, err := c.sandboxes.UpdateState(ctx, sandboxID, sandbox.StateStarting); err != nil {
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
		_, _ = c.sandboxes.UpdateState(context.WithoutCancel(ctx), sandboxID, sandbox.StateStopped)
	}()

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
		CgroupsPath: cgroupsPath,
	})
	if err != nil {
		return nil, fmt.Errorf("generate OCI bundle: %w", err)
	}

	pidFile := filepath.Join(sbDir, "logs", "init.pid")
	consoleLog := filepath.Join(sbDir, "logs", "console.log")
	consoleOffset := fileSizeOrZero(consoleLog)
	nowNS := time.Now().UTC().UnixNano()

	// 4. Record runtime_containers intent BEFORE invoking external runtime CLI (crash recovery).
	if err := c.upsertRuntimeRecord(ctx, sb.ID, bundle.BundleDir, pidFile, consoleLog, 0, StatusCreating, nowNS); err != nil {
		return nil, fmt.Errorf("record runtime container intent: %w", err)
	}
	rollbacks = append(rollbacks, func() {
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

	if err := c.driver.Start(ctx, sb.ID); err != nil {
		return nil, fmt.Errorf("start container: %w", err)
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
	if err := c.upsertRuntimeRecord(ctx, sb.ID, bundle.BundleDir, pidFile, consoleLog, pid, StatusRunning, time.Now().UTC().UnixNano()); err != nil {
		return nil, fmt.Errorf("update running container state: %w", err)
	}

	updated, err := c.sandboxes.UpdateState(ctx, sb.ID, sandbox.StateRunning)
	if err != nil {
		return nil, err
	}
	armed = false
	return updated, nil
}

// Stop terminates the sandbox container, removes OCI state, destroys cgroups, unmounts overlay/idmaps, and marks stopped.
func (c *Controller) Stop(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	unlock := c.lockSandbox(sandboxID)
	defer unlock()

	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	sbDir, _ := c.sandboxes.SandboxDir(sandboxID)

	if sb.State != sandbox.StateStopped {
		if _, err := c.sandboxes.UpdateState(ctx, sandboxID, sandbox.StateStopping); err != nil {
			return nil, err
		}
	}

	if c.cgroups != nil {
		c.cgroups.UnwatchOOM(sandboxID)
		_ = c.cgroups.Thaw(ctx, sandboxID)
	}

	var stopErrs []string
	if st, sErr := c.driver.State(ctx, sandboxID); sErr == nil && (st.Status == StatusRunning || st.Status == StatusCreated) {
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
	if err := c.overlays.UnmountSandbox(ctx, sandboxID, sbDir); err != nil {
		stopErrs = append(stopErrs, err.Error())
	}

	if len(stopErrs) > 0 {
		_, _ = c.sandboxes.UpdateState(ctx, sandboxID, sandbox.StateError)
		return nil, fmt.Errorf("stop sandbox %s incomplete: %s", sandboxID, strings.Join(stopErrs, "; "))
	}

	return c.sandboxes.UpdateState(ctx, sandboxID, sandbox.StateStopped)
}

// Exec runs a synchronous command inside a running sandbox container.
func (c *Controller) Exec(ctx context.Context, sandboxID string, opts ExecOptions) (ExecResult, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return ExecResult{}, err
	}
	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return ExecResult{}, err
	}
	if sb.State != sandbox.StateRunning {
		return ExecResult{}, fmt.Errorf("%w: sandbox %s is %s (must be running)", sandbox.ErrConflict, sandboxID, sb.State)
	}
	opts.ContainerID = sandboxID
	return c.driver.Exec(ctx, opts)
}

// HandleLifecycle implements sandbox.LifecycleHandler for POST /v1/sandboxes/{id}:start and :stop.
func (c *Controller) HandleLifecycle(w http.ResponseWriter, r *http.Request, sandboxID, action string) {
	switch action {
	case "start":
		sb, err := c.Start(r.Context(), sandboxID)
		if err != nil {
			writeControllerError(w, r, err)
			return
		}
		api.WriteJSON(w, http.StatusOK, sb)
	case "stop":
		sb, err := c.Stop(r.Context(), sandboxID)
		if err != nil {
			writeControllerError(w, r, err)
			return
		}
		api.WriteJSON(w, http.StatusOK, sb)
	default:
		api.WriteError(w, r, http.StatusNotImplemented, "not_implemented", "lifecycle action not yet wired", map[string]string{
			"action": action,
		})
	}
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

func writeControllerError(w http.ResponseWriter, r *http.Request, err error) {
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
