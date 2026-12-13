package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// DriverCrun selects crun (default OCI runtime per ADR-0001).
	DriverCrun = "crun"
	// DriverRunc selects runc (standard alternative OCI runtime).
	DriverRunc = "runc"

	defaultCommandWaitDelay = 2 * time.Second
)

// CrunRuncOptions configures CrunRuncDriver.
type CrunRuncOptions struct {
	Driver  string // "crun" (default) or "runc"
	Binary  string // optional explicit binary path; defaults to exec.LookPath(Driver)
	RootDir string // required OCI --root state directory
	Timeout time.Duration
}

// CrunRuncDriver drives crun or runc using strict argument vectors (never invoking a shell).
type CrunRuncDriver struct {
	driver  string
	binary  string
	rootDir string
	timeout time.Duration
}

// NewCrunRuncDriver validates options and returns an initialized CrunRuncDriver.
func NewCrunRuncDriver(opts CrunRuncOptions) (*CrunRuncDriver, error) {
	drv := strings.TrimSpace(strings.ToLower(opts.Driver))
	if drv == "" {
		drv = DriverCrun
	}
	if drv != DriverCrun && drv != DriverRunc {
		return nil, fmt.Errorf("%w: unsupported crun/runc driver %q", ErrInvalidConfig, opts.Driver)
	}

	rootDir := filepath.Clean(strings.TrimSpace(opts.RootDir))
	if rootDir == "." || !filepath.IsAbs(rootDir) {
		return nil, fmt.Errorf("%w: runtime root dir must be an absolute path (%q)", ErrInvalidConfig, opts.RootDir)
	}

	binPath := strings.TrimSpace(opts.Binary)
	if binPath == "" {
		resolved, err := exec.LookPath(drv)
		if err != nil {
			return nil, fmt.Errorf("%w: locate %s binary: %w", ErrInvalidConfig, drv, err)
		}
		binPath = resolved
	} else {
		binPath = filepath.Clean(binPath)
		st, err := os.Stat(binPath) // #nosec G703 -- explicit configured runtime binary check
		if err != nil {
			return nil, fmt.Errorf("%w: runtime binary %q unavailable: %w", ErrInvalidConfig, binPath, err)
		}
		if st.IsDir() {
			return nil, fmt.Errorf("%w: runtime binary %q is a directory", ErrInvalidConfig, binPath)
		}
	}

	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		return nil, fmt.Errorf("create runtime root dir %s: %w", rootDir, err)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	return &CrunRuncDriver{
		driver:  drv,
		binary:  binPath,
		rootDir: rootDir,
		timeout: timeout,
	}, nil
}

// Name returns "crun" or "runc".
func (d *CrunRuncDriver) Name() string { return d.driver }

// Binary returns the resolved runtime executable path.
func (d *CrunRuncDriver) Binary() string { return d.binary }

// RootDir returns the OCI --root state directory used by this driver.
func (d *CrunRuncDriver) RootDir() string { return d.rootDir }

// Create initializes the container namespace and init process in created state.
func (d *CrunRuncDriver) Create(ctx context.Context, opts CreateOptions) error {
	if err := validateContainerID(opts.ContainerID); err != nil {
		return err
	}
	cleanBundle := filepath.Clean(strings.TrimSpace(opts.BundleDir))
	if !filepath.IsAbs(cleanBundle) {
		return fmt.Errorf("%w: bundle dir must be absolute (%q)", ErrInvalidConfig, opts.BundleDir)
	}

	args := []string{"--root", d.rootDir, "create", "--bundle", cleanBundle}
	if strings.TrimSpace(opts.PidFile) != "" {
		cleanPID := filepath.Clean(opts.PidFile)
		if !filepath.IsAbs(cleanPID) {
			return fmt.Errorf("%w: pid file must be absolute (%q)", ErrInvalidConfig, opts.PidFile)
		}
		args = append(args, "--pid-file", cleanPID)
	}
	args = append(args, opts.ContainerID)

	if strings.TrimSpace(opts.ConsoleLogPath) == "" {
		_, err := d.runSimple(ctx, args...)
		return err
	}

	cleanLog := filepath.Clean(opts.ConsoleLogPath)
	if !filepath.IsAbs(cleanLog) {
		return fmt.Errorf("%w: console log path must be absolute (%q)", ErrInvalidConfig, opts.ConsoleLogPath)
	}
	if err := os.MkdirAll(filepath.Dir(cleanLog), 0o700); err != nil {
		return fmt.Errorf("create console log dir: %w", err)
	}
	logFile, err := os.OpenFile(cleanLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- validated daemon sandbox console log path
	if err != nil {
		return fmt.Errorf("open console log %s: %w", cleanLog, err)
	}
	defer func() { _ = logFile.Close() }()

	var beforeSize int64
	if st, sErr := logFile.Stat(); sErr == nil {
		beforeSize = st.Size()
	}

	runCtx, cancel := d.withTimeout(ctx)
	defer cancel()

	// Passing an *os.File instead of an in-memory pipe avoids hanging Wait() while the
	// background container process keeps inherited stdio descriptors open.
	// #nosec G204 G702 -- validated runtime binary with strict argument slice (never shell)
	cmd := exec.CommandContext(runCtx, d.binary, args...)
	configureChildProcessGroup(cmd)
	cmd.Cancel = func() error { return killProcessGroup(cmd.Process) }
	cmd.WaitDelay = defaultCommandWaitDelay
	cmd.Stdout = logFile
	cmd.Stderr = logFile

	if runErr := cmd.Run(); runErr != nil {
		tail := readLogDelta(cleanLog, beforeSize, 4096)
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%w: %s create %s: %w (%s)", ErrTimeout, d.driver, opts.ContainerID, runErr, tail)
		}
		if tail != "" {
			return fmt.Errorf("%s create %s: %w: %s", d.driver, opts.ContainerID, runErr, tail)
		}
		return fmt.Errorf("%s create %s: %w", d.driver, opts.ContainerID, runErr)
	}
	return nil
}

// Start transitions a created container into running state.
func (d *CrunRuncDriver) Start(ctx context.Context, containerID string) error {
	if err := validateContainerID(containerID); err != nil {
		return err
	}
	out, err := d.runSimple(ctx, "--root", d.rootDir, "start", containerID)
	if err != nil {
		if isNotFoundOutput(out) {
			return fmt.Errorf("%w: %s", ErrNotFound, containerID)
		}
		return err
	}
	return nil
}

// Kill delivers sig (defaulting to SIGKILL) to the container.
func (d *CrunRuncDriver) Kill(ctx context.Context, containerID string, sig syscall.Signal) error {
	if err := validateContainerID(containerID); err != nil {
		return err
	}
	if sig == 0 {
		sig = syscall.SIGKILL
	}
	args := []string{"--root", d.rootDir, "kill"}
	if sig == syscall.SIGKILL {
		args = append(args, "--all")
	}
	args = append(args, containerID, formatSignal(sig))

	out, err := d.runSimple(ctx, args...)
	if err != nil {
		if isNotFoundOutput(out) {
			return fmt.Errorf("%w: %s", ErrNotFound, containerID)
		}
		return err
	}
	return nil
}

// Delete removes container state from --root. When force is true, missing containers are ignored idempotently.
func (d *CrunRuncDriver) Delete(ctx context.Context, containerID string, force bool) error {
	if err := validateContainerID(containerID); err != nil {
		return err
	}
	args := []string{"--root", d.rootDir, "delete"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, containerID)

	out, err := d.runSimple(ctx, args...)
	if err != nil {
		if force && isNotFoundOutput(out) {
			return nil
		}
		if isNotFoundOutput(out) {
			return fmt.Errorf("%w: %s", ErrNotFound, containerID)
		}
		return err
	}
	return nil
}

// State queries the live OCI state of containerID.
func (d *CrunRuncDriver) State(ctx context.Context, containerID string) (*ContainerState, error) {
	if err := validateContainerID(containerID); err != nil {
		return nil, err
	}
	out, err := d.runSimple(ctx, "--root", d.rootDir, "state", containerID)
	if err != nil {
		if isNotFoundOutput(out) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, containerID)
		}
		return nil, err
	}
	var st ContainerState
	if decErr := json.Unmarshal([]byte(out), &st); decErr != nil {
		return nil, fmt.Errorf("parse %s state output: %w (%q)", d.driver, decErr, strings.TrimSpace(out))
	}
	return &st, nil
}

// List enumerates all container state directories currently present under this driver's RootDir.
func (d *CrunRuncDriver) List(ctx context.Context) ([]ContainerState, error) {
	entries, err := os.ReadDir(d.rootDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read runtime root %s: %w", d.rootDir, err)
	}
	var out []ContainerState
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		id := entry.Name()
		if validateContainerID(id) != nil {
			continue
		}
		st, sErr := d.State(ctx, id)
		if sErr != nil {
			if errors.Is(sErr, ErrNotFound) {
				continue
			}
			// Corrupt/incomplete state directory left by crash still needs orphan sweep.
			out = append(out, ContainerState{
				ID:     id,
				Status: StatusStopped,
			})
			continue
		}
		out = append(out, *st)
	}
	return out, nil
}

// Exec runs a synchronous non-interactive command inside containerID using strict argument vectors.
func (d *CrunRuncDriver) Exec(ctx context.Context, opts ExecOptions) (ExecResult, error) {
	if err := validateContainerID(opts.ContainerID); err != nil {
		return ExecResult{}, err
	}
	if len(opts.Args) == 0 || strings.TrimSpace(opts.Args[0]) == "" {
		return ExecResult{}, fmt.Errorf("%w: exec args cannot be empty", ErrInvalidConfig)
	}

	pidDir, pErr := os.MkdirTemp("", "strata-exec-*")
	if pErr != nil {
		return ExecResult{}, fmt.Errorf("create exec pid dir: %w", pErr)
	}
	defer func() { _ = os.RemoveAll(pidDir) }()
	pidFile := filepath.Join(pidDir, "exec.pid")

	args := []string{"--root", d.rootDir, "exec", "--pid-file", pidFile}
	if strings.TrimSpace(opts.Cwd) != "" {
		args = append(args, "--cwd", opts.Cwd)
	}
	if strings.TrimSpace(opts.User) != "" {
		args = append(args, "--user", opts.User)
	}
	for _, envKV := range opts.Env {
		if strings.ContainsRune(envKV, '\x00') || !strings.Contains(envKV, "=") {
			return ExecResult{}, fmt.Errorf("%w: invalid exec env entry %q", ErrInvalidConfig, envKV)
		}
		args = append(args, "--env", envKV)
	}
	args = append(args, opts.ContainerID)
	args = append(args, opts.Args...)

	runCtx, cancel := d.withTimeout(ctx)
	defer cancel()

	// #nosec G204 G702 -- validated runtime binary with strict argument slice (never shell)
	cmd := exec.CommandContext(runCtx, d.binary, args...)
	configureChildProcessGroup(cmd)
	cleanupExecTree := func() {
		if raw, rErr := os.ReadFile(pidFile); rErr == nil { // #nosec G304 -- private 0700 temp file created above
			if execPID, aErr := strconv.Atoi(strings.TrimSpace(string(raw))); aErr == nil && execPID > 0 {
				if st, sErr := d.State(context.WithoutCancel(ctx), opts.ContainerID); sErr == nil && st != nil && st.PID > 0 {
					killExecTree(execPID, st.PID)
				}
			}
		}
	}
	cmd.Cancel = func() error {
		cleanupExecTree()
		return killProcessGroup(cmd.Process)
	}
	cmd.WaitDelay = defaultCommandWaitDelay

	errTail := newLimitedBuffer(8192)
	var stdoutBuf bytes.Buffer
	if opts.Stdout != nil {
		cmd.Stdout = opts.Stdout
	} else {
		cmd.Stdout = &stdoutBuf
	}
	if opts.Stderr != nil {
		cmd.Stderr = io.MultiWriter(opts.Stderr, errTail)
	} else {
		cmd.Stderr = errTail
	}

	err := cmd.Run()
	if runCtx.Err() != nil {
		cleanupExecTree()
	}
	if err == nil {
		return ExecResult{ExitCode: 0}, nil
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return ExecResult{}, fmt.Errorf("%w: %s exec %s: %w", ErrTimeout, d.driver, opts.ContainerID, err)
	}
	if runCtx.Err() != nil {
		return ExecResult{}, fmt.Errorf("%s exec %s cancelled: %w", d.driver, opts.ContainerID, runCtx.Err())
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		errText := strings.TrimSpace(errTail.String())
		if isNotFoundOutput(errText) {
			return ExecResult{}, fmt.Errorf("%w: %s", ErrNotFound, opts.ContainerID)
		}
		if isTransientExecOutput(errText) {
			return ExecResult{}, fmt.Errorf("%w: %s exec %s: %s", ErrTransient, d.driver, opts.ContainerID, errText)
		}
		return ExecResult{ExitCode: exitErr.ExitCode()}, nil
	}
	return ExecResult{}, fmt.Errorf("%s exec %s: %w", d.driver, opts.ContainerID, err)
}

func (d *CrunRuncDriver) runSimple(ctx context.Context, args ...string) (string, error) {
	runCtx, cancel := d.withTimeout(ctx)
	defer cancel()

	// #nosec G204 G702 -- validated runtime binary with strict argument slice (never shell)
	cmd := exec.CommandContext(runCtx, d.binary, args...)
	configureChildProcessGroup(cmd)
	cmd.Cancel = func() error { return killProcessGroup(cmd.Process) }
	cmd.WaitDelay = defaultCommandWaitDelay

	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf

	err := cmd.Run()
	out := buf.String()
	if err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return out, fmt.Errorf("%w: %s %s: %w: %s", ErrTimeout, d.driver, strings.Join(args, " "), err, strings.TrimSpace(out))
		}
		return out, fmt.Errorf("%s %s: %w: %s", d.driver, firstSubcmd(args), err, strings.TrimSpace(out))
	}
	return out, nil
}

func (d *CrunRuncDriver) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d.timeout)
}

func firstSubcmd(args []string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == "--root" {
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			return args[i]
		}
	}
	return "cmd"
}

func validateContainerID(id string) error {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || strings.ContainsAny(trimmed, "/\\\x00 ") || strings.HasPrefix(trimmed, ".") {
		return fmt.Errorf("%w: invalid container id %q", ErrInvalidConfig, id)
	}
	return nil
}

func isNotFoundOutput(raw string) bool {
	low := strings.ToLower(raw)
	return strings.Contains(low, "does not exist") ||
		strings.Contains(low, "not found") ||
		strings.Contains(low, "no such file")
}

func isTransientExecOutput(raw string) bool {
	low := strings.ToLower(raw)
	return strings.Contains(low, "error loading config.json") ||
		strings.Contains(low, "container is not running") ||
		strings.Contains(low, "cannot exec in a stopped container")
}

type limitedBuffer struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func newLimitedBuffer(maxBytes int) *limitedBuffer {
	return &limitedBuffer{max: maxBytes}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() < b.max {
		rem := b.max - b.buf.Len()
		if len(p) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func formatSignal(sig syscall.Signal) string {
	switch sig {
	case syscall.SIGKILL:
		return "KILL"
	case syscall.SIGTERM:
		return "TERM"
	case syscall.SIGINT:
		return "INT"
	case syscall.SIGHUP:
		return "HUP"
	case syscall.SIGUSR1:
		return "USR1"
	case syscall.SIGUSR2:
		return "USR2"
	default:
		return strconv.Itoa(int(sig))
	}
}

func readLogDelta(path string, offset, maxBytes int64) string {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- reading validated console log path
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	if offset > 0 {
		_, _ = f.Seek(offset, 0)
	}
	buf := make([]byte, maxBytes)
	n, _ := f.Read(buf)
	if n <= 0 {
		return ""
	}
	return strings.TrimSpace(string(buf[:n]))
}
