package runtime

import (
	"context"
	"errors"
	"io"
	"os"
	"syscall"
)

// ContainerStatus mirrors the OCI runtime container lifecycle states.
type ContainerStatus string

const (
	// StatusCreating indicates container creation is in flight.
	StatusCreating ContainerStatus = "creating"
	// StatusCreated indicates the runtime created the container namespace/init process prior to start.
	StatusCreated ContainerStatus = "created"
	// StatusRunning indicates the container PID 1 process is active.
	StatusRunning ContainerStatus = "running"
	// StatusPaused indicates the container cgroup processes are frozen.
	StatusPaused ContainerStatus = "paused"
	// StatusStopped indicates container PID 1 exited and await delete/cleanup.
	StatusStopped ContainerStatus = "stopped"
)

var (
	// ErrNotFound indicates the target container does not exist in the runtime root.
	ErrNotFound = errors.New("container not found")
	// ErrInvalidConfig indicates invalid runtime driver configuration or call arguments.
	ErrInvalidConfig = errors.New("invalid runtime configuration")
	// ErrTimeout indicates a runtime command timed out or was cancelled.
	ErrTimeout = errors.New("runtime operation timed out")
	// ErrTransient indicates a transient OCI runtime state/config read failure on an active container.
	ErrTransient = errors.New("transient runtime state error")
)

// CreateOptions parameterizes OCI runtime create.
type CreateOptions struct {
	ContainerID    string
	BundleDir      string
	PidFile        string
	ConsoleLogPath string
}

// ExecOptions parameterizes synchronous non-interactive OCI runtime exec.
type ExecOptions struct {
	ContainerID string
	Args        []string
	Env         []string
	Cwd         string
	User        string
	Stdout      io.Writer
	Stderr      io.Writer
}

// ExecResult summarizes the exit outcome of a runtime exec invocation.
type ExecResult struct {
	ExitCode int
}

// PTYOptions parameterizes interactive OCI runtime exec over a pseudo-terminal.
type PTYOptions struct {
	ContainerID string
	Args        []string
	Env         []string
	Cwd         string
	User        string
	Cols        uint16
	Rows        uint16
}

// PTYSession represents a running container process attached to a host PTY master descriptor.
type PTYSession interface {
	Master() *os.File
	PID() int
	InitPID() int
	Signal(sig syscall.Signal) error
	Resize(cols, rows uint16) error
	Wait() (ExecResult, error)
	Close() error
}

// ContainerState represents parsed OCI `<runtime> state <id>` output.
type ContainerState struct {
	OCIVersion  string            `json:"ociVersion"`
	ID          string            `json:"id"`
	PID         int               `json:"pid"`
	Status      ContainerStatus   `json:"status"`
	Bundle      string            `json:"bundle"`
	Rootfs      string            `json:"rootfs"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Driver abstracts OCI container runtime operations (crun, runc, or future runsc).
type Driver interface {
	Name() string
	Binary() string
	RootDir() string
	Create(ctx context.Context, opts CreateOptions) error
	Start(ctx context.Context, containerID string) error
	Kill(ctx context.Context, containerID string, sig syscall.Signal) error
	Delete(ctx context.Context, containerID string, force bool) error
	State(ctx context.Context, containerID string) (*ContainerState, error)
	List(ctx context.Context) ([]ContainerState, error)
	Exec(ctx context.Context, opts ExecOptions) (ExecResult, error)
}

// PTYDriver is optionally implemented by runtime Drivers supporting interactive console-socket exec.
type PTYDriver interface {
	ExecPTY(ctx context.Context, opts PTYOptions) (PTYSession, error)
}
