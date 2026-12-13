package ports

import (
	"errors"
	"time"
)

const (
	// DefaultMaxTunnelsPerSandbox limits concurrent WebSocket TCP tunnels per sandbox.
	DefaultMaxTunnelsPerSandbox = 16
	// DefaultDialTimeout bounds host TCP connect attempts to the sandbox's DB IP.
	DefaultDialTimeout = 5 * time.Second
	// DefaultIdleTimeout closes silent tunnels with no bidirectional traffic.
	DefaultIdleTimeout = 5 * time.Minute
	// MaxIdleTimeout caps client-requested idle_timeout query overrides.
	MaxIdleTimeout = 30 * time.Minute
	// DefaultMaxBytesPerSec throttles per-direction tunnel throughput cleanly via backpressure (10 MiB/s).
	DefaultMaxBytesPerSec = 10 * 1024 * 1024
	// DefaultChunkBytes is the streaming read chunk size from TCP to WebSocket.
	DefaultChunkBytes = 32 * 1024
	// DefaultActivityDebounce debounces last_activity_at SQLite writes from tunnel traffic.
	DefaultActivityDebounce = 5 * time.Second
)

var (
	// ErrInvalidPort indicates a port outside [1, 65535].
	ErrInvalidPort = errors.New("invalid TCP port")
	// ErrForbiddenTarget rejects client attempts to supply target IPs/hosts instead of using DB sandbox IP.
	ErrForbiddenTarget = errors.New("tunnel destination host cannot be overridden by client")
	// ErrSandboxNotRunning indicates discovery or tunneling was requested when sandbox is not running.
	ErrSandboxNotRunning = errors.New("sandbox is not running")
	// ErrNoSandboxIP indicates the sandbox lacks an allocated IPv4 address in SQLite.
	ErrNoSandboxIP = errors.New("sandbox has no allocated IP address")
	// ErrTooManyTunnels indicates the sandbox reached its concurrent tunnel cap.
	ErrTooManyTunnels = errors.New("maximum concurrent tunnels reached for sandbox")
	// ErrDialFailed indicates dialing the sandbox's DB IP and port failed or timed out.
	ErrDialFailed = errors.New("failed to dial sandbox port")
)

// ListeningPort describes one TCP/TCP6 listening socket discovered in the sandbox network namespace.
type ListeningPort struct {
	Port     uint16 `json:"port"`
	Protocol string `json:"protocol"` // "tcp" or "tcp6"
	Address  string `json:"address"`
	State    string `json:"state"`
	Inode    uint64 `json:"inode,omitempty"`
	UID      uint32 `json:"uid,omitempty"`
}

// ListResponse wraps GET /v1/sandboxes/{id}/ports JSON output.
type ListResponse struct {
	SandboxID string          `json:"sandbox_id"`
	Ports     []ListeningPort `json:"ports"`
}
