package logs

import (
	"errors"
	"time"
)

const (
	// DefaultMaxFileBytes caps one rotated console log archive segment (256 KiB).
	DefaultMaxFileBytes int64 = 256 * 1024
	// DefaultMaxFiles bounds the active + rotated archive segment count per sandbox.
	DefaultMaxFiles = 4
	// DefaultMaxBytesPerSec throttles console log ingestion against flood/DoS bursts (64 KiB/s).
	DefaultMaxBytesPerSec int64 = 64 * 1024
	// DefaultIngestBurstBytes allows brief boot-time bursts before flood throttling engages.
	DefaultIngestBurstBytes int64 = 256 * 1024
	// DefaultTailLines returns the trailing N lines when ?tail is omitted.
	DefaultTailLines = 200
	// MaxTailLines bounds maximum lines returned per non-follow logs query.
	MaxTailLines = 10000
	// DefaultIngestInterval sets background console log ingestion cadence.
	DefaultIngestInterval = 500 * time.Millisecond
)

var (
	// ErrInvalidQuery indicates invalid tail/since/follow query parameters.
	ErrInvalidQuery = errors.New("invalid logs query parameter")
)

// LogEntry represents one redacted, timestamped sandbox console log line.
type LogEntry struct {
	TS   time.Time `json:"ts"`
	Line string    `json:"line"`
}

// Response wraps GET /v1/sandboxes/{id}/logs when follow=false.
type Response struct {
	SandboxID string     `json:"sandbox_id"`
	Entries   []LogEntry `json:"entries"`
	Truncated bool       `json:"truncated,omitempty"`
}

// QueryOptions parameterizes GET /v1/sandboxes/{id}/logs.
type QueryOptions struct {
	Tail     int
	HasTail  bool
	HasSince bool
	Since    time.Time
	Follow   bool
}

// AuditEntry records metadata about one completed sandbox exec or PTY terminal invocation.
// By design it NEVER stores environment variables or raw command arguments beyond argv0.
type AuditEntry struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"` // "exec" | "terminal"
	SandboxID   string    `json:"sandbox_id"`
	OwnerID     string    `json:"owner_id"`
	Who         string    `json:"who"`
	Argv0       string    `json:"argv0"`
	Argc        int       `json:"argc"`
	ArgvSHA256  string    `json:"argv_sha256"`
	SandboxUser string    `json:"sandbox_user"`
	DurationMS  int64     `json:"duration_ms"`
	ExitCode    int       `json:"exit_code"`
	TimedOut    bool      `json:"timed_out,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}
