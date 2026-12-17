package home

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jklqw/strata/internal/sandbox"
)

const (
	// DefaultMaxFileBytes caps individual streaming Home API file uploads and full downloads (128 MiB).
	DefaultMaxFileBytes int64 = 128 << 20
	// DefaultTreePageSize is returned when limit is omitted on GET /home/tree.
	DefaultTreePageSize = 200
	// DefaultMaxTreePageSize bounds maximum entries returned in one GET /home/tree page.
	DefaultMaxTreePageSize = 1000
	// DefaultMaxDepth caps relative directory depth for traversal, tree listing, and recursive deletion.
	DefaultMaxDepth = 64
	// DefaultMaxDeleteEntries bounds recursive directory deletions per request.
	DefaultMaxDeleteEntries = 10000
	// DefaultEventsDebounce batches rapid inotify events into debounced SSE updates.
	DefaultEventsDebounce = 100 * time.Millisecond
	// DefaultEventsMaxWatches caps kernel inotify watches per Home SSE subscriber.
	DefaultEventsMaxWatches = 4096
	// DefaultEventsQueueSize caps buffered per-subscriber event queue before emitting resync_required.
	DefaultEventsQueueSize = 512

	// TempPrefix marks daemon-created atomic write staging files inside sandbox home directories.
	TempPrefix = ".strata-tmp-"
)

var (
	// ErrInvalidPath indicates a malformed, escaping, or disallowed relative home path.
	ErrInvalidPath = errors.New("invalid home path")
	// ErrNotFound indicates the sandbox or target home path does not exist.
	ErrNotFound = errors.New("home path not found")
	// ErrHydrateRequired indicates a cold/evicted/hydrating sandbox has no local home tree.
	ErrHydrateRequired = errors.New("hydrate required")
	// ErrSandboxConflict indicates sandbox lifecycle state does not permit home access.
	ErrSandboxConflict = errors.New("sandbox state conflict")
	// ErrConflict indicates destination exists (with overwrite=false) or target type mismatch.
	ErrConflict = errors.New("home operation conflict")
	// ErrIsDir indicates a file operation targeted a directory.
	ErrIsDir = errors.New("target is a directory")
	// ErrNotEmpty indicates non-recursive deletion targeted a non-empty directory.
	ErrNotEmpty = errors.New("directory not empty")
	// ErrPreconditionFailed indicates If-Match or If-None-Match failed.
	ErrPreconditionFailed = errors.New("precondition failed")
	// ErrPayloadTooLarge indicates upload, range, depth, or delete cap exceeded.
	ErrPayloadTooLarge = errors.New("payload or cap limit exceeded")
	// ErrInvalidRange indicates a malformed or unsatisfiable HTTP Range header.
	ErrInvalidRange = errors.New("invalid or unsatisfiable byte range")
	// ErrUnsupportedType indicates symlinks, FIFOs, sockets, or device nodes cannot be served as files.
	ErrUnsupportedType = errors.New("unsupported file type")
	// ErrQuotaExceeded indicates underlying filesystem quota/space exhaustion (ENOSPC/EDQUOT).
	ErrQuotaExceeded = errors.New("disk quota or space exceeded")
	// ErrUnsupportedOS indicates Home host operations require Linux.
	ErrUnsupportedOS = errors.New("home filesystem operations require linux")
)

// SandboxProvider exposes sandbox lookup and activity updates to the Home service.
type SandboxProvider interface {
	Get(ctx context.Context, id string) (*sandbox.Sandbox, error)
	TouchActivity(ctx context.Context, id string, at time.Time) error
}

// QuotaController hooks disk quota rebalancing and soft-du checks around Home API mutations (S042).
type QuotaController interface {
	BeforeWrite(ctx context.Context, sb *sandbox.Sandbox) error
	AfterMutation(ctx context.Context, sandboxID string)
}

// Options configures the daemon-mediated Home service.
type Options struct {
	SandboxesDir        string
	Sandboxes           SandboxProvider
	Quota               QuotaController
	FSLocks             sandbox.FSWriterLocker
	WriteTracker        sandbox.FSWriteTracker
	RestoreChecker      sandbox.RestoreActivityChecker
	MaxFileBytes        int64
	DefaultTreePageSize int
	MaxTreePageSize     int
	MaxDepth            int
	MaxDeleteEntries    int
	EventsDebounce      time.Duration
	EventsMaxWatches    int
	EventsQueueSize     int
	Logger              *slog.Logger
}

// EntryType identifies the POSIX file kind inside a sandbox home directory.
type EntryType string

const (
	// EntryFile denotes a regular file.
	EntryFile EntryType = "file"
	// EntryDir denotes a directory.
	EntryDir EntryType = "dir"
	// EntrySymlink denotes a symbolic link (never followed).
	EntrySymlink EntryType = "symlink"
	// EntryFIFO denotes a named pipe (unsupported for byte streaming).
	EntryFIFO EntryType = "fifo"
	// EntrySocket denotes a Unix domain socket.
	EntrySocket EntryType = "socket"
	// EntryChar denotes a character device node.
	EntryChar EntryType = "char"
	// EntryBlock denotes a block device node.
	EntryBlock EntryType = "block"
	// EntryUnknown denotes an unrecognized file type.
	EntryUnknown EntryType = "unknown"
)

// TreeEntry describes one item returned by GET /v1/sandboxes/{id}/home/tree.
type TreeEntry struct {
	Path                string    `json:"path"`
	RawPathBase64       string    `json:"raw_path_b64,omitempty"`
	Name                string    `json:"name"`
	Type                EntryType `json:"type"`
	Size                int64     `json:"size"`
	Mode                string    `json:"mode"`
	MTime               time.Time `json:"mtime"`
	ETag                string    `json:"etag,omitempty"`
	SymlinkTarget       string    `json:"symlink_target,omitempty"`
	SymlinkTargetBase64 string    `json:"symlink_target_b64,omitempty"`
	Flags               []string  `json:"flags,omitempty"`
	Unsupported         bool      `json:"unsupported,omitempty"`
}

// TreeOptions configures a paged GET /home/tree scan.
type TreeOptions struct {
	Prefix    string
	Cursor    string
	Limit     int
	MaxDepth  int
	Recursive bool
}

// TreeResponse is returned by GET /v1/sandboxes/{id}/home/tree.
type TreeResponse struct {
	Entries    []TreeEntry `json:"entries"`
	NextCursor string      `json:"next_cursor,omitempty"`
	Truncated  bool        `json:"truncated"`
	Warnings   []string    `json:"warnings,omitempty"`
}

// FileMeta describes metadata for an opened or written regular file.
type FileMeta struct {
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	Mode      string    `json:"mode"`
	MTime     time.Time `json:"mtime"`
	ETag      string    `json:"etag"`
	UID       int       `json:"uid"`
	GID       int       `json:"gid"`
	Created   bool      `json:"created,omitempty"`
	NLink     uint64    `json:"nlink,omitempty"`
	Hardlinks bool      `json:"hardlinks,omitempty"`
}

// PutOptions configures atomic PUT /home/files/{path}.
type PutOptions struct {
	Mode        uint32
	HasMode     bool
	IfMatch     string
	IfNoneMatch string
	Mkdirs      bool
}

// DeleteResult describes DELETE /home/files/{path}.
type DeleteResult struct {
	Path           string `json:"path"`
	Deleted        bool   `json:"deleted"`
	EntriesDeleted int    `json:"entries_deleted"`
}

// MoveRequest parameterizes POST /v1/sandboxes/{id}/home:move.
type MoveRequest struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Overwrite bool   `json:"overwrite,omitempty"`
	Mkdirs    bool   `json:"mkdirs,omitempty"`
}

// MoveResponse describes the completed atomic move.
type MoveResponse struct {
	From  string    `json:"from"`
	To    string    `json:"to"`
	Entry TreeEntry `json:"entry"`
}

// FileChangeEvent represents one debounced filesystem change under home/.
type FileChangeEvent struct {
	Path          string `json:"path"`
	RawPathBase64 string `json:"raw_path_b64,omitempty"`
	Op            string `json:"op"`
	IsDir         bool   `json:"is_dir,omitempty"`
}

// WatchEvent is emitted as SSE payload on GET /v1/sandboxes/{id}/home/events.
type WatchEvent struct {
	Type   string            `json:"type"`
	Events []FileChangeEvent `json:"events,omitempty"`
	Reason string            `json:"reason,omitempty"`
	At     time.Time         `json:"at"`
}
