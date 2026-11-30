package overlay

import (
	"context"
	"errors"
	"time"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
)

const (
	// MaxLowerLayers limits combined base + toolchain layers in OverlayFS (§8).
	MaxLowerLayers = images.MaxLayers

	// MaxMountOptionsBytes is the maximum option string length accepted by Linux mount(2)
	// (PAGE_SIZE - 1 = 4095 bytes on x86_64/arm64 4 KiB page kernels; empirically verified on
	// kernel 6.8.0-151 where 3976 bytes succeeded across 31 lowerdirs and 4099 bytes failed EINVAL).
	MaxMountOptionsBytes = 4095

	// EmpiricalMaxLowerDirsAt80BPaths documents the measured count (~45) for ~80-byte lowerdir paths
	// before hitting MaxMountOptionsBytes (or ~31 at ~120-byte paths); MaxLowerLayers caps Strata to 10.
	EmpiricalMaxLowerDirsAt80BPaths = 45
)

var (
	// ErrInvalidSpec indicates an invalid mount request, sandbox ID, or unsafe path.
	ErrInvalidSpec = errors.New("invalid overlay mount specification")
	// ErrTooManyLowerLayers indicates a layer stack exceeding MaxLowerLayers.
	ErrTooManyLowerLayers = errors.New("too many lower layers for overlay mount")
	// ErrMountOptionsTooLong indicates the constructed mount(2) option string exceeds 4095 bytes.
	ErrMountOptionsTooLong = errors.New("overlay mount options exceed kernel 4095-byte page limit")
	// ErrUnmountBusy indicates an unmount still failed after normal retries and lazy fallback.
	ErrUnmountBusy = errors.New("mount point busy during unmount")
)

// MountKind identifies a mount recorded in sandbox_mounts for crash cleanup.
type MountKind string

const (
	// KindIDMapLower represents a per-sandbox read-only idmapped bind mount of a sealed layer.
	KindIDMapLower MountKind = "idmap_lower"
	// KindOverlay represents the merged OverlayFS rootfs mount.
	KindOverlay MountKind = "overlay"
)

// MountState tracks lifecycle intent in SQLite before/during mount and unmount.
type MountState string

const (
	// StateMounting indicates the mount operation has been initiated.
	StateMounting MountState = "mounting"
	// StateMounted indicates the mount is active on the host.
	StateMounted MountState = "mounted"
	// StateUnmounting indicates teardown is in progress.
	StateUnmounting MountState = "unmounting"
)

// MountRequest specifies everything required to verify, idmap, and mount a sandbox rootfs.
type MountRequest struct {
	SandboxID  string
	SandboxDir string
	ImageRef   string
	Toolchains []string
	UIDBase    uint32
}

// MountedOverlay describes an active sandbox OverlayFS mount stack.
type MountedOverlay struct {
	SandboxID   string
	MergedDir   string
	LowerDirs   []string // topmost toolchain first, base last
	IDMapDirs   []string
	Layers      []layers.VerifiedMountLayer
	OptionsUsed string
}

// MountInfoEntry mirrors a parsed /proc/self/mountinfo line.
type MountInfoEntry struct {
	MountID    string
	MountPoint string
	FSType     string
	Source     string
	Options    string
	IDMapped   bool
}

// DBMountRecord mirrors a row stored in sandbox_mounts.
type DBMountRecord struct {
	ID          int64
	SandboxID   string
	MountPoint  string
	MountKind   MountKind
	SourcePath  string
	LayerDigest string
	UIDBase     uint32
	Seq         int
	State       MountState
	CreatedAt   time.Time
}

// MountOps abstracts privileged OS mount/path primitives for testability.
type MountOps interface {
	EnsureLayout(sandboxDir string) (LayoutPaths, error)
	EnsureDirBeneath(rootDir, rel string, mode uint32) (string, error)
	RemoveDirBeneath(rootDir, rel string) error
	MountIDMapBind(ctx context.Context, sourceDir, targetDir string, uidBase uint32) error
	MountOverlay(mergedDir, opts string) error
	Unmount(targetDir string, retryBusy bool) error
	ReadMountInfo() ([]MountInfoEntry, error)
}

// LayoutPaths contains verified clean directory paths beneath a sandbox root directory.
type LayoutPaths struct {
	UpperDir string
	WorkDir  string
	Rootfs   string
	IDMapDir string
}
