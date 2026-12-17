//go:build !linux

package diff

import (
	"context"
	"log/slog"

	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/snapshot"
)

type liveScanOptions struct {
	SandboxID     string
	OwnerID       string
	SandboxDir    string
	Kind          manifest.ScopeKind
	UIDBase       uint32
	NamespaceSize uint32
	ForceHash     bool
	Chunker       *chunker.Chunker
	IDKey         keys.DerivedKey
	Index         *snapshot.FileIndexStore
	Logger        *slog.Logger
}

type liveStats struct {
	IndexHits     uint64
	IndexMisses   uint64
	VolatileFiles uint64
}

func newLiveSource(_ context.Context, _ liveScanOptions) (EntrySource, func() liveStats, error) {
	return nil, nil, snapshot.ErrUnsupportedOS
}

type baseSourceOptions struct {
	LayerDirs     []string
	Excludes      []string
	NamespaceSize uint32
	Chunker       *chunker.Chunker
	IDKey         keys.DerivedKey
	Logger        *slog.Logger
}

func newOverlayBaseSource(_ context.Context, _ baseSourceOptions) (EntrySource, func(context.Context, *manifest.Entry, *manifest.Entry) (bool, error), error) {
	return nil, nil, snapshot.ErrUnsupportedOS
}
