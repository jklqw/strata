//go:build !linux

package restore

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
)

type materializeRequest struct {
	sandboxDir       string
	sandboxID        string
	ownerID          string
	scope            manifest.ScopeKind
	stageName        string
	oldStageName     string
	targetName       string
	uidBase          uint32
	homeUID          uint32
	usernsSize       uint32
	maxBytes         int64
	parallelism      int
	root             manifest.Root
	sealer           *crypto.Sealer
	encKey           keys.DerivedKey
	idKey            keys.DerivedKey
	manKey           keys.DerivedKey
	resolveChunkKeys func(ctx context.Context, chunkKeyID string) (enc keys.DerivedKey, id keys.DerivedKey, err error)
	fetchChunk       func(ctx context.Context, chunkID string) ([]byte, error)
	beforeSwap       func()
	markSwapped      func() error
	faultHook        func(phase, sandboxID string) error
	logger           *slog.Logger
	resetWorkDir     bool
}

type materializeStats struct {
	entriesRestored uint64
	bytesRestored   int64
}

func materializeAndSwap(_ context.Context, _ materializeRequest) (materializeStats, bool, error) {
	return materializeStats{}, false, fmt.Errorf("%w", ErrUnsupportedOS)
}

func cleanupSubdirRooted(_, _ string) error {
	return ErrUnsupportedOS
}
