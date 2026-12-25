package diff

import (
	"context"
	"fmt"
	"sync"

	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
)

type manifestStreamSource struct {
	ch     chan manifest.Entry
	errCh  chan error
	cancel context.CancelFunc
	wg     sync.WaitGroup
	done   bool
	mu     sync.Mutex
}

func newManifestSource(
	ctx context.Context,
	root manifest.Root,
	sealer *crypto.Sealer,
	manKey keys.DerivedKey,
	namespaceSize uint32,
	fetchChunk func(ctx context.Context, chunkID string) ([]byte, error),
) EntrySource {
	streamCtx, cancel := context.WithCancel(ctx)
	s := &manifestStreamSource{
		ch:     make(chan manifest.Entry, 16),
		errCh:  make(chan error, 1),
		cancel: cancel,
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer close(s.ch)
		err := manifest.ReadEntriesInNamespace(streamCtx, root, sealer, manKey, namespaceSize, fetchChunk, func(ent manifest.Entry) error {
			select {
			case s.ch <- ent:
				return nil
			case <-streamCtx.Done():
				return streamCtx.Err()
			}
		})
		s.errCh <- err
		close(s.errCh)
	}()
	return s
}

func (s *manifestStreamSource) Next(ctx context.Context) (manifest.Entry, bool, error) {
	if s.done {
		return manifest.Entry{}, false, nil
	}
	select {
	case <-ctx.Done():
		return manifest.Entry{}, false, ctx.Err()
	case ent, ok := <-s.ch:
		if ok {
			return ent, true, nil
		}
		s.done = true
		err, okErr := <-s.errCh
		if okErr && err != nil {
			return manifest.Entry{}, false, fmt.Errorf("diff: stream manifest: %w", err)
		}
		return manifest.Entry{}, false, nil
	}
}

func (s *manifestStreamSource) Close() error {
	s.mu.Lock()
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}
