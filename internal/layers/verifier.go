package layers

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
)

// VerifiedMountLayer represents an immutable layer that passed pre-mount integrity verification
// and is safe to attach as an OverlayFS lowerdir.
type VerifiedMountLayer struct {
	Digest  string
	DiffDir string
	Meta    Meta
}

// TamperCallback is invoked once per detected tamper/unsealed failure during pre-mount verification
// so the daemon can log a security alert and emit EventLayerTampered before refusing mount.
type TamperCallback func(ctx context.Context, digest string, err error)

type inflightVerify struct {
	done chan struct{}
	res  VerifiedMountLayer
	err  error
}

// MountVerifier enforces pre-mount integrity verification at first mount after daemon start.
//
// First mount of a layer digest performs cheap sealed verification via Store.VerifyFast (checking
// .sealed, meta.json SHA-256, immutable 0555/0:0 metadata, and ComputeStatDigest without re-hashing
// regular file payloads) and caches the result for the daemon's process lifetime. Concurrent first
// mounts of the same digest coalesce into a single verification pass. Any tampered, unsealed, or
// missing layer is refused and never cached.
type MountVerifier struct {
	store    *Store
	onTamper TamperCallback

	mu       sync.Mutex
	verified map[string]VerifiedMountLayer
	inflight map[string]*inflightVerify

	verifyCalls atomic.Int64
	cacheHits   atomic.Int64
}

// NewMountVerifier creates a MountVerifier bound to store (created once per daemon startup).
func NewMountVerifier(store *Store, onTamper TamperCallback) *MountVerifier {
	return &MountVerifier{
		store:    store,
		onTamper: onTamper,
		verified: make(map[string]VerifiedMountLayer),
		inflight: make(map[string]*inflightVerify),
	}
}

// VerifyBeforeMount checks digest before mounting an OverlayFS lower layer.
// On the first mount after daemon start, Store.VerifyFast validates .sealed and metadata stats.
// Subsequent mounts within the same daemon lifetime reuse the cached verification result.
func (v *MountVerifier) VerifyBeforeMount(ctx context.Context, digest string) (VerifiedMountLayer, error) {
	if v == nil || v.store == nil {
		return VerifiedMountLayer{}, errors.New("mount verifier requires a non-nil layer store")
	}
	if err := ValidateDigest(digest); err != nil {
		return VerifiedMountLayer{}, err
	}

	v.mu.Lock()
	if cached, ok := v.verified[digest]; ok {
		v.mu.Unlock()
		v.cacheHits.Add(1)
		return cached, nil
	}
	if flight, ok := v.inflight[digest]; ok {
		v.mu.Unlock()
		select {
		case <-ctx.Done():
			return VerifiedMountLayer{}, ctx.Err()
		case <-flight.done:
			if flight.err != nil {
				return VerifiedMountLayer{}, flight.err
			}
			v.cacheHits.Add(1)
			return flight.res, nil
		}
	}
	flight := &inflightVerify{done: make(chan struct{})}
	v.inflight[digest] = flight
	v.mu.Unlock()

	var (
		res VerifiedMountLayer
		err error
	)
	defer func() {
		flight.res = res
		flight.err = err
		v.mu.Lock()
		delete(v.inflight, digest)
		if err == nil {
			v.verified[digest] = res
		} else {
			delete(v.verified, digest)
		}
		v.mu.Unlock()
		close(flight.done)
	}()

	v.verifyCalls.Add(1)
	meta, verifyErr := v.store.VerifyFast(ctx, digest)
	if verifyErr != nil {
		if (errors.Is(verifyErr, ErrTampered) || errors.Is(verifyErr, ErrUnsealed)) && v.onTamper != nil {
			v.onTamper(ctx, digest, verifyErr)
		}
		err = fmt.Errorf("refuse mount of layer %s: %w", digest, verifyErr)
		return VerifiedMountLayer{}, err
	}

	diffDir, diffErr := v.store.DiffDir(digest)
	if diffErr != nil {
		err = diffErr
		return VerifiedMountLayer{}, err
	}

	res = VerifiedMountLayer{
		Digest:  digest,
		DiffDir: diffDir,
		Meta:    meta,
	}
	return res, nil
}

// VerifyStackBeforeMount verifies an ordered [base, toolchain...] digest list before mount,
// rejecting duplicates and failing immediately if any layer fails verification.
func (v *MountVerifier) VerifyStackBeforeMount(ctx context.Context, digests []string) ([]VerifiedMountLayer, error) {
	if len(digests) == 0 {
		return nil, errors.New("layer stack must contain at least one base digest")
	}
	seen := make(map[string]struct{}, len(digests))
	out := make([]VerifiedMountLayer, 0, len(digests))
	for _, d := range digests {
		if _, dup := seen[d]; dup {
			return nil, fmt.Errorf("duplicate layer digest %s in mount stack", d)
		}
		seen[d] = struct{}{}
		layer, err := v.VerifyBeforeMount(ctx, d)
		if err != nil {
			return nil, err
		}
		out = append(out, layer)
	}
	return out, nil
}

// Invalidate drops a single digest from the verified mount cache (e.g., on layer deletion).
func (v *MountVerifier) Invalidate(digest string) {
	if v == nil {
		return
	}
	v.mu.Lock()
	delete(v.verified, digest)
	v.mu.Unlock()
}

// Reset clears the daemon-lifetime verified cache (primarily for restart simulation tests).
func (v *MountVerifier) Reset() {
	if v == nil {
		return
	}
	v.mu.Lock()
	clear(v.verified)
	v.mu.Unlock()
}

// VerifyCalls returns the total number of disk VerifyFast checks executed since startup.
func (v *MountVerifier) VerifyCalls() int64 {
	return v.verifyCalls.Load()
}

// CacheHits returns the number of subsequent mounts served from the verified cache.
func (v *MountVerifier) CacheHits() int64 {
	return v.cacheHits.Load()
}

// LowerDirs returns the OverlayFS lowerdir list ordered top-to-bottom (most specific leftmost,
// base rightmost) from a bottom-to-top verified stack.
func LowerDirs(stack []VerifiedMountLayer) []string {
	dirs := make([]string, 0, len(stack))
	for i := len(stack) - 1; i >= 0; i-- {
		dirs = append(dirs, stack[i].DiffDir)
	}
	return slices.Clone(dirs)
}
