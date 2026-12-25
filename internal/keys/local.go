package keys

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"
)

// LocalOption configures a LocalProvider.
type LocalOption func(*LocalProvider)

// WithLocalActiveKeyVersion configures the key version returned when GetOwnerKey
// is called with keyVersion == 0 (defaults to 1).
func WithLocalActiveKeyVersion(version uint32) LocalOption {
	return func(p *LocalProvider) {
		if version >= 1 {
			p.activeVersion = version
		}
	}
}

// LocalProvider derives per-owner keys from a local 32-byte master key file
// for single-host / development deployments (ADR-0007).
type LocalProvider struct {
	mu            sync.RWMutex
	master        SecretKey
	activeVersion uint32
	closed        bool
}

// NewLocalProvider loads a 32-byte master key from path. It refuses to start
// if path is a symlink, not a regular file, not mode 0600, not owned by the
// effective daemon user, not exactly 32 bytes, or all zeros.
func NewLocalProvider(masterKeyPath string, opts ...LocalOption) (*LocalProvider, error) {
	if masterKeyPath == "" {
		return nil, fmt.Errorf("%w: master key path must not be empty", ErrInvalidKeyFile)
	}
	raw, err := readStrictMasterKeyFile(masterKeyPath)
	if err != nil {
		return nil, err
	}
	defer clear(raw)

	if len(raw) != KeySize {
		return nil, fmt.Errorf("%w: master key must be exactly %d bytes (got %d)", ErrInvalidKeyMaterial, KeySize, len(raw))
	}
	if isAllZero(raw) {
		return nil, fmt.Errorf("%w: master key must not be all zeros", ErrInvalidKeyMaterial)
	}

	sk, err := SecretKeyFromBytes(raw)
	if err != nil {
		return nil, err
	}
	lp := &LocalProvider{master: sk, activeVersion: 1}
	for _, opt := range opts {
		if opt != nil {
			opt(lp)
		}
	}
	return lp, nil
}

// SetActiveKeyVersion rotates the default key version served when keyVersion == 0.
func (p *LocalProvider) SetActiveKeyVersion(version uint32) error {
	if version == 0 {
		return fmt.Errorf("%w: active key version must be >= 1", ErrInvalidKeyVersion)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return ErrProviderClosed
	}
	p.activeVersion = version
	return nil
}

// GetOwnerKey derives a 32-byte domain-separated subkey for (ownerID, purpose, keyVersion).
// When keyVersion is 0, the configured active version (default 1) is used.
func (p *LocalProvider) GetOwnerKey(ctx context.Context, ownerID string, purpose Purpose, keyVersion uint32) (DerivedKey, error) {
	if err := ctx.Err(); err != nil {
		return DerivedKey{}, err
	}
	if err := ValidateOwnerID(ownerID); err != nil {
		return DerivedKey{}, err
	}
	if err := ValidatePurpose(purpose); err != nil {
		return DerivedKey{}, err
	}

	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return DerivedKey{}, ErrProviderClosed
	}
	if keyVersion == 0 {
		keyVersion = max(uint32(1), p.activeVersion)
	}
	masterCopy := p.master.CopyBytes()
	p.mu.RUnlock()
	defer clear(masterCopy[:])

	ownerKey, err := DeriveOwnerKey(masterCopy[:], ownerID, keyVersion)
	if err != nil {
		return DerivedKey{}, err
	}
	defer ownerKey.Zeroize()

	subKey, err := DerivePurposeKey(ownerKey.raw[:], ownerID, purpose, keyVersion)
	if err != nil {
		return DerivedKey{}, err
	}

	return DerivedKey{
		Key:        subKey,
		KeyID:      localKeyID(ownerID, keyVersion),
		KeyVersion: keyVersion,
		OwnerID:    ownerID,
		Purpose:    purpose,
	}, nil
}

// Close zeroizes the in-memory master key and prevents further derivations.
func (p *LocalProvider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.master.Zeroize()
	p.closed = true
	return nil
}

// localKeyID produces a deterministic, non-secret fingerprint of the derivation
// parameters (ownerID, keyVersion). It never incorporates master or derived key bytes.
func localKeyID(ownerID string, keyVersion uint32) string {
	var verBuf [4]byte
	binary.BigEndian.PutUint32(verBuf[:], keyVersion)
	sum := sha256.Sum256(encodeLenPrefixed(
		[]byte("strata/v1/local-key-id"),
		[]byte(ownerID),
		verBuf[:],
	))
	return fmt.Sprintf("loc-v%d-%s", keyVersion, hex.EncodeToString(sum[:12]))
}
