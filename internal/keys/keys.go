// Package keys manages per-owner cryptographic key derivation and retrieval
// for Strata checkpoints (ADR-0007, Appendix A.2).
package keys

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/crypto/hkdf"
)

// KeySize is the required length in bytes of all Strata symmetric keys.
const KeySize = 32

// Purpose identifies the domain-separated cryptographic purpose of a derived key.
type Purpose string

const (
	// PurposeEnc derives the chunk AEAD encryption key (k_enc).
	PurposeEnc Purpose = "enc"
	// PurposeID derives the chunk-ID keyed hash/HMAC key (k_id).
	PurposeID Purpose = "id"
	// PurposeManifest derives the manifest AEAD encryption key (k_manifest).
	PurposeManifest Purpose = "manifest"
	// PurposeIndex is reserved for future local index encryption (k_index).
	PurposeIndex Purpose = "index"
)

var (
	// ErrInvalidOwnerID indicates an owner_id failed charset or length validation.
	ErrInvalidOwnerID = errors.New("keys: invalid owner_id")
	// ErrInvalidPurpose indicates an unknown key derivation purpose.
	ErrInvalidPurpose = errors.New("keys: invalid key purpose")
	// ErrInvalidKeyVersion indicates a zero or invalid key version where >= 1 is required.
	ErrInvalidKeyVersion = errors.New("keys: invalid key version")
	// ErrInvalidKeyMaterial indicates malformed, wrong-length, or weak key material.
	ErrInvalidKeyMaterial = errors.New("keys: invalid key material")
	// ErrInvalidKeyFile indicates a local master key file failed permission, type, or ownership checks.
	ErrInvalidKeyFile = errors.New("keys: invalid key file")
	// ErrProviderClosed indicates a KeyProvider was used after Close.
	ErrProviderClosed = errors.New("keys: key provider closed")
	// ErrRemoteKey indicates a failure communicating with or validating a remote key provider.
	ErrRemoteKey = errors.New("keys: remote key derivation failed")
	// ErrKeyNotFound indicates a historical key_id could not be resolved or did not match.
	ErrKeyNotFound = errors.New("keys: key id not found or version mismatch")
)

const redactedString = "[REDACTED]"

// SecretKey wraps 32 bytes of symmetric key material and blocks accidental
// formatting, logging, or JSON/text serialization.
//
// Zeroization note: calling Zeroize overwrites the in-memory 32-byte array
// with zeros. Because Go's garbage collector may relocate stack frames or heap
// objects during execution without wiping old backing memory, Zeroize is
// best-effort rather than a cryptographic hardware guarantee against cold-boot
// or swap inspection.
type SecretKey struct {
	raw [KeySize]byte
}

// SecretKeyFromBytes copies exactly 32 bytes into a SecretKey.
func SecretKeyFromBytes(b []byte) (SecretKey, error) {
	if len(b) != KeySize {
		return SecretKey{}, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidKeyMaterial, KeySize, len(b))
	}
	var k SecretKey
	copy(k.raw[:], b)
	return k, nil
}

// Expose passes a slice view of the secret key bytes to fn. Callers MUST NOT
// retain the slice beyond fn and SHOULD call Zeroize when finished with the key.
func (s *SecretKey) Expose(fn func(key []byte) error) error {
	if s == nil {
		return fmt.Errorf("%w: nil SecretKey", ErrInvalidKeyMaterial)
	}
	return fn(s.raw[:])
}

// CopyBytes returns a copy of the raw 32-byte key. Callers MUST clear the
// returned array (e.g. clear(b[:])) as soon as possible after use.
func (s *SecretKey) CopyBytes() [KeySize]byte {
	if s == nil {
		return [KeySize]byte{}
	}
	return s.raw
}

// Equal compares two SecretKeys in constant time.
func (s SecretKey) Equal(other SecretKey) bool {
	return subtle.ConstantTimeCompare(s.raw[:], other.raw[:]) == 1
}

// Zeroize overwrites the key bytes with zeros as far as Go allows.
func (s *SecretKey) Zeroize() {
	if s == nil {
		return
	}
	clear(s.raw[:])
	runtime.KeepAlive(s)
}

// String implements fmt.Stringer without revealing key material.
func (s SecretKey) String() string { return redactedString }

// GoString implements fmt.GoStringer without revealing key material.
func (s SecretKey) GoString() string { return "keys.SecretKey{" + redactedString + "}" }

// Format implements fmt.Formatter so %v, %+v, %#v, %x, and %q never leak key bytes.
func (s SecretKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, redactedString)
}

// LogValue implements slog.LogValuer without revealing key material.
func (s SecretKey) LogValue() slog.Value { return slog.StringValue(redactedString) }

// MarshalJSON refuses to serialize secret key material into JSON.
func (s SecretKey) MarshalJSON() ([]byte, error) {
	return nil, errors.New("keys: refusing to marshal secret key material")
}

// MarshalText refuses to serialize secret key material into text formats.
func (s SecretKey) MarshalText() ([]byte, error) {
	return nil, errors.New("keys: refusing to marshal secret key material")
}

// DerivedKey holds a domain-separated 32-byte key together with non-secret
// metadata identifying the owner, purpose, key_id, and key_version.
type DerivedKey struct {
	Key        SecretKey `json:"-"`
	KeyID      string    `json:"key_id"`
	KeyVersion uint32    `json:"key_version"`
	OwnerID    string    `json:"owner_id"`
	Purpose    Purpose   `json:"purpose"`
}

// Zeroize wipes the derived key material in memory.
func (d *DerivedKey) Zeroize() {
	if d == nil {
		return
	}
	d.Key.Zeroize()
}

// String implements fmt.Stringer without revealing key material.
func (d DerivedKey) String() string {
	return fmt.Sprintf("DerivedKey{owner_id:%q purpose:%q key_id:%q key_version:%d key:%s}",
		d.OwnerID, d.Purpose, d.KeyID, d.KeyVersion, redactedString)
}

// GoString implements fmt.GoStringer without revealing key material.
func (d DerivedKey) GoString() string {
	return fmt.Sprintf("keys.DerivedKey{OwnerID:%q, Purpose:%q, KeyID:%q, KeyVersion:%d, Key:%s}",
		d.OwnerID, d.Purpose, d.KeyID, d.KeyVersion, redactedString)
}

// Format implements fmt.Formatter so %v, %+v, %#v, %x never leak key material.
func (d DerivedKey) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = io.WriteString(f, d.GoString())
		return
	}
	_, _ = io.WriteString(f, d.String())
}

// LogValue implements slog.LogValuer without revealing key material.
func (d DerivedKey) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("owner_id", d.OwnerID),
		slog.String("purpose", string(d.Purpose)),
		slog.String("key_id", d.KeyID),
		slog.Uint64("key_version", uint64(d.KeyVersion)),
		slog.String("key", redactedString),
	)
}

// KeyProvider retrieves or derives per-owner, domain-separated symmetric keys.
type KeyProvider interface {
	// GetOwnerKey returns a 32-byte key derived for (ownerID, purpose, keyVersion).
	// Passing keyVersion == 0 selects the provider's active/latest key version.
	GetOwnerKey(ctx context.Context, ownerID string, purpose Purpose, keyVersion uint32) (DerivedKey, error)
	// Close releases resources and zeroizes any cached or master key material.
	Close() error
}

// KeyByIDResolver is an optional KeyProvider extension supporting direct lookup by key_id.
type KeyByIDResolver interface {
	ResolveKeyByID(ctx context.Context, ownerID string, purpose Purpose, keyID string) (DerivedKey, error)
}

// ResolveKeyVersionFromID parses an embedded version token (such as "loc-v2-..." or
// "hearth-k-v1") from keyID without exposing key material.
func ResolveKeyVersionFromID(keyID string) (uint32, bool) {
	for i := 0; i < len(keyID); i++ {
		if keyID[i] != 'v' {
			continue
		}
		if i > 0 && keyID[i-1] != '-' && keyID[i-1] != '_' {
			continue
		}
		j := i + 1
		for j < len(keyID) && keyID[j] >= '0' && keyID[j] <= '9' {
			j++
		}
		if j == i+1 {
			continue
		}
		if j < len(keyID) && keyID[j] != '-' && keyID[j] != '_' {
			continue
		}
		v, err := strconv.ParseUint(keyID[i+1:j], 10, 32)
		if err == nil && v >= 1 {
			return uint32(v), true
		}
	}
	return 0, false
}

// ResolveKeyByID resolves a key matching keyID for (ownerID, purpose). It checks the active
// key version first (zero overhead in the normal unrotated path), then resolves older key
// versions via KeyByIDResolver or the version embedded in keyID.
func ResolveKeyByID(ctx context.Context, kp KeyProvider, ownerID string, purpose Purpose, keyID string) (DerivedKey, error) {
	if kp == nil {
		return DerivedKey{}, fmt.Errorf("%w: nil KeyProvider", ErrKeyNotFound)
	}
	if err := ValidateKeyID(keyID); err != nil {
		return DerivedKey{}, err
	}
	active, err := kp.GetOwnerKey(ctx, ownerID, purpose, 0)
	if err != nil {
		return DerivedKey{}, err
	}
	if subtle.ConstantTimeCompare([]byte(active.KeyID), []byte(keyID)) == 1 {
		return active, nil
	}
	active.Zeroize()

	if resolver, ok := kp.(KeyByIDResolver); ok {
		return resolver.ResolveKeyByID(ctx, ownerID, purpose, keyID)
	}
	ver, ok := ResolveKeyVersionFromID(keyID)
	if !ok {
		return DerivedKey{}, fmt.Errorf("%w: %q", ErrKeyNotFound, keyID)
	}
	dk, err := kp.GetOwnerKey(ctx, ownerID, purpose, ver)
	if err != nil {
		return DerivedKey{}, err
	}
	if subtle.ConstantTimeCompare([]byte(dk.KeyID), []byte(keyID)) != 1 {
		gotID := dk.KeyID
		dk.Zeroize()
		return DerivedKey{}, fmt.Errorf("%w: resolved key_id %q does not match %q", ErrKeyNotFound, gotID, keyID)
	}
	return dk, nil
}

// ValidateOwnerID enforces strict charset and length rules for untrusted owner IDs
// so they cannot cause path traversal, control-char injection, or encoding ambiguity.
// Allowed: 1..128 ASCII chars matching ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ without "..".
func ValidateOwnerID(ownerID string) error {
	if len(ownerID) == 0 || len(ownerID) > 128 {
		return fmt.Errorf("%w: length must be 1..128 bytes", ErrInvalidOwnerID)
	}
	if strings.Contains(ownerID, "..") {
		return fmt.Errorf("%w: must not contain '..'", ErrInvalidOwnerID)
	}
	for i := range len(ownerID) {
		c := ownerID[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlphaNum {
				return fmt.Errorf("%w: must start with ASCII alphanumeric", ErrInvalidOwnerID)
			}
			continue
		}
		if !isAlphaNum && c != '.' && c != '_' && c != '-' {
			return fmt.Errorf("%w: disallowed character at offset %d", ErrInvalidOwnerID, i)
		}
	}
	return nil
}

// ValidatePurpose checks that purpose is one of the defined Strata key purposes.
func ValidatePurpose(purpose Purpose) error {
	switch purpose {
	case PurposeEnc, PurposeID, PurposeManifest, PurposeIndex:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidPurpose, purpose)
	}
}

// ValidateKeyID checks that a key_id returned by a provider is non-empty and
// contains only safe printable identifier characters (1..128 bytes).
func ValidateKeyID(keyID string) error {
	if len(keyID) == 0 || len(keyID) > 128 {
		return fmt.Errorf("%w: key_id length must be 1..128", ErrInvalidKeyMaterial)
	}
	if strings.Contains(keyID, "..") {
		return fmt.Errorf("%w: key_id must not contain '..'", ErrInvalidKeyMaterial)
	}
	for i := range len(keyID) {
		c := keyID[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':'
		if !ok {
			return fmt.Errorf("%w: invalid character in key_id at offset %d", ErrInvalidKeyMaterial, i)
		}
	}
	return nil
}

// DeriveOwnerKey derives a 32-byte per-owner key from a 32-byte master key
// using HKDF-SHA256 with unambiguous length-prefixed domain separation.
func DeriveOwnerKey(masterKey []byte, ownerID string, keyVersion uint32) (SecretKey, error) {
	if len(masterKey) != KeySize {
		return SecretKey{}, fmt.Errorf("%w: master key must be %d bytes", ErrInvalidKeyMaterial, KeySize)
	}
	if err := ValidateOwnerID(ownerID); err != nil {
		return SecretKey{}, err
	}
	if keyVersion == 0 {
		return SecretKey{}, fmt.Errorf("%w: keyVersion must be >= 1", ErrInvalidKeyVersion)
	}

	var verBuf [4]byte
	binary.BigEndian.PutUint32(verBuf[:], keyVersion)
	info := encodeLenPrefixed(
		[]byte("strata/v1/owner/"),
		[]byte(ownerID),
		verBuf[:],
	)
	return hkdfSHA256Key(masterKey, nil, info)
}

// DerivePurposeKey derives a 32-byte purpose-specific subkey from a 32-byte
// owner key using HKDF-SHA256 with unambiguous length-prefixed domain separation.
func DerivePurposeKey(ownerKey []byte, ownerID string, purpose Purpose, keyVersion uint32) (SecretKey, error) {
	if len(ownerKey) != KeySize {
		return SecretKey{}, fmt.Errorf("%w: owner key must be %d bytes", ErrInvalidKeyMaterial, KeySize)
	}
	if err := ValidateOwnerID(ownerID); err != nil {
		return SecretKey{}, err
	}
	if err := ValidatePurpose(purpose); err != nil {
		return SecretKey{}, err
	}
	if keyVersion == 0 {
		return SecretKey{}, fmt.Errorf("%w: keyVersion must be >= 1", ErrInvalidKeyVersion)
	}

	var verBuf [4]byte
	binary.BigEndian.PutUint32(verBuf[:], keyVersion)
	info := encodeLenPrefixed(
		[]byte("strata/v1/purpose/"),
		[]byte(purpose),
		[]byte(ownerID),
		verBuf[:],
	)
	return hkdfSHA256Key(ownerKey, nil, info)
}

func hkdfSHA256Key(ikm, salt, info []byte) (SecretKey, error) {
	r := hkdf.New(sha256.New, ikm, salt, info)
	var out SecretKey
	if _, err := io.ReadFull(r, out.raw[:]); err != nil {
		out.Zeroize()
		return SecretKey{}, fmt.Errorf("keys: hkdf-sha256 derive: %w", err)
	}
	return out, nil
}

// encodeLenPrefixed encodes each field with a 4-byte big-endian length prefix so
// adjacent variable-length strings can never collide (e.g. "a"+"bc" vs "ab"+"c").
func encodeLenPrefixed(fields ...[]byte) []byte {
	var dst []byte
	var lenBuf [4]byte
	for _, f := range fields {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(f))) //nolint:gosec // fields are validated <= 128 bytes
		dst = append(dst, lenBuf[:]...)
		dst = append(dst, f...)
	}
	return dst
}

func isAllZero(b []byte) bool {
	var zero [KeySize]byte
	if len(b) != KeySize {
		return false
	}
	return subtle.ConstantTimeCompare(b, zero[:]) == 1
}
