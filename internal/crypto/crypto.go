// Package crypto implements authenticated encryption and chunk ID hashing for
// Strata checkpoints (ADR-0006, ADR-0007, ADR-0013).
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/jklqw/strata/internal/keys"
)

const (
	// BlobMagic identifies Strata encrypted blob envelopes.
	BlobMagic = "STRB"
	// FormatVersion is the active hardened blob envelope format (ADR-0013).
	FormatVersion uint8 = 2

	// TagSize is the Poly1305 / GCM authentication tag size in bytes.
	TagSize = 16
	// MaxKeyIDLen is the maximum permitted length of key_id in a blob header.
	MaxKeyIDLen = 128

	// DefaultMaxChunkSize is the default FastCDC maximum chunk size (4 MiB).
	DefaultMaxChunkSize = 4 * 1024 * 1024
	// DefaultMaxPlaintextSize is the default plaintext upper bound (16 MiB,
	// matching the maximum configurable chunk/blob budget).
	DefaultMaxPlaintextSize = 16 * 1024 * 1024
	// HardMaxPlaintextSize bounds any configured plaintext limit plus margin so
	// encrypted blobs stay compatible with the 16 MiB BlobStore ceiling + framing.
	HardMaxPlaintextSize = 16*1024*1024 + 64*1024

	// DefaultAESGCMMaxMessages caps random-nonce AES-256-GCM invocations per key
	// at 2^32 per NIST SP 800-38D §8.3 to bound 96-bit nonce collision risk.
	// Note: this counter is process-local in memory; operators selecting
	// aes256gcm across daemon restarts should rotate key_version periodically or
	// use the default xchacha20poly1305 cipher (192-bit nonces).
	DefaultAESGCMMaxMessages uint64 = 1 << 32
)

// CipherID identifies the AEAD algorithm encoded in the blob header.
type CipherID uint8

const (
	// CipherXChaCha20Poly1305 selects XChaCha20-Poly1305 (24-byte random nonce).
	CipherXChaCha20Poly1305 CipherID = 1
	// CipherAES256GCM selects AES-256-GCM (12-byte random nonce).
	CipherAES256GCM CipherID = 2
)

const (
	fixedHeaderLen = 4 + 1 + 1 + 1 // magic(4) + version(1) + cipher_id(1) + key_id_len(1)
	aadDomain      = "strata/v2/blob-aad"
)

var (
	// ErrInvalidBlobFormat indicates a malformed blob header or invalid identifiers.
	ErrInvalidBlobFormat = errors.New("crypto: invalid blob format")
	// ErrUnsupportedVersion indicates a blob envelope version other than FormatVersion.
	ErrUnsupportedVersion = errors.New("crypto: unsupported blob version")
	// ErrUnsupportedCipher indicates an unknown or unsupported cipher_id.
	ErrUnsupportedCipher = errors.New("crypto: unsupported cipher")
	// ErrTruncatedBlob indicates the blob is shorter than required for its header, nonce, and tag.
	ErrTruncatedBlob = errors.New("crypto: truncated blob")
	// ErrBlobTooLarge indicates plaintext or ciphertext exceeds the configured safety limit.
	ErrBlobTooLarge = errors.New("crypto: blob exceeds maximum allowed size")
	// ErrWrongKeyPurpose indicates a DerivedKey was supplied for an incompatible purpose.
	ErrWrongKeyPurpose = errors.New("crypto: incompatible key purpose")
	// ErrAuthFailed indicates AEAD tag verification failed or key_id mismatched.
	ErrAuthFailed = errors.New("crypto: authentication failed")
	// ErrKeyInvocationLimitExceeded indicates the AES-256-GCM per-key message cap was reached.
	ErrKeyInvocationLimitExceeded = errors.New("crypto: aes-256-gcm per-key message limit exceeded")
)

// String returns the canonical configuration name of c.
func (c CipherID) String() string {
	switch c {
	case CipherXChaCha20Poly1305:
		return "xchacha20poly1305"
	case CipherAES256GCM:
		return "aes256gcm"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(c))
	}
}

// NonceSize returns the AEAD nonce length in bytes for c, or 0 if invalid.
func (c CipherID) NonceSize() int {
	switch c {
	case CipherXChaCha20Poly1305:
		return chacha20poly1305.NonceSizeX
	case CipherAES256GCM:
		return 12
	default:
		return 0
	}
}

// ParseCipherName converts a config cipher name into its CipherID.
func ParseCipherName(name string) (CipherID, error) {
	switch name {
	case "xchacha20poly1305":
		return CipherXChaCha20Poly1305, nil
	case "aes256gcm":
		return CipherAES256GCM, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrUnsupportedCipher, name)
	}
}

// Header captures the parsed, validated metadata prefix of a v2 blob envelope.
type Header struct {
	Version  uint8
	CipherID CipherID
	KeyID    string
}

// ParsedBlob references validated slices within an encrypted blob without copying
// or allocating payload buffers.
type ParsedBlob struct {
	Header     Header
	Nonce      []byte
	Ciphertext []byte // includes trailing 16-byte AEAD tag
}

// Sealer seals and opens encrypted chunk and manifest blobs using explicit
// format versioning, length-prefixed header AAD, and AES-GCM invocation caps.
type Sealer struct {
	cipherID          CipherID
	maxPlaintext      int
	aesGCMMaxMessages uint64

	mu        sync.Mutex
	aesCounts map[[32]byte]*atomic.Uint64
}

// Option configures a Sealer.
type Option func(*Sealer) error

// WithCipher sets the CipherID used for Seal operations (default XChaCha20-Poly1305).
func WithCipher(id CipherID) Option {
	return func(s *Sealer) error {
		if id.NonceSize() == 0 {
			return fmt.Errorf("%w: id=%d", ErrUnsupportedCipher, id)
		}
		s.cipherID = id
		return nil
	}
}

// WithCipherName sets the cipher by config string ("xchacha20poly1305" or "aes256gcm").
func WithCipherName(name string) Option {
	return func(s *Sealer) error {
		id, err := ParseCipherName(name)
		if err != nil {
			return err
		}
		s.cipherID = id
		return nil
	}
}

// WithMaxPlaintextSize caps the plaintext length accepted by Seal and Open.
func WithMaxPlaintextSize(n int) Option {
	return func(s *Sealer) error {
		if n <= 0 || n > HardMaxPlaintextSize {
			return fmt.Errorf("%w: max plaintext %d outside [1, %d]", ErrBlobTooLarge, n, HardMaxPlaintextSize)
		}
		s.maxPlaintext = n
		return nil
	}
}

// WithAESGCMMaxMessages overrides the per-key AES-256-GCM invocation cap
// (defaults to 2^32 when 0).
func WithAESGCMMaxMessages(limit uint64) Option {
	return func(s *Sealer) error {
		if limit == 0 {
			limit = DefaultAESGCMMaxMessages
		}
		s.aesGCMMaxMessages = limit
		return nil
	}
}

// NewSealer constructs a Sealer with safe defaults.
func NewSealer(opts ...Option) (*Sealer, error) {
	s := &Sealer{
		cipherID:          CipherXChaCha20Poly1305,
		maxPlaintext:      DefaultMaxPlaintextSize,
		aesGCMMaxMessages: DefaultAESGCMMaxMessages,
		aesCounts:         make(map[[32]byte]*atomic.Uint64),
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(s); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// ValidateChunkID checks that chunkID is safe and non-empty (1..128 ASCII chars,
// matching [A-Za-z0-9._:-] and containing no "..").
func ValidateChunkID(chunkID string) error {
	if len(chunkID) == 0 || len(chunkID) > 128 {
		return fmt.Errorf("%w: chunk_id length must be 1..128", ErrInvalidBlobFormat)
	}
	if strings.Contains(chunkID, "..") {
		return fmt.Errorf("%w: chunk_id must not contain '..'", ErrInvalidBlobFormat)
	}
	for i := range len(chunkID) {
		c := chunkID[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':'
		if !ok {
			return fmt.Errorf("%w: invalid character in chunk_id at offset %d", ErrInvalidBlobFormat, i)
		}
	}
	return nil
}

// BuildAAD constructs the canonical length-prefixed AAD binding owner_id,
// chunk_id, magic, version, cipher_id, and key_id (ADR-0013).
func BuildAAD(ownerID, chunkID string, hdr Header) ([]byte, error) {
	if err := keys.ValidateOwnerID(ownerID); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBlobFormat, err)
	}
	if err := ValidateChunkID(chunkID); err != nil {
		return nil, err
	}
	if hdr.Version != FormatVersion {
		return nil, fmt.Errorf("%w: got %d", ErrUnsupportedVersion, hdr.Version)
	}
	if hdr.CipherID.NonceSize() == 0 {
		return nil, fmt.Errorf("%w: id=%d", ErrUnsupportedCipher, hdr.CipherID)
	}
	if err := keys.ValidateKeyID(hdr.KeyID); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBlobFormat, err)
	}

	verByte := [1]byte{hdr.Version}
	cipherByte := [1]byte{uint8(hdr.CipherID)}
	return encodeLenPrefixed(
		[]byte(aadDomain),
		[]byte(ownerID),
		[]byte(chunkID),
		[]byte(BlobMagic),
		verByte[:],
		cipherByte[:],
		[]byte(hdr.KeyID),
	), nil
}

// ExtractKeyID strictly validates the blob envelope prefix and returns the Header.KeyID
// without allocating payload slices, enabling callers to resolve historical key versions.
func ExtractKeyID(blob []byte) (string, error) {
	parsed, err := ParseBlob(blob, HardMaxPlaintextSize)
	if err != nil {
		return "", err
	}
	return parsed.Header.KeyID, nil
}

// ParseBlob strictly validates a v2 encrypted blob envelope without allocating
// based on unvalidated lengths.
func ParseBlob(blob []byte, maxPlaintext int) (ParsedBlob, error) {
	if maxPlaintext <= 0 || maxPlaintext > HardMaxPlaintextSize {
		return ParsedBlob{}, fmt.Errorf("%w: invalid maxPlaintext %d", ErrBlobTooLarge, maxPlaintext)
	}
	if len(blob) < fixedHeaderLen {
		return ParsedBlob{}, ErrTruncatedBlob
	}
	if string(blob[:4]) != BlobMagic {
		return ParsedBlob{}, fmt.Errorf("%w: bad magic", ErrInvalidBlobFormat)
	}
	version := blob[4]
	if version != FormatVersion {
		return ParsedBlob{}, fmt.Errorf("%w: got %d", ErrUnsupportedVersion, version)
	}
	cipherID := CipherID(blob[5])
	nonceLen := cipherID.NonceSize()
	if nonceLen == 0 {
		return ParsedBlob{}, fmt.Errorf("%w: id=%d", ErrUnsupportedCipher, blob[5])
	}
	keyIDLen := int(blob[6])
	if keyIDLen == 0 || keyIDLen > MaxKeyIDLen {
		return ParsedBlob{}, fmt.Errorf("%w: invalid key_id_len %d", ErrInvalidBlobFormat, keyIDLen)
	}

	hdrEnd := fixedHeaderLen + keyIDLen
	nonceEnd := hdrEnd + nonceLen
	if len(blob) < nonceEnd+TagSize {
		return ParsedBlob{}, ErrTruncatedBlob
	}

	keyID := string(blob[fixedHeaderLen:hdrEnd])
	if err := keys.ValidateKeyID(keyID); err != nil {
		return ParsedBlob{}, fmt.Errorf("%w: %w", ErrInvalidBlobFormat, err)
	}

	ctAndTag := blob[nonceEnd:]
	if len(ctAndTag)-TagSize > maxPlaintext {
		return ParsedBlob{}, fmt.Errorf("%w: ciphertext implies %d plaintext bytes (max %d)", ErrBlobTooLarge, len(ctAndTag)-TagSize, maxPlaintext)
	}

	return ParsedBlob{
		Header: Header{
			Version:  version,
			CipherID: cipherID,
			KeyID:    keyID,
		},
		Nonce:      blob[hdrEnd:nonceEnd],
		Ciphertext: ctAndTag,
	}, nil
}

// Seal encrypts plaintext under key for (ownerID, chunkID) using the Sealer's
// configured cipher and a fresh random nonce from crypto/rand.
func (s *Sealer) Seal(ownerID, chunkID string, key keys.DerivedKey, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, s.cipherID.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("crypto: generate random nonce: %w", err)
	}
	return s.sealWithNonce(ownerID, chunkID, key, plaintext, nonce)
}

func (s *Sealer) sealWithNonce(ownerID, chunkID string, key keys.DerivedKey, plaintext, nonce []byte) ([]byte, error) {
	if err := validateEncryptionKeyPurpose(key.Purpose); err != nil {
		return nil, err
	}
	if len(plaintext) > s.maxPlaintext {
		return nil, fmt.Errorf("%w: plaintext %d bytes exceeds max %d", ErrBlobTooLarge, len(plaintext), s.maxPlaintext)
	}
	if len(nonce) != s.cipherID.NonceSize() {
		return nil, fmt.Errorf("%w: invalid nonce length %d", ErrInvalidBlobFormat, len(nonce))
	}

	hdr := Header{
		Version:  FormatVersion,
		CipherID: s.cipherID,
		KeyID:    key.KeyID,
	}
	aad, err := BuildAAD(ownerID, chunkID, hdr)
	if err != nil {
		return nil, err
	}

	if s.cipherID == CipherAES256GCM {
		if err := s.reserveAESGCMInvocation(&key); err != nil {
			return nil, err
		}
	}

	var aead cipher.AEAD
	if err := key.Key.Expose(func(raw []byte) error {
		var aeadErr error
		aead, aeadErr = newAEAD(s.cipherID, raw)
		return aeadErr
	}); err != nil {
		return nil, err
	}

	hdrLen := fixedHeaderLen + len(hdr.KeyID)
	out := make([]byte, hdrLen+len(nonce), hdrLen+len(nonce)+len(plaintext)+TagSize)
	copy(out[:4], BlobMagic)
	out[4] = hdr.Version
	out[5] = uint8(hdr.CipherID)
	out[6] = uint8(len(hdr.KeyID)) //nolint:gosec // ValidateKeyID caps length at 128
	copy(out[fixedHeaderLen:hdrLen], hdr.KeyID)
	copy(out[hdrLen:], nonce)

	return aead.Seal(out, nonce, plaintext, aad), nil
}

// Open validates the blob envelope, selects the cipher strictly from the header's
// cipher_id, verifies AAD and tag, and returns the decrypted plaintext.
func (s *Sealer) Open(ownerID, chunkID string, key keys.DerivedKey, blob []byte) ([]byte, error) {
	if err := validateEncryptionKeyPurpose(key.Purpose); err != nil {
		return nil, err
	}
	if err := keys.ValidateOwnerID(ownerID); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBlobFormat, err)
	}
	if err := ValidateChunkID(chunkID); err != nil {
		return nil, err
	}

	parsed, err := ParseBlob(blob, s.maxPlaintext)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(parsed.Header.KeyID), []byte(key.KeyID)) != 1 {
		return nil, ErrAuthFailed
	}

	aad, err := BuildAAD(ownerID, chunkID, parsed.Header)
	if err != nil {
		return nil, err
	}

	var aead cipher.AEAD
	if err := key.Key.Expose(func(raw []byte) error {
		var aeadErr error
		aead, aeadErr = newAEAD(parsed.Header.CipherID, raw)
		return aeadErr
	}); err != nil {
		return nil, err
	}

	plaintext, err := aead.Open(nil, parsed.Nonce, parsed.Ciphertext, aad)
	if err != nil {
		return nil, ErrAuthFailed
	}
	return plaintext, nil
}

// ComputeChunkID computes the per-owner keyed chunk identifier:
// hex(HMAC-SHA256(k_id, plaintext)). It refuses keys whose purpose is not PurposeID.
func ComputeChunkID(idKey keys.DerivedKey, plaintext []byte) (string, error) {
	if idKey.Purpose != keys.PurposeID {
		return "", fmt.Errorf("%w: chunk ID requires %q key, got %q", ErrWrongKeyPurpose, keys.PurposeID, idKey.Purpose)
	}
	var sum [sha256.Size]byte
	if err := idKey.Key.Expose(func(raw []byte) error {
		mac := hmac.New(sha256.New, raw)
		mac.Write(plaintext)
		copy(sum[:], mac.Sum(nil))
		return nil
	}); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum[:]), nil
}

func (s *Sealer) reserveAESGCMInvocation(key *keys.DerivedKey) error {
	var fp [32]byte
	if err := key.Key.Expose(func(raw []byte) error {
		h := sha256.New()
		h.Write([]byte("strata/v2/aes-gcm-counter"))
		h.Write([]byte{0})
		h.Write([]byte(key.KeyID))
		h.Write([]byte{0})
		h.Write(raw)
		copy(fp[:], h.Sum(nil))
		return nil
	}); err != nil {
		return err
	}

	s.mu.Lock()
	ctr, ok := s.aesCounts[fp]
	if !ok {
		ctr = &atomic.Uint64{}
		s.aesCounts[fp] = ctr
	}
	s.mu.Unlock()

	for {
		cur := ctr.Load()
		if cur >= s.aesGCMMaxMessages {
			return fmt.Errorf("%w: limit %d reached for key_id %q", ErrKeyInvocationLimitExceeded, s.aesGCMMaxMessages, key.KeyID)
		}
		if ctr.CompareAndSwap(cur, cur+1) {
			return nil
		}
	}
}

func validateEncryptionKeyPurpose(p keys.Purpose) error {
	if p == keys.PurposeEnc || p == keys.PurposeManifest {
		return nil
	}
	return fmt.Errorf("%w: AEAD requires %q or %q key, got %q", ErrWrongKeyPurpose, keys.PurposeEnc, keys.PurposeManifest, p)
}

func newAEAD(cipherID CipherID, rawKey []byte) (cipher.AEAD, error) {
	if len(rawKey) != keys.KeySize {
		return nil, fmt.Errorf("%w: expected %d-byte key", keys.ErrInvalidKeyMaterial, keys.KeySize)
	}
	switch cipherID {
	case CipherXChaCha20Poly1305:
		return chacha20poly1305.NewX(rawKey)
	case CipherAES256GCM:
		block, err := aes.NewCipher(rawKey)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	default:
		return nil, fmt.Errorf("%w: id=%d", ErrUnsupportedCipher, cipherID)
	}
}

func encodeLenPrefixed(fields ...[]byte) []byte {
	var dst []byte
	var lenBuf [4]byte
	for _, f := range fields {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(f))) //nolint:gosec // fields are bounded by validated ID/header sizes
		dst = append(dst, lenBuf[:]...)
		dst = append(dst, f...)
	}
	return dst
}
