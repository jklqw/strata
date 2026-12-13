package chunker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/klauspost/compress/zstd"
)

// CompressionCodec identifies how a chunk payload is encoded before encryption.
type CompressionCodec uint8

const (
	// CodecNone stores chunk bytes raw without compression.
	CodecNone CompressionCodec = 0
	// CodecZstd compresses chunk bytes with zstd before encryption.
	CodecZstd CompressionCodec = 1

	// DefaultZstdLevel matches config.Default().Checkpoint.ZstdLevel.
	DefaultZstdLevel = 3

	minCompressBytes      = 64
	entropySampleBlock    = 4096
	incompressibleEntropy = 7.90 // bits per byte (random/encrypted ~7.95-8.00)
)

var (
	// ErrUnknownCodec indicates an unrecognized chunk compression codec.
	ErrUnknownCodec = errors.New("chunker: unknown compression codec")
	// ErrDecompressedTooLarge indicates decompressed output exceeded the allowed chunk limit.
	ErrDecompressedTooLarge = errors.New("chunker: decompressed size exceeds maximum chunk limit")
)

// String returns the human-readable codec name.
func (c CompressionCodec) String() string {
	switch c {
	case CodecNone:
		return "none"
	case CodecZstd:
		return "zstd"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(c))
	}
}

// Compressor applies Strata's bounded zstd compression policy (compress BEFORE
// encrypt, skipping incompressible data).
//
// Security note (CRIME/BREACH side channel):
// Compressing before encrypting reveals the approximate compressed size of a
// chunk to an observer of the encrypted BlobStore. This is acceptable in Strata
// because deduplication and BlobStore namespaces are strictly per-owner
// (ADR-0007): no cross-tenant attacker can inject chosen plaintext into another
// owner's chunks alongside secret data. Single-tenant operators who require
// length hiding can disable compression or select raw storage.
type Compressor struct {
	level        int
	maxChunkSize int
	enc          *zstd.Encoder
}

// NewCompressor constructs a goroutine-safe Compressor for zstd level (1..22)
// and maxChunkSize (<= MaxAllowedChunkSize).
func NewCompressor(level, maxChunkSize int) (*Compressor, error) {
	if level == 0 {
		level = DefaultZstdLevel
	}
	if level < 1 || level > 22 {
		return nil, fmt.Errorf("%w: zstd level %d must be in [1, 22]", ErrInvalidConfig, level)
	}
	if maxChunkSize == 0 {
		maxChunkSize = MaxAllowedChunkSize
	}
	if maxChunkSize < MinAllowedChunkSize || maxChunkSize > MaxAllowedChunkSize {
		return nil, fmt.Errorf("%w: max chunk size %d outside [%d, %d]", ErrInvalidConfig, maxChunkSize, MinAllowedChunkSize, MaxAllowedChunkSize)
	}

	enc, err := zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(level)),
		zstd.WithEncoderConcurrency(1),
	)
	if err != nil {
		return nil, fmt.Errorf("chunker: init zstd encoder: %w", err)
	}

	return &Compressor{
		level:        level,
		maxChunkSize: maxChunkSize,
		enc:          enc,
	}, nil
}

// Close releases encoder resources.
func (c *Compressor) Close() error {
	if c == nil || c.enc == nil {
		return nil
	}
	return c.enc.Close()
}

// Compress compresses chunk with zstd when beneficial, returning (raw, CodecNone)
// immediately if a cheap entropy pre-check indicates incompressible data or if
// zstd does not shrink the payload meaningfully. Safe for concurrent use.
func (c *Compressor) Compress(chunk []byte) ([]byte, CompressionCodec, error) {
	if len(chunk) > c.maxChunkSize {
		return nil, CodecNone, fmt.Errorf("%w: chunk %d bytes exceeds max %d", ErrInvalidConfig, len(chunk), c.maxChunkSize)
	}
	if len(chunk) < minCompressBytes || looksIncompressible(chunk) {
		return chunk, CodecNone, nil
	}

	compressed := c.enc.EncodeAll(chunk, make([]byte, 0, len(chunk)/2))
	// Require measurable savings (>= 32 bytes and < 99% of raw size) to justify codec overhead.
	if len(compressed) >= len(chunk)-32 || len(compressed) >= (len(chunk)*99)/100 {
		return chunk, CodecNone, nil
	}
	return compressed, CodecZstd, nil
}

// Decompress decodes payload according to codec while strictly bounding output
// to maxOutputSize bytes to defeat decompression bombs.
func Decompress(codec CompressionCodec, payload []byte, maxOutputSize int) ([]byte, error) {
	if maxOutputSize <= 0 || maxOutputSize > MaxAllowedChunkSize {
		return nil, fmt.Errorf("%w: invalid maxOutputSize %d", ErrInvalidConfig, maxOutputSize)
	}

	switch codec {
	case CodecNone:
		if len(payload) > maxOutputSize {
			return nil, fmt.Errorf("%w: raw payload %d > %d", ErrDecompressedTooLarge, len(payload), maxOutputSize)
		}
		out := make([]byte, len(payload))
		copy(out, payload)
		return out, nil

	case CodecZstd:
		// Bound frame header window strictly to MaxAllowedChunkSize (with Lowmem
		// so small frames do not pre-allocate MaxAllowedChunkSize) and enforce the
		// exact caller maxOutputSize via LimitReader below.
		maxMem := max(uint64(maxOutputSize), 64*1024) //nolint:gosec // maxOutputSize > 0 validated above
		dec, err := zstd.NewReader(bytes.NewReader(payload),
			zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxMemory(maxMem),
			zstd.WithDecoderMaxWindow(MaxAllowedChunkSize),
		)
		if err != nil {
			return nil, fmt.Errorf("chunker: init zstd decoder: %w", err)
		}
		defer dec.Close()

		out, err := io.ReadAll(io.LimitReader(dec, int64(maxOutputSize)+1))
		if err != nil {
			if errors.Is(err, zstd.ErrDecoderSizeExceeded) || errors.Is(err, zstd.ErrWindowSizeExceeded) {
				return nil, fmt.Errorf("%w: %w", ErrDecompressedTooLarge, err)
			}
			return nil, fmt.Errorf("chunker: zstd decode: %w", err)
		}
		if len(out) > maxOutputSize {
			return nil, fmt.Errorf("%w: exceeded %d bytes", ErrDecompressedTooLarge, maxOutputSize)
		}
		return out, nil

	default:
		return nil, fmt.Errorf("%w: %d", ErrUnknownCodec, codec)
	}
}

// looksIncompressible samples up to three 4 KiB windows (start, middle, end)
// and computes Shannon entropy in bits/byte with zero heap allocations.
func looksIncompressible(data []byte) bool {
	var freq [256]uint32
	total := 0

	if len(data) <= entropySampleBlock*3 {
		for _, b := range data {
			freq[b]++
		}
		total = len(data)
	} else {
		offsets := [3]int{
			0,
			(len(data) - entropySampleBlock) / 2,
			len(data) - entropySampleBlock,
		}
		for _, off := range offsets {
			for _, b := range data[off : off+entropySampleBlock] {
				freq[b]++
			}
			total += entropySampleBlock
		}
	}

	if total == 0 {
		return false
	}
	totalF := float64(total)
	var entropy float64
	for _, count := range freq {
		if count == 0 {
			continue
		}
		p := float64(count) / totalF
		entropy -= p * math.Log2(p)
	}
	return entropy > incompressibleEntropy
}
