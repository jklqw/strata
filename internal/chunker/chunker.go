// Package chunker implements race-free content-defined chunking (FastCDC
// with normalized chunking) and bounded zstd compression policy for Strata
// checkpoints (ADR-0005, §10.1).
package chunker

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

const (
	// DefaultMinSize is the default minimum FastCDC chunk size (256 KiB).
	DefaultMinSize = 256 * 1024
	// DefaultAvgSize is the default target average FastCDC chunk size (1 MiB).
	DefaultAvgSize = 1024 * 1024
	// DefaultMaxSize is the default maximum FastCDC chunk size (4 MiB).
	DefaultMaxSize = 4 * 1024 * 1024
	// DefaultNormalization is the default FastCDC normalization level (NC-2).
	DefaultNormalization = 2

	// MinAllowedChunkSize is the smallest configurable MinSize (4 KiB).
	MinAllowedChunkSize = 4096
	// MaxAllowedChunkSize caps MaxSize at the 16 MiB BlobStore ceiling.
	MaxAllowedChunkSize = 16 * 1024 * 1024
)

// ErrInvalidConfig indicates invalid chunker or compression configuration.
var ErrInvalidConfig = errors.New("chunker: invalid configuration")

// gearTable holds 256 fixed pseudo-random 64-bit values derived once at package
// init and never mutated thereafter, guaranteeing race-free concurrent use.
var gearTable [256]uint64

func init() {
	var msg [32]byte
	const prefix = "strata/fastcdc/gear/v1:"
	copy(msg[:], prefix)
	for i := range 256 {
		msg[len(prefix)] = byte(i)
		sum := sha256.Sum256(msg[:len(prefix)+1])
		gearTable[i] = binary.BigEndian.Uint64(sum[:8])
	}
}

// Config configures FastCDC chunk boundaries and normalization.
type Config struct {
	MinSize       int
	AvgSize       int
	MaxSize       int
	Normalization int
}

// DefaultConfig returns Strata's standard 256 KiB / 1 MiB / 4 MiB NC-2 config.
func DefaultConfig() Config {
	return Config{
		MinSize:       DefaultMinSize,
		AvgSize:       DefaultAvgSize,
		MaxSize:       DefaultMaxSize,
		Normalization: DefaultNormalization,
	}
}

// Validate checks chunk size bounds and normalization settings.
func (c Config) Validate() error {
	if c.MinSize < MinAllowedChunkSize {
		return fmt.Errorf("%w: min size %d must be >= %d", ErrInvalidConfig, c.MinSize, MinAllowedChunkSize)
	}
	if c.AvgSize <= c.MinSize {
		return fmt.Errorf("%w: avg size %d must be > min size %d", ErrInvalidConfig, c.AvgSize, c.MinSize)
	}
	if c.MaxSize <= c.AvgSize {
		return fmt.Errorf("%w: max size %d must be > avg size %d", ErrInvalidConfig, c.MaxSize, c.AvgSize)
	}
	if c.MaxSize > MaxAllowedChunkSize {
		return fmt.Errorf("%w: max size %d must be <= %d", ErrInvalidConfig, c.MaxSize, MaxAllowedChunkSize)
	}
	if c.Normalization < 0 || c.Normalization > 3 {
		return fmt.Errorf("%w: normalization %d must be in [0, 3]", ErrInvalidConfig, c.Normalization)
	}
	return nil
}

// Chunker splits byte streams deterministically at content-defined boundaries
// using Gear rolling hashes with FastCDC normalized chunking. A Chunker holds
// only immutable fields and is safe for concurrent use across goroutines.
type Chunker struct {
	cfg        Config
	normalSize int
	maskS      uint64
	maskL      uint64
}

// New validates cfg and returns an immutable, goroutine-safe Chunker.
func New(cfg Config) (*Chunker, error) {
	if cfg.MinSize == 0 && cfg.AvgSize == 0 && cfg.MaxSize == 0 {
		cfg = DefaultConfig()
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	avgBits := bits.Len(uint(cfg.AvgSize)) - 1 //nolint:gosec // AvgSize >= 4096 validated above
	nc := cfg.Normalization
	kS := min(avgBits+nc, 32)
	kL := max(avgBits-nc, 4)

	// Center normalSize near AvgSize - MinSize/2 so normalized cut probabilities
	// keep the empirical mean centered close to AvgSize.
	normalSize := max(cfg.AvgSize-cfg.MinSize/2, cfg.MinSize)
	if normalSize > cfg.MaxSize {
		normalSize = cfg.MaxSize
	}

	return &Chunker{
		cfg:        cfg,
		normalSize: normalSize,
		maskS:      topBitsMask(kS),
		maskL:      topBitsMask(kL),
	}, nil
}

// Config returns a copy of the chunker's validated configuration.
func (c *Chunker) Config() Config { return c.cfg }

// Split reads r until EOF and invokes emit once per chunk. The byte slice passed
// to emit is backed by an internal scratch buffer and is valid only until emit
// returns. Chunk boundaries depend strictly on the byte stream, never on r's
// read buffer sizes.
func (c *Chunker) Split(ctx context.Context, r io.Reader, emit func(chunk []byte) error) error {
	if r == nil {
		return fmt.Errorf("%w: reader must not be nil", ErrInvalidConfig)
	}
	if emit == nil {
		return fmt.Errorf("%w: emit callback must not be nil", ErrInvalidConfig)
	}
	buf := make([]byte, c.cfg.MaxSize)
	return c.SplitWithBuffer(ctx, r, buf, emit)
}

// SplitWithBuffer performs Split using caller-supplied scratch storage of length
// >= Config().MaxSize to eliminate per-stream buffer allocations.
func (c *Chunker) SplitWithBuffer(ctx context.Context, r io.Reader, scratch []byte, emit func(chunk []byte) error) error {
	if r == nil || emit == nil {
		return fmt.Errorf("%w: reader and emit must not be nil", ErrInvalidConfig)
	}
	if len(scratch) < c.cfg.MaxSize {
		return fmt.Errorf("%w: scratch buffer %d < max chunk size %d", ErrInvalidConfig, len(scratch), c.cfg.MaxSize)
	}

	buf := scratch[:c.cfg.MaxSize]
	filled := 0
	eof := false

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		for !eof && filled < c.cfg.MaxSize {
			n, err := r.Read(buf[filled:])
			if n > 0 {
				filled += n
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					eof = true
					break
				}
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
		}

		if filled == 0 {
			return nil
		}

		// Only scan for an internal cut when we either have a full MaxSize window
		// or hit EOF so read size boundaries never alter chunk cuts.
		cut := c.findCut(buf[:filled])
		if err := emit(buf[:cut]); err != nil {
			return err
		}

		if cut < filled {
			copy(buf, buf[cut:filled])
		}
		filled -= cut
	}
}

// SplitAll is a convenience wrapper collecting copied chunks in memory.
func (c *Chunker) SplitAll(ctx context.Context, r io.Reader) ([][]byte, error) {
	var chunks [][]byte
	err := c.Split(ctx, r, func(chunk []byte) error {
		cp := make([]byte, len(chunk))
		copy(cp, chunk)
		chunks = append(chunks, cp)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return chunks, nil
}

func (c *Chunker) findCut(data []byte) int {
	n := len(data)
	if n <= c.cfg.MinSize {
		return n
	}

	var fp uint64
	// Advance rolling hash across [0, MinSize) without cutting.
	i := 0
	for ; i < c.cfg.MinSize; i++ {
		fp = (fp << 1) + gearTable[data[i]]
	}

	normalEnd := min(c.normalSize, n)
	maskS := c.maskS
	for ; i < normalEnd; i++ {
		fp = (fp << 1) + gearTable[data[i]]
		if (fp & maskS) == 0 {
			return i + 1
		}
	}

	maskL := c.maskL
	for ; i < n; i++ {
		fp = (fp << 1) + gearTable[data[i]]
		if (fp & maskL) == 0 {
			return i + 1
		}
	}

	return n
}

// topBitsMask places k ones in the most-significant bits [64-k..63] so every
// checked bit depends on at least 64-k+1 bytes of Gear rolling hash history.
func topBitsMask(k int) uint64 {
	if k <= 0 {
		return 0
	}
	if k >= 64 {
		return ^uint64(0)
	}
	return (^uint64(0)) << (64 - k)
}
