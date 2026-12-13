package chunker

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func deterministicRandomBytes(seed uint64, size int) []byte {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	buf := make([]byte, size)
	for i := 0; i+8 <= len(buf); i += 8 {
		binary.LittleEndian.PutUint64(buf[i:], rng.Uint64())
	}
	rem := len(buf) % 8
	if rem > 0 {
		v := rng.Uint64()
		for j := range rem {
			buf[len(buf)-rem+j] = byte(v >> (8 * j))
		}
	}
	return buf
}

type maxReadReader struct {
	r   io.Reader
	max int
}

func (m *maxReadReader) Read(p []byte) (int, error) {
	if len(p) > m.max {
		p = p[:m.max]
	}
	return m.r.Read(p)
}

func TestChunkerPropertiesAndDeterminism(t *testing.T) {
	t.Parallel()
	cfg := Config{MinSize: 4096, AvgSize: 16384, MaxSize: 65536, Normalization: 2}
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	sizes := []int{0, 1, 4095, 4096, 4097, 16384, 65535, 65536, 65537, 512 * 1024}
	for _, sz := range sizes {
		input := deterministicRandomBytes(uint64(sz+1), sz)
		chunks, err := c.SplitAll(t.Context(), bytes.NewReader(input))
		if err != nil {
			t.Fatalf("SplitAll(%d): %v", sz, err)
		}
		if sz == 0 {
			if len(chunks) != 0 {
				t.Fatalf("expected 0 chunks for empty input, got %d", len(chunks))
			}
			continue
		}
		var rebuilt bytes.Buffer
		for i, ch := range chunks {
			rebuilt.Write(ch)
			if i < len(chunks)-1 && len(ch) < cfg.MinSize {
				t.Fatalf("non-final chunk %d len %d < MinSize %d", i, len(ch), cfg.MinSize)
			}
			if len(ch) > cfg.MaxSize || len(ch) == 0 {
				t.Fatalf("chunk %d len %d outside [1, %d]", i, len(ch), cfg.MaxSize)
			}
		}
		if !bytes.Equal(rebuilt.Bytes(), input) {
			t.Fatalf("concatenation mismatch for size %d", sz)
		}
	}

	// Boundary determinism across tiny, prime, and large reader sizes.
	sample := deterministicRandomBytes(42, 400*1024)
	refChunks, err := c.SplitAll(t.Context(), bytes.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	for _, readSize := range []int{1, 17, 513, 4096, 32768} {
		gotChunks, err := c.SplitAll(t.Context(), &maxReadReader{r: bytes.NewReader(sample), max: readSize})
		if err != nil {
			t.Fatalf("readSize=%d: %v", readSize, err)
		}
		if len(gotChunks) != len(refChunks) {
			t.Fatalf("readSize=%d chunk count %d != ref %d", readSize, len(gotChunks), len(refChunks))
		}
		for i := range refChunks {
			if !bytes.Equal(gotChunks[i], refChunks[i]) {
				t.Fatalf("readSize=%d chunk %d differed (len %d vs %d)", readSize, i, len(gotChunks[i]), len(refChunks[i]))
			}
		}
	}
}

func TestChunkerDefaultConfigAndEditStability(t *testing.T) {
	t.Parallel()
	c, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	const inputSize = 32 * 1024 * 1024 // 32 MiB
	orig := deterministicRandomBytes(1337, inputSize)

	origDigests := make(map[string]int)
	origCount := 0
	if err := c.Split(t.Context(), bytes.NewReader(orig), func(ch []byte) error {
		sum := sha256.Sum256(ch)
		origDigests[hex.EncodeToString(sum[:])] = len(ch)
		origCount++
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	avg := inputSize / origCount
	if avg < DefaultMinSize || avg > DefaultMaxSize {
		t.Fatalf("unexpected average chunk size %d (count=%d)", avg, origCount)
	}

	// Mutate: insert 128 bytes at 8 MiB and delete 64 bytes at 22 MiB.
	mutated := make([]byte, 0, len(orig)+64)
	mutated = append(mutated, orig[:8*1024*1024]...)
	mutated = append(mutated, deterministicRandomBytes(9999, 128)...)
	mutated = append(mutated, orig[8*1024*1024:22*1024*1024]...)
	mutated = append(mutated, orig[22*1024*1024+64:]...)

	reusedBytes := 0
	reusedChunks := 0
	mutatedChunks := 0
	if err := c.Split(t.Context(), bytes.NewReader(mutated), func(ch []byte) error {
		sum := sha256.Sum256(ch)
		mutatedChunks++
		if origLen, ok := origDigests[hex.EncodeToString(sum[:])]; ok && origLen == len(ch) {
			reusedChunks++
			reusedBytes += len(ch)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	reuseRatio := float64(reusedBytes) / float64(len(mutated))
	t.Logf("32MiB edit stability: orig_chunks=%d avg=%dB mutated_chunks=%d reused_chunks=%d reused_ratio=%.2f%%",
		origCount, avg, mutatedChunks, reusedChunks, reuseRatio*100)
	if reuseRatio < 0.75 {
		t.Fatalf("expected >= 75%% chunk byte reuse after small insert+delete, got %.2f%%", reuseRatio*100)
	}
}

func TestCompressionPolicyAndBombProtection(t *testing.T) {
	t.Parallel()
	comp, err := NewCompressor(DefaultZstdLevel, DefaultMaxSize)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = comp.Close() }()

	// Compressible payload uses zstd and round-trips cleanly.
	compressible := bytes.Repeat([]byte(`{"event":"sandbox.exec","status":"ok","user":"alice"}`+"\n"), 1024)
	out, codec, err := comp.Compress(compressible)
	if err != nil {
		t.Fatal(err)
	}
	if codec != CodecZstd || len(out) >= len(compressible)/2 {
		t.Fatalf("expected strong zstd compression, got codec=%s len=%d/%d", codec, len(out), len(compressible))
	}
	roundTrip, err := Decompress(codec, out, DefaultMaxSize)
	if err != nil || !bytes.Equal(roundTrip, compressible) {
		t.Fatalf("roundTrip failed: err=%v eq=%v", err, bytes.Equal(roundTrip, compressible))
	}

	// Random incompressible payload skipped by cheap pre-check -> CodecNone.
	randomData := deterministicRandomBytes(777, 256*1024)
	outRand, codecRand, err := comp.Compress(randomData)
	if err != nil {
		t.Fatal(err)
	}
	if codecRand != CodecNone || !bytes.Equal(outRand, randomData) {
		t.Fatalf("expected CodecNone for random incompressible data, got %s", codecRand)
	}

	// Tiny payload -> CodecNone.
	tiny := []byte("tiny")
	outTiny, codecTiny, err := comp.Compress(tiny)
	if err != nil || codecTiny != CodecNone || !bytes.Equal(outTiny, tiny) {
		t.Fatalf("expected CodecNone for tiny data, got %s err=%v", codecTiny, err)
	}

	// Decompression bomb (known frame size): 8 MiB zeros compressed to tiny zstd frame, refused under 1 MiB cap.
	bombPlain := make([]byte, 8*1024*1024)
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	bombZstd := enc.EncodeAll(bombPlain, nil)
	_ = enc.Close()
	if _, err := Decompress(CodecZstd, bombZstd, 1024*1024); !errors.Is(err, ErrDecompressedTooLarge) {
		t.Fatalf("expected ErrDecompressedTooLarge for decompression bomb, got %v", err)
	}

	// Decompression bomb (streaming frame with small window without header ContentSize): refused by LimitReader under 1 MiB cap.
	var streamBomb bytes.Buffer
	senc, err := zstd.NewWriter(&streamBomb, zstd.WithWindowSize(64*1024))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := senc.Write(bombPlain); err != nil {
		t.Fatal(err)
	}
	_ = senc.Close()
	if _, err := Decompress(CodecZstd, streamBomb.Bytes(), 1024*1024); !errors.Is(err, ErrDecompressedTooLarge) {
		t.Fatalf("expected ErrDecompressedTooLarge for streaming bomb, got %v", err)
	}
}

func TestChunkerAndCompressorConcurrencyRace(t *testing.T) {
	t.Parallel()
	c, err := New(Config{MinSize: 4096, AvgSize: 16384, MaxSize: 65536, Normalization: 2})
	if err != nil {
		t.Fatal(err)
	}
	comp, err := NewCompressor(3, 65536)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = comp.Close() }()

	payload := append(bytes.Repeat([]byte("strata-log-line\n"), 8192), deterministicRandomBytes(55, 128*1024)...)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var rebuilt bytes.Buffer
			if err := c.Split(t.Context(), bytes.NewReader(payload), func(ch []byte) error {
				enc, codec, err := comp.Compress(ch)
				if err != nil {
					return err
				}
				dec, err := Decompress(codec, enc, 65536)
				if err != nil {
					return err
				}
				rebuilt.Write(dec)
				return nil
			}); err != nil {
				t.Errorf("concurrent Split/Compress/Decompress: %v", err)
				return
			}
			if !bytes.Equal(rebuilt.Bytes(), payload) {
				t.Errorf("concurrent round-trip mismatch")
			}
		}()
	}
	wg.Wait()
}

func FuzzChunkerAndDecompress(f *testing.F) {
	c, _ := New(Config{MinSize: 4096, AvgSize: 8192, MaxSize: 16384, Normalization: 2})
	comp, _ := NewCompressor(1, 16384)
	defer func() { _ = comp.Close() }()

	sample := bytes.Repeat([]byte("abc123"), 2048)
	z, _, _ := comp.Compress(sample)
	f.Add(sample)
	f.Add(z)
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256*1024 {
			data = data[:256*1024]
		}
		var out bytes.Buffer
		if err := c.Split(t.Context(), bytes.NewReader(data), func(ch []byte) error {
			out.Write(ch)
			return nil
		}); err != nil {
			t.Fatalf("Split: %v", err)
		}
		if !bytes.Equal(out.Bytes(), data) {
			t.Fatalf("concatenation mismatch")
		}
		_, _ = Decompress(CodecZstd, data, 16384)
	})
}

func BenchmarkChunkerSplit(b *testing.B) {
	c, err := New(DefaultConfig())
	if err != nil {
		b.Fatal(err)
	}
	data := deterministicRandomBytes(2026, 32*1024*1024)
	scratch := make([]byte, DefaultMaxSize)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		r := bytes.NewReader(data)
		if err := c.SplitWithBuffer(b.Context(), r, scratch, func(_ []byte) error {
			return nil
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompressZstd(b *testing.B) {
	comp, err := NewCompressor(DefaultZstdLevel, DefaultMaxSize)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = comp.Close() }()

	chunk := bytes.Repeat([]byte(`{"ts":"2026-12-13T09:00:00Z","msg":"ubuntu apt install ok","code":200}`+"\n"), 14000) // ~1 MiB
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		if _, _, err := comp.Compress(chunk); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompressIncompressible(b *testing.B) {
	comp, err := NewCompressor(DefaultZstdLevel, DefaultMaxSize)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = comp.Close() }()

	chunk := deterministicRandomBytes(99, 1024*1024)
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		_, codec, err := comp.Compress(chunk)
		if err != nil || codec != CodecNone {
			b.Fatalf("unexpected result: codec=%v err=%v", codec, err)
		}
	}
}
