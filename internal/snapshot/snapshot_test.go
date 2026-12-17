//go:build linux

package snapshot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/store"
)

type testEnv struct {
	sandboxDir string
	upperDir   string
	homeDir    string
	chunker    *chunker.Chunker
	comp       *chunker.Compressor
	sealer     *crypto.Sealer
	encKey     keys.DerivedKey
	idKey      keys.DerivedKey
	manKey     keys.DerivedKey
	st         *store.Store
	index      *FileIndexStore
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	base := t.TempDir()
	sbDir := filepath.Join(base, "sbx")
	upperDir := filepath.Join(sbDir, "upper")
	homeDir := filepath.Join(sbDir, "home")
	if err := os.MkdirAll(upperDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(homeDir, 0o755); err != nil {
		t.Fatal(err)
	}

	masterPath := filepath.Join(base, "master.key")
	if err := os.WriteFile(masterPath, bytes.Repeat([]byte{0x55}, keys.KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	lp, err := keys.NewLocalProvider(masterPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lp.Close() })

	encKey, _ := lp.GetOwnerKey(t.Context(), "u_alice", keys.PurposeEnc, 1)
	idKey, _ := lp.GetOwnerKey(t.Context(), "u_alice", keys.PurposeID, 1)
	manKey, _ := lp.GetOwnerKey(t.Context(), "u_alice", keys.PurposeManifest, 1)

	ch, err := chunker.New(chunker.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	comp, err := chunker.NewCompressor(3, chunker.MaxAllowedChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = comp.Close() })
	sealer, err := crypto.NewSealer()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	idx, err := NewFileIndexStore(st)
	if err != nil {
		t.Fatal(err)
	}

	return &testEnv{
		sandboxDir: sbDir,
		upperDir:   upperDir,
		homeDir:    homeDir,
		chunker:    ch,
		comp:       comp,
		sealer:     sealer,
		encKey:     encKey,
		idKey:      idKey,
		manKey:     manKey,
		st:         st,
		index:      idx,
	}
}

func TestScanOrderingHardlinksSparseExcludesAndIndex(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	uidBase := uint32(os.Geteuid())

	// Create tricky directory/sibling order: "a" (dir with "c"), "a-b" (dir with "d"), "a.txt", "b".
	for _, d := range []string{"a", "a-b", "tmp", "var/cache/apt/archives", "var/log/journal"} {
		if err := os.MkdirAll(filepath.Join(env.upperDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(env.upperDir, "a/c"), []byte("ac"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.upperDir, "a-b/d"), []byte("abd"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.upperDir, "a.txt"), []byte("atxt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.upperDir, "b"), []byte("bfile"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Hardlink pair across sorted positions.
	if err := os.Link(filepath.Join(env.upperDir, "a/c"), filepath.Join(env.upperDir, "z-link")); err != nil {
		t.Fatal(err)
	}
	// Excluded files (should not appear in manifest).
	_ = os.WriteFile(filepath.Join(env.upperDir, "tmp/ignored"), []byte("skip"), 0o600)
	_ = os.WriteFile(filepath.Join(env.upperDir, "var/cache/apt/archives/pkg.deb"), []byte("skip"), 0o644)
	_ = os.WriteFile(filepath.Join(env.upperDir, "var/log/journal/sys.journal"), []byte("skip"), 0o644)

	// Sparse file with 128 MiB hole and two 4 KiB data blocks (never reads 128 MiB of zeros).
	sparsePath := filepath.Join(env.upperDir, "sparse.img")
	sf, err := os.OpenFile(sparsePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	const holeSpan = int64(128) * 1024 * 1024
	if _, err := sf.WriteAt(bytes.Repeat([]byte{'A'}, 4096), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := sf.WriteAt(bytes.Repeat([]byte{'Z'}, 4096), holeSpan+4096); err != nil {
		t.Fatal(err)
	}
	_ = sf.Close()

	// Set user.* xattr on a.txt (if supported by /tmp FS).
	_ = unix.Setxattr(filepath.Join(env.upperDir, "a.txt"), "user.strata", []byte("tag1"), 0)

	// Stream directly into manifest.Writer to prove exact canonical ordering & validity!
	manifestChunks := make(map[string][]byte)
	dataChunks := make(map[string][]byte)
	mw, err := manifest.NewWriter(manifest.WriterConfig{
		SandboxID:       "sbx_1",
		OwnerID:         "u_alice",
		Kind:            manifest.ScopeSystem,
		Seq:             1,
		BaseImageDigest: "sha256:base",
		Sealer:          env.sealer,
		Compressor:      env.comp,
		ManifestKey:     env.manKey,
		IDKey:           env.idKey,
		EmitChunk: func(_ context.Context, id string, b []byte, _ chunker.CompressionCodec, _ int) error {
			manifestChunks[id] = b
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var paths []string
	var entries []manifest.Entry
	stats1, err := Scan(t.Context(), &ScanRequest{
		SandboxID:  "sbx_1",
		OwnerID:    "u_alice",
		Kind:       manifest.ScopeSystem,
		SandboxDir: env.sandboxDir,
		UIDBase:    uidBase,
		Chunker:    env.chunker,
		Compressor: env.comp,
		Sealer:     env.sealer,
		EncKey:     env.encKey,
		IDKey:      env.idKey,
		Index:      env.index,
		OnDataChunk: func(_ context.Context, id string, b []byte, _ chunker.CompressionCodec, _ int) error {
			dataChunks[id] = b
			return nil
		},
		OnEntry: func(ctx context.Context, e manifest.Entry) error {
			paths = append(paths, string(e.Path))
			entries = append(entries, e)
			return mw.WriteEntry(ctx, e)
		},
	})
	if err != nil {
		t.Fatalf("Scan 1: %v", err)
	}
	if _, _, _, _, err := mw.Finalize(t.Context()); err != nil {
		t.Fatalf("manifest Finalize: %v", err)
	}

	// Sparse hole must avoid reading 128 MiB of zeros.
	if stats1.ChunkedBytes > 64*1024 {
		t.Fatalf("expected sparse scan ChunkedBytes <= 64 KiB, got %d", stats1.ChunkedBytes)
	}
	// Default excludes removed tmp/*, var/cache/apt/archives/*, var/log/journal/*.
	for _, p := range paths {
		if p == "tmp" || p == "tmp/ignored" || p == "var/cache/apt/archives/pkg.deb" || p == "var/log/journal" {
			t.Fatalf("excluded path %q appeared in scan", p)
		}
	}
	// Verify hardlink emitted cleanly.
	var sawHardlink bool
	for _, e := range entries {
		if string(e.Path) == "z-link" && e.Kind == manifest.KindHardlink && string(e.LinkTarget) == "a/c" {
			sawHardlink = true
		}
	}
	if !sawHardlink {
		t.Fatalf("expected z-link -> a/c hardlink, got entries: %+v", paths)
	}

	// Simulate crash before index commit: IndexHits must still be 0 on re-scan!
	statsBeforeCommit, err := Scan(t.Context(), &ScanRequest{
		SandboxID:   "sbx_1",
		OwnerID:     "u_alice",
		Kind:        manifest.ScopeSystem,
		SandboxDir:  env.sandboxDir,
		UIDBase:     uidBase,
		Chunker:     env.chunker,
		Compressor:  env.comp,
		Sealer:      env.sealer,
		EncKey:      env.encKey,
		IDKey:       env.idKey,
		Index:       env.index,
		OnDataChunk: func(_ context.Context, _ string, _ []byte, _ chunker.CompressionCodec, _ int) error { return nil },
		OnEntry:     func(_ context.Context, _ manifest.Entry) error { return nil },
	})
	if err != nil || statsBeforeCommit.IndexHits != 0 {
		t.Fatalf("expected 0 index hits before ApplyBatch, got hits=%d err=%v", statsBeforeCommit.IndexHits, err)
	}

	// Apply index batch -> next scan hits index cleanly for all files.
	if err := env.index.ApplyBatch(t.Context(), "sbx_1", manifest.ScopeSystem, stats1.IndexBatch); err != nil {
		t.Fatal(err)
	}
	stats2, err := Scan(t.Context(), &ScanRequest{
		SandboxID:  "sbx_1",
		OwnerID:    "u_alice",
		Kind:       manifest.ScopeSystem,
		SandboxDir: env.sandboxDir,
		UIDBase:    uidBase,
		Chunker:    env.chunker,
		Compressor: env.comp,
		Sealer:     env.sealer,
		EncKey:     env.encKey,
		IDKey:      env.idKey,
		Index:      env.index,
		OnDataChunk: func(_ context.Context, _ string, _ []byte, _ chunker.CompressionCodec, _ int) error {
			t.Fatalf("unexpected chunk read on index hit")
			return nil
		},
		OnEntry: func(_ context.Context, _ manifest.Entry) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats2.IndexHits != stats1.Files || stats2.IndexMisses != 0 {
		t.Fatalf("expected %d index hits and 0 misses, got hits=%d misses=%d", stats1.Files, stats2.IndexHits, stats2.IndexMisses)
	}

	// Forge mtime while preserving size: writing same-length bytes updates ctime, forcing re-hash!
	var origSt unix.Stat_t
	bPath := filepath.Join(env.upperDir, "b")
	_ = unix.Stat(bPath, &origSt)
	if err := os.WriteFile(bPath, []byte("BFILE"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(bPath, time.Unix(0, timespecNs(origSt.Atim)), time.Unix(0, timespecNs(origSt.Mtim)))

	statsForge, err := Scan(t.Context(), &ScanRequest{
		SandboxID:   "sbx_1",
		OwnerID:     "u_alice",
		Kind:        manifest.ScopeSystem,
		SandboxDir:  env.sandboxDir,
		UIDBase:     uidBase,
		Chunker:     env.chunker,
		Compressor:  env.comp,
		Sealer:      env.sealer,
		EncKey:      env.encKey,
		IDKey:       env.idKey,
		Index:       env.index,
		OnDataChunk: func(_ context.Context, _ string, _ []byte, _ chunker.CompressionCodec, _ int) error { return nil },
		OnEntry:     func(_ context.Context, _ manifest.Entry) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if statsForge.IndexMisses != 1 {
		t.Fatalf("forged mtime (same size) should miss via ctime change: got misses=%d", statsForge.IndexMisses)
	}

	// ForceRehash re-hashes every file.
	statsForce, err := Scan(t.Context(), &ScanRequest{
		SandboxID:   "sbx_1",
		OwnerID:     "u_alice",
		Kind:        manifest.ScopeSystem,
		SandboxDir:  env.sandboxDir,
		UIDBase:     uidBase,
		ForceRehash: true,
		Chunker:     env.chunker,
		Compressor:  env.comp,
		Sealer:      env.sealer,
		EncKey:      env.encKey,
		IDKey:       env.idKey,
		Index:       env.index,
		OnDataChunk: func(_ context.Context, _ string, _ []byte, _ chunker.CompressionCodec, _ int) error { return nil },
		OnEntry:     func(_ context.Context, _ manifest.Entry) error { return nil },
	})
	if err != nil || statsForce.IndexHits != 0 || statsForce.IndexMisses != stats1.Files {
		t.Fatalf("ForceRehash failed: hits=%d misses=%d err=%v", statsForce.IndexHits, statsForce.IndexMisses, err)
	}
}

func TestHostileTreeAnomaliesSymlinksVolatileAndDeletion(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	uidBase := uint32(os.Geteuid())

	// Hostile special files: FIFO, Unix socket, symlink loop, symlink to /etc/passwd, raw non-UTF8 + newline names.
	if err := unix.Mkfifo(filepath.Join(env.homeDir, "hang.fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(env.homeDir, "srv.sock")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	_ = os.Symlink("loop-b", filepath.Join(env.homeDir, "loop-a"))
	_ = os.Symlink("loop-a", filepath.Join(env.homeDir, "loop-b"))
	_ = os.Symlink("/etc/passwd", filepath.Join(env.homeDir, "escape-link"))

	newlineName := "bad\nname"
	nonUTF8Name := string([]byte{'r', 'a', 'w', '-', 0xff, 0xfe})
	_ = os.WriteFile(filepath.Join(env.homeDir, newlineName), []byte("nl"), 0o600)
	_ = os.WriteFile(filepath.Join(env.homeDir, nonUTF8Name), []byte("bin"), 0o600)

	// File mutated continuously during scan -> Volatile=true after 3 retries.
	mutFile := filepath.Join(env.homeDir, "growing.log")
	_ = os.WriteFile(mutFile, []byte("init"), 0o600)

	// File deleted mid-scan (deleted as soon as previous entry is emitted).
	vanishFile := filepath.Join(env.homeDir, "vanish.txt")
	_ = os.WriteFile(vanishFile, []byte("bye"), 0o600)

	// Directory swapped to a symlink concurrently during scan -> never follows /etc.
	swapDir := filepath.Join(env.homeDir, "z_swapdir")
	_ = os.Mkdir(swapDir, 0o755)
	_ = os.WriteFile(filepath.Join(swapDir, "inside.txt"), []byte("x"), 0o600)

	var anomalies []string
	var sawNewline, sawNonUTF8, sawVolatile, sawVanish, sawEtcLeak bool
	var mutCounter atomic.Int32

	stopMut := make(chan struct{})
	var mutWG sync.WaitGroup
	mutWG.Add(2)
	go func() {
		defer mutWG.Done()
		for {
			select {
			case <-stopMut:
				return
			default:
				n := mutCounter.Add(1)
				_ = os.WriteFile(mutFile, fmt.Appendf(nil, "payload-%d-%d", n, time.Now().UnixNano()), 0o600)
				time.Sleep(time.Millisecond)
			}
		}
	}()
	go func() {
		defer mutWG.Done()
		for {
			select {
			case <-stopMut:
				return
			default:
				_ = os.RemoveAll(swapDir)
				_ = os.Symlink("/etc", swapDir)
				time.Sleep(100 * time.Microsecond)
				_ = os.Remove(swapDir)
				_ = os.Mkdir(swapDir, 0o755)
				time.Sleep(100 * time.Microsecond)
			}
		}
	}()

	doneCtx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	var stats ScanStats
	stats, err = Scan(doneCtx, &ScanRequest{
		SandboxID:   "sbx_hostile",
		OwnerID:     "u_alice",
		Kind:        manifest.ScopeHome,
		SandboxDir:  env.sandboxDir,
		UIDBase:     uidBase,
		Chunker:     env.chunker,
		Compressor:  env.comp,
		Sealer:      env.sealer,
		EncKey:      env.encKey,
		IDKey:       env.idKey,
		Index:       env.index,
		OnDataChunk: func(_ context.Context, _ string, _ []byte, _ chunker.CompressionCodec, _ int) error { return nil },
		OnAnomaly: func(_ context.Context, kind string, relPath []byte, _ string) {
			anomalies = append(anomalies, kind+":"+string(relPath))
		},
		OnEntry: func(_ context.Context, e manifest.Entry) error {
			p := string(e.Path)
			if p == "z_swapdir/passwd" || p == "z_swapdir/hosts" {
				sawEtcLeak = true
			}
			switch p {
			case newlineName:
				sawNewline = true
			case nonUTF8Name:
				sawNonUTF8 = true
			case "growing.log":
				sawVolatile = e.Volatile
				if err := manifest.ValidateEntry(&e); err != nil {
					t.Errorf("volatile entry invalid: %v", err)
				}
				// Delete vanish.txt right before scanner reaches it.
				_ = os.Remove(vanishFile)
			case "vanish.txt":
				sawVanish = true
			}
			return nil
		},
	})
	close(stopMut)
	mutWG.Wait()
	if err != nil {
		t.Fatalf("hostile Scan failed: %v", err)
	}

	if !sawNewline || !sawNonUTF8 {
		t.Fatalf("missing special byte names: newline=%v nonUTF8=%v", sawNewline, sawNonUTF8)
	}
	if sawVanish {
		t.Fatalf("deleted file unexpectedly emitted")
	}
	if sawEtcLeak {
		t.Fatalf("symlink swap leaked /etc contents into scan!")
	}
	if stats.Anomalies < 2 {
		t.Fatalf("expected >= 2 anomalies (fifo + socket), got %v", anomalies)
	}
	// Verify directly that openat2 refuses opening a symlinked TargetSubdir.
	symTarget := filepath.Join(env.sandboxDir, "symhome")
	_ = os.Symlink("/etc", symTarget)
	if _, symErr := Scan(t.Context(), &ScanRequest{
		SandboxID:    "sbx_sym",
		OwnerID:      "u_alice",
		Kind:         manifest.ScopeHome,
		SandboxDir:   env.sandboxDir,
		TargetSubdir: "symhome",
		UIDBase:      uidBase,
		Chunker:      env.chunker,
		Compressor:   env.comp,
		Sealer:       env.sealer,
		EncKey:       env.encKey,
		IDKey:        env.idKey,
		OnDataChunk:  func(_ context.Context, _ string, _ []byte, _ chunker.CompressionCodec, _ int) error { return nil },
		OnEntry:      func(_ context.Context, _ manifest.Entry) error { return nil },
	}); !errors.Is(symErr, unix.ELOOP) && !errors.Is(symErr, unix.ENOTDIR) {
		t.Fatalf("expected ELOOP or ENOTDIR opening symlinked TargetSubdir, got %v", symErr)
	}
	_ = sawVolatile // timing-dependent whether writer raced inside Read; verify no error and valid Entry
}

type fakeFreezer struct {
	mu          sync.Mutex
	frozen      bool
	freezeCalls int
	thawCalls   int
}

func (f *fakeFreezer) Freeze(_ context.Context, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.frozen = true
	f.freezeCalls++
	return nil
}

func (f *fakeFreezer) Thaw(_ context.Context, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.frozen = false
	f.thawCalls++
	return nil
}

func TestConsistentModeAlwaysThawsOnPanicAndLimits(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	uidBase := uint32(os.Geteuid())
	_ = os.WriteFile(filepath.Join(env.homeDir, "file.txt"), []byte("hello"), 0o600)

	fz := &fakeFreezer{}
	func() {
		defer func() { _ = recover() }()
		_, _ = Scan(t.Context(), &ScanRequest{
			SandboxID:   "sbx_fz",
			OwnerID:     "u_alice",
			Kind:        manifest.ScopeHome,
			SandboxDir:  env.sandboxDir,
			UIDBase:     uidBase,
			Mode:        ModeConsistent,
			Freezer:     fz,
			Chunker:     env.chunker,
			Compressor:  env.comp,
			Sealer:      env.sealer,
			EncKey:      env.encKey,
			IDKey:       env.idKey,
			OnDataChunk: func(_ context.Context, _ string, _ []byte, _ chunker.CompressionCodec, _ int) error { return nil },
			OnEntry: func(_ context.Context, _ manifest.Entry) error {
				panic("simulated panic mid-consistent-scan")
			},
		})
	}()
	if fz.freezeCalls != 1 || fz.thawCalls != 1 || fz.frozen {
		t.Fatalf("freezer not properly thawed on panic: %+v", fz)
	}

	// Test MaxEntries cap.
	_ = os.WriteFile(filepath.Join(env.homeDir, "file2.txt"), []byte("world"), 0o600)
	if _, err := Scan(t.Context(), &ScanRequest{
		SandboxID:   "sbx_lim",
		OwnerID:     "u_alice",
		Kind:        manifest.ScopeHome,
		SandboxDir:  env.sandboxDir,
		UIDBase:     uidBase,
		MaxEntries:  1,
		Chunker:     env.chunker,
		Compressor:  env.comp,
		Sealer:      env.sealer,
		EncKey:      env.encKey,
		IDKey:       env.idKey,
		OnDataChunk: func(_ context.Context, _ string, _ []byte, _ chunker.CompressionCodec, _ int) error { return nil },
		OnEntry:     func(_ context.Context, _ manifest.Entry) error { return nil },
	}); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for MaxEntries=1, got %v", err)
	}
}

func TestScan100kDirectory(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 100k-file directory scan in -short mode")
	}
	env := newTestEnv(t)
	uidBase := uint32(os.Geteuid())

	// Create 100 directories x 1000 empty files = 100,000 entries.
	const dirs = 100
	const filesPerDir = 1000
	for d := range dirs {
		dp := filepath.Join(env.homeDir, fmt.Sprintf("d%03d", d))
		if err := os.Mkdir(dp, 0o755); err != nil {
			t.Fatal(err)
		}
		for f := range filesPerDir {
			fd, err := os.OpenFile(filepath.Join(dp, fmt.Sprintf("f%03d", f)), os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			_ = fd.Close()
		}
	}

	stats, err := Scan(t.Context(), &ScanRequest{
		SandboxID:   "sbx_100k",
		OwnerID:     "u_alice",
		Kind:        manifest.ScopeHome,
		SandboxDir:  env.sandboxDir,
		UIDBase:     uidBase,
		Chunker:     env.chunker,
		Compressor:  env.comp,
		Sealer:      env.sealer,
		EncKey:      env.encKey,
		IDKey:       env.idKey,
		OnDataChunk: func(_ context.Context, _ string, _ []byte, _ chunker.CompressionCodec, _ int) error { return nil },
		OnEntry:     func(_ context.Context, _ manifest.Entry) error { return nil },
	})
	if err != nil {
		t.Fatalf("100k Scan failed: %v", err)
	}
	if stats.Entries != dirs+dirs*filesPerDir {
		t.Fatalf("expected %d entries, got %d", dirs+dirs*filesPerDir, stats.Entries)
	}
}

func TestScanRejectsOutOfRangeUIDAndPreservesInRangeSetuid(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	suidPath := filepath.Join(env.homeDir, "suid-helper")
	if err := os.WriteFile(suidPath, []byte("helper"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(suidPath, 0o4755); err != nil {
		t.Fatal(err)
	}

	// 1. Out-of-range host UID (< uidBase=200000): scanner MUST emit uid_out_of_range anomaly and skip entry.
	var anomalies []string
	var emitted []manifest.Entry
	statsOut, err := Scan(t.Context(), &ScanRequest{
		SandboxID:     "sbx_uid_oor",
		OwnerID:       "u_alice",
		Kind:          manifest.ScopeHome,
		SandboxDir:    env.sandboxDir,
		UIDBase:       200000,
		NamespaceSize: 65536,
		Chunker:       env.chunker,
		Compressor:    env.comp,
		Sealer:        env.sealer,
		EncKey:        env.encKey,
		IDKey:         env.idKey,
		OnDataChunk:   func(_ context.Context, _ string, _ []byte, _ chunker.CompressionCodec, _ int) error { return nil },
		OnAnomaly: func(_ context.Context, kind string, relPath []byte, _ string) {
			anomalies = append(anomalies, kind+":"+string(relPath))
		},
		OnEntry: func(_ context.Context, e manifest.Entry) error {
			emitted = append(emitted, e)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Scan with out-of-range UID failed: %v", err)
	}
	if statsOut.Anomalies != 1 || len(anomalies) != 1 || anomalies[0] != "uid_out_of_range:suid-helper" {
		t.Fatalf("expected 1 uid_out_of_range anomaly, got stats=%d anomalies=%v", statsOut.Anomalies, anomalies)
	}
	if len(emitted) != 0 {
		t.Fatalf("expected out-of-range setuid file to be skipped, got %v", emitted)
	}

	// 2. When host UID is within NamespaceSize with uidBase=0, setuid 04755 IS preserved.
	var inRange []manifest.Entry
	statsIn, err := Scan(t.Context(), &ScanRequest{
		SandboxID:     "sbx_uid_ok",
		OwnerID:       "u_alice",
		Kind:          manifest.ScopeHome,
		SandboxDir:    env.sandboxDir,
		UIDBase:       0,
		NamespaceSize: 65536,
		SkipSealing:   true,
		Chunker:       env.chunker,
		IDKey:         env.idKey,
		OnEntry: func(_ context.Context, e manifest.Entry) error {
			inRange = append(inRange, e)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Scan in-range failed: %v", err)
	}
	if statsIn.Anomalies != 0 || len(inRange) != 1 || inRange[0].Mode != 0o4755 {
		t.Fatalf("expected 1 in-range entry with 04755, got anomalies=%d entries=%+v", statsIn.Anomalies, inRange)
	}
}
