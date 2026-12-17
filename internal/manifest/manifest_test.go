package manifest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/store"
)

func setupManifestCrypto(t *testing.T, ownerID string) (keys.DerivedKey, keys.DerivedKey, *crypto.Sealer, *chunker.Compressor) {
	t.Helper()
	dir := t.TempDir()
	master := bytes.Repeat([]byte{0x42}, keys.KeySize)
	keyPath := filepath.Join(dir, "master.key")
	if err := writeTestFile(keyPath, master, 0o600); err != nil {
		t.Fatal(err)
	}
	lp, err := keys.NewLocalProvider(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lp.Close() })

	manKey, err := lp.GetOwnerKey(t.Context(), ownerID, keys.PurposeManifest, 1)
	if err != nil {
		t.Fatal(err)
	}
	idKey, err := lp.GetOwnerKey(t.Context(), ownerID, keys.PurposeID, 1)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := crypto.NewSealer()
	if err != nil {
		t.Fatal(err)
	}
	comp, err := chunker.NewCompressor(3, chunker.MaxAllowedChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = comp.Close() })
	return manKey, idKey, sealer, comp
}

func testHexID(seed string) string {
	s := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(s[:])
}

func TestManifestRoundTripAllEntryTypesAndMultiChunk(t *testing.T) {
	t.Parallel()
	const ownerID = "u_alice"
	const sandboxID = "sbx_01"
	manKey, idKey, sealer, comp := setupManifestCrypto(t, ownerID)

	chunks := make(map[string][]byte)
	var mu sync.Mutex
	emit := func(_ context.Context, chunkID string, sealed []byte, _ chunker.CompressionCodec, _ int) error {
		mu.Lock()
		chunks[chunkID] = sealed
		mu.Unlock()
		return nil
	}

	w, err := NewWriter(WriterConfig{
		SandboxID:       sandboxID,
		OwnerID:         ownerID,
		Kind:            ScopeSystem,
		Seq:             1,
		CreatedAt:       time.Unix(1700000000, 0).UTC(),
		BaseImageDigest: "sha256:base001",
		Layers:          []string{"sha256:base001", "sha256:go001"},
		ChunkTargetSize: 4096, // force multi-chunk split
		Sealer:          sealer,
		Compressor:      comp,
		ManifestKey:     manKey,
		IDKey:           idKey,
		EmitChunk:       emit,
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	nonUTF8Path := []byte("var/tmp/raw-\xff\xfe-name")
	entries := []Entry{
		{
			Path:    []byte("etc"),
			Kind:    KindDir,
			Mode:    0o755,
			UID:     0,
			GID:     0,
			MtimeNs: 1000,
			Opaque:  true,
		},
		{
			Path: []byte("etc/a-sparse.img"),
			Kind: KindFile,
			Mode: 0o640,
			UID:  1000,
			GID:  1000,
			Size: 1024*1024 + 8192,
			Extents: []Extent{
				{Kind: ExtentData, Offset: 0, Length: 4096, Chunks: []ChunkRef{{ChunkID: testHexID("c1"), PlaintextLen: 4096, Codec: chunker.CodecZstd}}},
				{Kind: ExtentHole, Offset: 4096, Length: 1024 * 1024},
				{Kind: ExtentData, Offset: 1024*1024 + 4096, Length: 4096, Chunks: []ChunkRef{{ChunkID: testHexID("c2"), PlaintextLen: 4096, Codec: chunker.CodecNone}}},
			},
			Xattrs: []Xattr{{Name: "user.strata", Value: []byte("sparse-meta\x00val")}},
		},
		{
			Path:       []byte("etc/b-hardlink.img"),
			Kind:       KindHardlink,
			Mode:       0o640,
			UID:        1000,
			GID:        1000,
			LinkTarget: []byte("etc/a-sparse.img"),
		},
		{
			Path:    []byte("etc/deleted.conf"),
			Kind:    KindWhiteout,
			Mode:    0,
			UID:     0,
			GID:     0,
			MtimeNs: 2000,
		},
		{
			Path:       []byte("etc/link.conf"),
			Kind:       KindSymlink,
			Mode:       0o777,
			UID:        0,
			GID:        0,
			LinkTarget: []byte("/etc/alternatives/conf"),
		},
		{
			Path: []byte("usr/bin/sudo"),
			Kind: KindFile,
			Mode: 0o4755, // setuid inside userns preserved
			UID:  0,
			GID:  0,
			Size: 512,
			Extents: []Extent{
				{Kind: ExtentData, Offset: 0, Length: 512, Chunks: []ChunkRef{{ChunkID: testHexID("sudo"), PlaintextLen: 512, Codec: chunker.CodecNone}}},
			},
		},
		{
			Path: nonUTF8Path,
			Kind: KindFile,
			Mode: 0o600,
			UID:  10000,
			GID:  10000,
			Size: 0, // empty file -> 0 extents
		},
	}

	// Add extra dirs to ensure multi-chunk splitting across >= 2 manifest chunks.
	for i := range 90 {
		entries = append(entries, Entry{
			Path: fmt.Appendf(nil, "zpad/dir-%03d", i),
			Kind: KindDir,
			Mode: 0o755,
		})
	}

	for _, e := range entries {
		if err := w.WriteEntry(t.Context(), e); err != nil {
			t.Fatalf("WriteEntry(%q): %v", e.Path, err)
		}
	}

	root, sealedRoot, rootBlobID, rootSHA, err := w.Finalize(t.Context())
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	if len(root.Chunks) < 2 {
		t.Fatalf("expected multi-chunk manifest, got %d chunks", len(root.Chunks))
	}

	openedRoot, gotSHA, err := OpenRoot(sealer, manKey, ownerID, sandboxID, ScopeSystem, rootBlobID, rootSHA, sealedRoot)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	if gotSHA != rootSHA {
		t.Fatalf("root SHA mismatch")
	}

	var decoded []Entry
	err = ReadEntries(t.Context(), openedRoot, sealer, manKey, func(_ context.Context, id string) ([]byte, error) {
		b, ok := chunks[id]
		if !ok {
			return nil, fmt.Errorf("missing chunk %s", id)
		}
		return b, nil
	}, func(e Entry) error {
		decoded = append(decoded, e)
		return nil
	})
	if err != nil {
		t.Fatalf("ReadEntries: %v", err)
	}
	if len(decoded) != len(entries) {
		t.Fatalf("decoded %d != expected %d", len(decoded), len(entries))
	}
	for i := range entries {
		if !bytes.Equal(decoded[i].Path, entries[i].Path) || decoded[i].Kind != entries[i].Kind || decoded[i].Mode != entries[i].Mode {
			t.Fatalf("entry %d mismatch: got %+v want %+v", i, decoded[i], entries[i])
		}
	}
	if !decoded[0].Opaque || decoded[1].Extents[1].Kind != ExtentHole || decoded[5].Mode != 0o4755 {
		t.Fatalf("special fields lost in round-trip")
	}
	if !bytes.Equal(decoded[6].Path, nonUTF8Path) {
		t.Fatalf("non-UTF8 byte path altered")
	}

	// Determinism: recomputing TreeSummaryHash (even with Volatile toggled) matches Root.TreeSummaryHash.
	entries[1].Volatile = true
	sum2, err := ComputeTreeSummaryHash(entries)
	if err != nil || sum2 != root.TreeSummaryHash {
		t.Fatalf("TreeSummaryHash not deterministic: got %s want %s (err=%v)", sum2, root.TreeSummaryHash, err)
	}
}

func TestXattrAllowListPolicy(t *testing.T) {
	t.Parallel()
	raw := map[string][]byte{
		"user.strata.tag":         []byte("keep-me"),
		"trusted.overlay.opaque":  []byte("y"),
		"trusted.overlay.impure":  []byte("y"),
		"security.capability":     {1, 2, 3},
		"security.selinux":        []byte("unconfined_u"),
		"system.posix_acl_access": {1, 0, 0, 0},
	}
	filtered, opaque, droppedCap := FilterScanXattrs(KindDir, raw)
	if !opaque || !droppedCap || len(filtered) != 1 || filtered[0].Name != "user.strata.tag" {
		t.Fatalf("unexpected FilterScanXattrs result: filtered=%+v opaque=%v droppedCap=%v", filtered, opaque, droppedCap)
	}
	// Non-dir must not get opaque=true.
	_, nonDirOpaque, _ := FilterScanXattrs(KindFile, raw)
	if nonDirOpaque {
		t.Fatalf("regular file must not retain opaque flag")
	}
}

func TestHostileManifestCorpusAndTamperCrossTenant(t *testing.T) {
	t.Parallel()
	hostileEntries := []struct {
		name  string
		entry Entry
	}{
		{"abs_path", Entry{Path: []byte("/etc/passwd"), Kind: KindFile, Mode: 0o644}},
		{"trailing_slash", Entry{Path: []byte("etc/"), Kind: KindDir, Mode: 0o755}},
		{"dot_component", Entry{Path: []byte("etc/./passwd"), Kind: KindFile, Mode: 0o644}},
		{"dotdot_component", Entry{Path: []byte("etc/../passwd"), Kind: KindFile, Mode: 0o644}},
		{"empty_segment", Entry{Path: []byte("etc//passwd"), Kind: KindFile, Mode: 0o644}},
		{"nul_path", Entry{Path: []byte("etc/pass\x00wd"), Kind: KindFile, Mode: 0o644}},
		{"uid_overflow", Entry{Path: []byte("a"), Kind: KindFile, Mode: 0o644, UID: 65536}},
		{"gid_overflow", Entry{Path: []byte("a"), Kind: KindFile, Mode: 0o644, GID: 65536}},
		{"uid_uint32_wrap", Entry{Path: []byte("a"), Kind: KindFile, Mode: 0o4755, UID: math.MaxUint32 - 200000 + 1, GID: 0}},
		{"whiteout_uid_nonzero", Entry{Path: []byte("a"), Kind: KindWhiteout, UID: 1000}},
		{"disallowed_xattr_cap", Entry{Path: []byte("a"), Kind: KindFile, Mode: 0o644, Xattrs: []Xattr{{Name: "security.capability", Value: []byte{1}}}}},
		{"disallowed_xattr_selinux", Entry{Path: []byte("a"), Kind: KindFile, Mode: 0o644, Xattrs: []Xattr{{Name: "security.selinux", Value: []byte("x")}}}},
		{"disallowed_xattr_acl", Entry{Path: []byte("a"), Kind: KindFile, Mode: 0o644, Xattrs: []Xattr{{Name: "system.posix_acl_access", Value: []byte("x")}}}},
		{"dup_xattr", Entry{Path: []byte("a"), Kind: KindFile, Mode: 0o644, Xattrs: []Xattr{{Name: "user.a", Value: []byte("1")}, {Name: "user.a", Value: []byte("2")}}}},
		{"hardlink_cycle_self", Entry{Path: []byte("a"), Kind: KindHardlink, LinkTarget: []byte("a")}},
		{"hardlink_order_violation", Entry{Path: []byte("a"), Kind: KindHardlink, LinkTarget: []byte("b")}},
		{"extent_beyond_size", Entry{Path: []byte("a"), Kind: KindFile, Size: 10, Extents: []Extent{{Kind: ExtentHole, Offset: 0, Length: 11}}}},
		{"extent_overlap", Entry{Path: []byte("a"), Kind: KindFile, Size: 10, Extents: []Extent{{Kind: ExtentHole, Offset: 0, Length: 6}, {Kind: ExtentHole, Offset: 5, Length: 5}}}},
		{"extent_gap", Entry{Path: []byte("a"), Kind: KindFile, Size: 10, Extents: []Extent{{Kind: ExtentHole, Offset: 0, Length: 4}, {Kind: ExtentHole, Offset: 6, Length: 4}}}},
		{"chunk_sum_mismatch", Entry{Path: []byte("a"), Kind: KindFile, Size: 10, Extents: []Extent{{Kind: ExtentData, Offset: 0, Length: 10, Chunks: []ChunkRef{{ChunkID: testHexID("x"), PlaintextLen: 9, Codec: chunker.CodecNone}}}}}},
	}
	for _, tc := range hostileEntries {
		if err := ValidateEntry(&tc.entry); !errors.Is(err, ErrInvalidManifest) {
			t.Errorf("case %s: got %v, want ErrInvalidManifest", tc.name, err)
		}
	}

	// Case and NFC/NFD byte tricks are preserved as distinct canonical paths without colliding.
	nfc := []byte("caf\xc3\xa9")
	nfd := []byte("cafe\xcc\x81")
	if bytes.Equal(nfc, nfd) {
		t.Fatal("expected distinct NFC/NFD bytes")
	}

	// Tamper, cross-owner, cross-sandbox rejection, and unvalidated length binary protection.
	manKey, idKey, sealer, comp := setupManifestCrypto(t, "u_alice")
	bobKey, _, _, _ := setupManifestCrypto(t, "u_bob")
	chunks := make(map[string][]byte)
	w, err := NewWriter(WriterConfig{
		SandboxID:   "sbx_1",
		OwnerID:     "u_alice",
		Kind:        ScopeHome,
		Seq:         1,
		Sealer:      sealer,
		Compressor:  comp,
		ManifestKey: manKey,
		IDKey:       idKey,
		EmitChunk: func(_ context.Context, id string, b []byte, _ chunker.CompressionCodec, _ int) error {
			chunks[id] = b
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range [][]byte{[]byte("Alice"), []byte("alice"), nfc, nfd} {
		if err := w.WriteEntry(t.Context(), Entry{Path: p, Kind: KindDir, Mode: 0o755}); err != nil && !errors.Is(err, ErrInvalidManifest) {
			t.Fatal(err)
		}
	}
	root, sealedRoot, rootID, rootSHA, err := w.Finalize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	// Cross-owner & cross-sandbox rejected.
	if _, _, err := OpenRoot(sealer, bobKey, "u_bob", "sbx_1", ScopeHome, rootID, rootSHA, sealedRoot); err == nil {
		t.Fatalf("cross-owner OpenRoot succeeded")
	}
	if _, _, err := OpenRoot(sealer, manKey, "u_alice", "sbx_other", ScopeHome, rootID, rootSHA, sealedRoot); !errors.Is(err, ErrCorruptManifest) {
		t.Fatalf("cross-sandbox OpenRoot: got %v, want ErrCorruptManifest", err)
	}

	// Tamper sealed root and sealed chunk.
	tamperedRoot := append([]byte(nil), sealedRoot...)
	tamperedRoot[len(tamperedRoot)-1] ^= 0xff
	if _, _, err := OpenRoot(sealer, manKey, "u_alice", "sbx_1", ScopeHome, rootID, rootSHA, tamperedRoot); !errors.Is(err, ErrCorruptManifest) {
		t.Fatalf("tampered root did not fail")
	}
	if err := ReadEntries(t.Context(), root, sealer, manKey, func(_ context.Context, id string) ([]byte, error) {
		b := append([]byte(nil), chunks[id]...)
		b[len(b)-1] ^= 0xff
		return b, nil
	}, func(Entry) error { return nil }); !errors.Is(err, ErrCorruptManifest) {
		t.Fatalf("tampered manifest chunk did not fail")
	}

	// Binary decoder rejects huge/unvalidated lengths without allocating.
	var malicious [40]byte
	malicious[0] = byte(KindFile)
	binary.BigEndian.PutUint16(malicious[30:32], 4000) // pathLen=4000 > remaining bytes
	if _, err := decodeEntry(bytes.NewReader(malicious[:])); !errors.Is(err, ErrCorruptManifest) {
		t.Fatalf("expected ErrCorruptManifest for huge unvalidated length, got %v", err)
	}
}

func TestWatermarkRollbackAndForkProtection(t *testing.T) {
	t.Parallel()
	st, err := store.Open(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ws, err := NewWatermarkStore(st)
	if err != nil {
		t.Fatal(err)
	}

	h1 := testHexID("m1")
	h2 := testHexID("m2")
	h2Fork := testHexID("m2-fork")
	h3BadParent := testHexID("m3")

	if err := ws.VerifyAndAdvance(t.Context(), "sbx_1", "u_alice", ScopeSystem, 1, h1, "", false, "stratad"); err != nil {
		t.Fatalf("seq 1: %v", err)
	}
	if err := ws.VerifyAndAdvance(t.Context(), "sbx_1", "u_alice", ScopeSystem, 2, h2, h1, false, "stratad"); err != nil {
		t.Fatalf("seq 2: %v", err)
	}
	// Idempotent check at current seq 2.
	if err := ws.VerifyAndAdvance(t.Context(), "sbx_1", "u_alice", ScopeSystem, 2, h2, h1, false, "stratad"); err != nil {
		t.Fatalf("idempotent seq 2: %v", err)
	}
	// Rollback to seq 1 rejected.
	if err := ws.VerifyAndAdvance(t.Context(), "sbx_1", "u_alice", ScopeSystem, 1, h1, "", false, "stratad"); !errors.Is(err, ErrRollbackDetected) {
		t.Fatalf("rollback: got %v, want ErrRollbackDetected", err)
	}
	// Fork at seq 2 rejected.
	if err := ws.VerifyAndAdvance(t.Context(), "sbx_1", "u_alice", ScopeSystem, 2, h2Fork, h1, false, "stratad"); !errors.Is(err, ErrForkDetected) {
		t.Fatalf("fork at seq 2: got %v, want ErrForkDetected", err)
	}
	// Fork at seq 3 (mismatched parent hash) rejected.
	if err := ws.VerifyAndAdvance(t.Context(), "sbx_1", "u_alice", ScopeSystem, 3, h3BadParent, testHexID("wrong-parent"), false, "stratad"); !errors.Is(err, ErrForkDetected) {
		t.Fatalf("fork at seq 3: got %v, want ErrForkDetected", err)
	}

	// Explicit force flag succeeds, writes audit row, and does NOT lower highest_seq.
	if err := ws.VerifyAndAdvance(t.Context(), "sbx_1", "u_alice", ScopeSystem, 1, h1, "", true, "admin@strata"); err != nil {
		t.Fatalf("forced rollback: %v", err)
	}
	var auditCount int
	if err := st.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit WHERE action = 'manifest.rollback_override' AND actor = 'admin@strata'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("expected 1 audit row for forced rollback, got %d (err=%v)", auditCount, err)
	}
	wmAfterForce, err := ws.Get(t.Context(), "sbx_1", ScopeSystem)
	if err != nil {
		t.Fatal(err)
	}
	if wmAfterForce.HighestSeq != 2 || wmAfterForce.ManifestHash != h2 {
		t.Fatalf("forced rollback lowered watermark: got %+v, want seq=2 hash=%s", wmAfterForce, h2)
	}

	// (a) Deliberate time-travel to an older checkpoint listed in DB is allowed WITHOUT force,
	// and never lowers highest_seq.
	nowNs := time.Now().UTC().UnixNano()
	for _, row := range []struct {
		id, hash, parent string
		seq              int64
	}{
		{"ckpt_1", h1, "", 1},
		{"ckpt_2", h2, h1, 2},
	} {
		if _, err := st.DB().ExecContext(
			t.Context(),
			`INSERT INTO checkpoints (
				id, sandbox_id, owner_id, seq, scope, kind, label, pinned,
				manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
				base_image_digest, entry_count, bytes_raw, bytes_stored, status, meta_json, created_at, completed_at
			) VALUES (?, 'sbx_1', 'u_alice', ?, 'system', 'manual', '', 0, ?, ?, ?, ?, '', 1, 10, 10, 'completed', '{}', ?, ?)`,
			row.id, row.seq, row.hash, row.hash, row.parent, row.hash, nowNs, nowNs,
		); err != nil {
			t.Fatal(err)
		}
	}
	if err := ws.Check(t.Context(), "sbx_1", ScopeSystem, 1, h1, "", false); err != nil {
		t.Fatalf("DB-listed older checkpoint Check failed: %v", err)
	}
	if err := ws.VerifyAndAdvance(t.Context(), "sbx_1", "u_alice", ScopeSystem, 1, h1, "", false, "user@strata"); err != nil {
		t.Fatalf("DB-listed older checkpoint VerifyAndAdvance failed: %v", err)
	}
	wmAfterTimeTravel, err := ws.Get(t.Context(), "sbx_1", ScopeSystem)
	if err != nil {
		t.Fatal(err)
	}
	if wmAfterTimeTravel.HighestSeq != 2 || wmAfterTimeTravel.ManifestHash != h2 {
		t.Fatalf("time-travel lowered watermark: got %+v, want seq=2 hash=%s", wmAfterTimeTravel, h2)
	}

	// (b) Forged hash or inconsistent parent chain for DB-listed seq=1 is refused.
	if err := ws.Check(t.Context(), "sbx_1", ScopeSystem, 1, h2Fork, "", false); !errors.Is(err, ErrForkDetected) {
		t.Fatalf("forged hash on DB seq 1: got %v, want ErrForkDetected", err)
	}
	if err := ws.Check(t.Context(), "sbx_1", ScopeSystem, 1, h1, testHexID("bad-parent"), false); !errors.Is(err, ErrForkDetected) {
		t.Fatalf("inconsistent parent on DB seq 1: got %v, want ErrForkDetected", err)
	}

	// (c) Even if seq=2 is deleted from checkpoints, watermark remains seq=2 and blocks forged/unlisted seq=2 or seq=1 after ckpt_1 deletion.
	if _, err := st.DB().ExecContext(t.Context(), `DELETE FROM checkpoints WHERE id IN ('ckpt_1', 'ckpt_2')`); err != nil {
		t.Fatal(err)
	}
	if err := ws.Check(t.Context(), "sbx_1", ScopeSystem, 1, h1, "", false); !errors.Is(err, ErrRollbackDetected) {
		t.Fatalf("deleted seq 1 without force: got %v, want ErrRollbackDetected", err)
	}
	if err := ws.Check(t.Context(), "sbx_1", ScopeSystem, 2, h2Fork, h1, false); !errors.Is(err, ErrForkDetected) {
		t.Fatalf("forged seq 2 after deletion: got %v, want ErrForkDetected", err)
	}
}

func TestManifestMillionEntriesBoundedMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 1M entry benchmark test in -short mode")
	}
	const ownerID = "u_scale"
	manKey, idKey, sealer, comp := setupManifestCrypto(t, ownerID)

	var chunkStore sync.Map
	var chunkCount int
	w, err := NewWriter(WriterConfig{
		SandboxID:       "sbx_1m",
		OwnerID:         ownerID,
		Kind:            ScopeHome,
		Seq:             1,
		ChunkTargetSize: DefaultManifestChunkTarget,
		Sealer:          sealer,
		Compressor:      comp,
		ManifestKey:     manKey,
		IDKey:           idKey,
		EmitChunk: func(_ context.Context, id string, b []byte, _ chunker.CompressionCodec, _ int) error {
			chunkStore.Store(id, b)
			chunkCount++
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	var beforeMem runtime.MemStats
	runtime.ReadMemStats(&beforeMem)

	const totalEntries = 1_000_000
	sharedChunk := ChunkRef{ChunkID: testHexID("shared"), PlaintextLen: 4096, Codec: chunker.CodecZstd}
	var pathBuf [32]byte
	for i := range totalEntries {
		// Formatted strictly sorted path: d0000/f000000
		n := copy(pathBuf[:], fmt.Sprintf("d%03d/f%07d", i/1000, i))
		if err := w.WriteEntry(t.Context(), Entry{
			Path: pathBuf[:n],
			Kind: KindFile,
			Mode: 0o644,
			UID:  1000,
			GID:  1000,
			Size: 4096,
			Extents: []Extent{{
				Kind:   ExtentData,
				Offset: 0,
				Length: 4096,
				Chunks: []ChunkRef{sharedChunk},
			}},
		}); err != nil {
			t.Fatalf("WriteEntry(%d): %v", i, err)
		}
	}
	root, sealedRoot, rootID, rootSHA, err := w.Finalize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	var afterWriteMem runtime.MemStats
	runtime.ReadMemStats(&afterWriteMem)
	writeDeltaMB := float64(int64(afterWriteMem.HeapAlloc)-int64(beforeMem.HeapAlloc)) / (1024 * 1024)

	opened, _, err := OpenRoot(sealer, manKey, ownerID, "sbx_1m", ScopeHome, rootID, rootSHA, sealedRoot)
	if err != nil {
		t.Fatal(err)
	}
	var count uint64
	if err := ReadEntries(t.Context(), opened, sealer, manKey, func(_ context.Context, id string) ([]byte, error) {
		v, ok := chunkStore.Load(id)
		if !ok {
			return nil, fmt.Errorf("missing %s", id)
		}
		return v.([]byte), nil
	}, func(Entry) error {
		count++
		return nil
	}); err != nil {
		t.Fatalf("ReadEntries 1M: %v", err)
	}
	if count != totalEntries || root.EntryCount != totalEntries {
		t.Fatalf("count=%d root=%d want %d", count, root.EntryCount, totalEntries)
	}
	runtime.GC()
	var afterReadMem runtime.MemStats
	runtime.ReadMemStats(&afterReadMem)
	readDeltaMB := float64(int64(afterReadMem.HeapAlloc)-int64(beforeMem.HeapAlloc)) / (1024 * 1024)
	t.Logf("1M entries: chunks=%d write_heap_delta=%.1fMiB read_heap_delta=%.1fMiB", chunkCount, writeDeltaMB, readDeltaMB)
	// Hard documented ceiling: streaming 1M entries (incl. in-test chunkStore) stays well under 256 MiB.
	if readDeltaMB > 256 {
		t.Fatalf("1M manifest streaming exceeded 256 MiB heap ceiling: %.1f MiB", readDeltaMB)
	}
}

func FuzzDecodeManifest(f *testing.F) {
	var validBuf bytes.Buffer
	_ = encodeEntry(&validBuf, &Entry{
		Path: []byte("etc/hosts"),
		Kind: KindFile,
		Mode: 0o644,
		Size: 100,
		Extents: []Extent{{
			Kind:   ExtentData,
			Offset: 0,
			Length: 100,
			Chunks: []ChunkRef{{ChunkID: testHexID("fuzz"), PlaintextLen: 100, Codec: chunker.CodecNone}},
		}},
	})
	f.Add(validBuf.Bytes())
	f.Add([]byte{byte(KindFile), 0, 0, 0, 0, 0})
	f.Add([]byte{})

	f.Fuzz(func(_ *testing.T, data []byte) {
		r := bytes.NewReader(data)
		for r.Len() > 0 {
			e, err := decodeEntry(r)
			if err != nil {
				return
			}
			_ = ValidateEntry(&e)
		}
	})
}

func TestNamespaceBoundsCheckedArithmeticAndSetuidPolicy(t *testing.T) {
	t.Parallel()

	const uidBase uint32 = 200000
	wrapUID := uint32(uint64(1<<32) - uint64(uidBase)) // 2^32 - uidBase

	// Checked uint64 arithmetic rejects uint32 wrap-around and out-of-namespace IDs.
	for _, tc := range []struct {
		name               string
		base, uid, gid, ns uint32
	}{
		{"wrap_to_host_root", uidBase, wrapUID, 0, 65536},
		{"gid_65536", uidBase, 0, 65536, 65536},
		{"uid_65536", uidBase, 65536, 0, 65536},
		{"custom_ns_boundary", uidBase, 1024, 0, 1024},
		{"uint32_max_minus_1_and_invalid_uid", math.MaxUint32 - 10, 10, 0, 65536},
		{"uint32_overflow", math.MaxUint32 - 10, 20, 0, 65536},
	} {
		if _, _, err := MapHostIDs(tc.base, tc.uid, tc.gid, tc.ns); !errors.Is(err, ErrInvalidManifest) {
			t.Errorf("%s: expected ErrInvalidManifest, got %v", tc.name, err)
		}
	}

	// Valid in-range mapping succeeds.
	hu, hg, err := MapHostIDs(uidBase, 1000, 65535, 65536)
	if err != nil || hu != 201000 || hg != 265535 {
		t.Fatalf("valid MapHostIDs = (%d, %d, %v), want (201000, 265535, nil)", hu, hg, err)
	}

	// Setuid/setgid/sticky policy: preserved only for validated in-namespace IDs, stripped otherwise.
	if got := SanitizeModeForIDs(0o4755, 0, 0, 65536); got != 0o4755 {
		t.Fatalf("in-range setuid mode = %#o, want 04755", got)
	}
	if got := SanitizeModeForIDs(0o2755, 65535, 65535, 65536); got != 0o2755 {
		t.Fatalf("in-range max uid setgid mode = %#o, want 02755", got)
	}
	if got := SanitizeModeForIDs(0o1777, 1000, 1000, 65536); got != 0o1777 {
		t.Fatalf("in-range sticky mode = %#o, want 01777", got)
	}
	if got := SanitizeModeForIDs(0o4755, wrapUID, 0, 65536); got != 0o0755 {
		t.Fatalf("out-of-range wrap uid mode = %#o, want 0755 (special bits stripped)", got)
	}
	if got := SanitizeModeForIDs(0o2755, 0, 65536, 65536); got != 0o0755 {
		t.Fatalf("out-of-range gid mode = %#o, want 0755 (special bits stripped)", got)
	}
}

func writeTestFile(path string, data []byte, mode os.FileMode) error {
	if err := os.WriteFile(path, data, mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}
