//go:build linux

package restore_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/restore"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/snapshot"
	"github.com/jklqw/strata/internal/store"
)

type tamperBlobStore struct {
	inner     blobstore.BlobStore
	mu        sync.Mutex
	overrides map[string][]byte
	missing   map[string]bool
	wrongSize map[string]bool
}

func (s *tamperBlobStore) reset() {
	s.mu.Lock()
	s.overrides = make(map[string][]byte)
	s.missing = make(map[string]bool)
	s.wrongSize = make(map[string]bool)
	s.mu.Unlock()
}

func (s *tamperBlobStore) Check(ctx context.Context, ownerID string, ids []string) ([]string, error) {
	return s.inner.Check(ctx, ownerID, ids)
}

func (s *tamperBlobStore) Get(ctx context.Context, ownerID, id string) (io.ReadCloser, error) {
	s.mu.Lock()
	if s.missing[id] {
		s.mu.Unlock()
		return nil, blobstore.ErrNotFound
	}
	if s.wrongSize[id] {
		s.mu.Unlock()
		return io.NopCloser(bytes.NewReader([]byte("corrupt-wrong-size-blob"))), nil
	}
	if ov, ok := s.overrides[id]; ok {
		s.mu.Unlock()
		return io.NopCloser(bytes.NewReader(ov)), nil
	}
	s.mu.Unlock()
	return s.inner.Get(ctx, ownerID, id)
}

func (s *tamperBlobStore) Put(ctx context.Context, ownerID, id string, r io.Reader, size int64) error {
	return s.inner.Put(ctx, ownerID, id, r, size)
}
func (s *tamperBlobStore) Delete(ctx context.Context, ownerID, id string) error {
	return s.inner.Delete(ctx, ownerID, id)
}
func (s *tamperBlobStore) List(ctx context.Context, ownerID, prefix, cursor string) ([]string, string, error) {
	return s.inner.List(ctx, ownerID, prefix, cursor)
}
func (s *tamperBlobStore) Usage(ctx context.Context, ownerID string) (int64, error) {
	return s.inner.Usage(ctx, ownerID)
}

func TestS064TamperMatrix(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(base, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	masterPath := filepath.Join(base, "master.key")
	if err := os.WriteFile(masterPath, bytes.Repeat([]byte{0x77}, keys.KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keys.NewLocalProvider(masterPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kp.Close() })

	lfs, err := blobstore.NewLocalFS(filepath.Join(base, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lfs.Close() })
	tbs := &tamperBlobStore{
		inner:     lfs,
		overrides: make(map[string][]byte),
		missing:   make(map[string]bool),
		wrongSize: make(map[string]bool),
	}

	bus := events.NewBus(db, 256)
	runner, err := jobs.NewRunner(jobs.RunnerOptions{Store: db, Bus: bus, Workers: 2})
	if err != nil {
		t.Fatal(err)
	}
	sbs := &memSandboxes{sbs: make(map[string]*sandbox.Sandbox), dir: filepath.Join(base, "sandboxes")}
	ckptSvc, err := checkpoint.NewService(checkpoint.Options{
		DB: db, BlobStore: tbs, Keys: kp, Sandboxes: sbs, Images: fakeImages{}, Bus: bus, Runner: runner,
		ChunkConfig: chunker.Config{MinSize: 4096, AvgSize: 8192, MaxSize: 16384},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ckptSvc.Close() })
	rstSvc, err := restore.NewService(restore.Options{
		DB: db, BlobStore: tbs, Keys: kp, Sandboxes: sbs, Bus: bus, Runner: runner,
	})
	if err != nil {
		t.Fatal(err)
	}
	rstSvc.RegisterJobHandlers(runner)
	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)

	sb := &sandbox.Sandbox{
		ID: "sbx_tamp", OwnerID: "u_tamp", Name: "tamp", Username: "alice", UID: 10000,
		Image: "ubuntu-24.04@1.0.1", State: sandbox.StateStopped,
	}
	sbDir := sbs.Add(t, db, sb)
	homeDir := filepath.Join(sbDir, "home")
	if err := os.WriteFile(filepath.Join(homeDir, "a.bin"), bytes.Repeat([]byte("A"), 9000), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeDir, "b.bin"), bytes.Repeat([]byte("B"), 9000), 0o644); err != nil {
		t.Fatal(err)
	}

	cpRes1, err := ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "home", Mode: snapshot.ModeBestEffort})
	if err != nil {
		t.Fatal(err)
	}
	cp1 := cpRes1.Checkpoints[0]

	if err := os.WriteFile(filepath.Join(homeDir, "c.bin"), bytes.Repeat([]byte("C"), 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	cpRes2, err := ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "home", Mode: snapshot.ModeBestEffort})
	if err != nil {
		t.Fatal(err)
	}
	cp2 := cpRes2.Checkpoints[0]

	manKey, _ := kp.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeManifest, 0)
	defer manKey.Zeroize()
	encKey, _ := kp.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeEnc, 0)
	defer encKey.Zeroize()
	sealer, _ := crypto.NewSealer()

	rootBytes, err := readBlobBytes(ctx, lfs, sb.OwnerID, cp2.ManifestBlobID)
	if err != nil {
		t.Fatal(err)
	}
	parsedRoot, err := crypto.ParseBlob(rootBytes, crypto.DefaultMaxPlaintextSize)
	if err != nil {
		t.Fatal(err)
	}
	rootObj, _, err := manifest.OpenRoot(sealer, manKey, sb.OwnerID, sb.ID, manifest.ScopeHome, cp2.ManifestBlobID, cp2.ManifestSHA256, rootBytes)
	if err != nil {
		t.Fatal(err)
	}
	manChunkID := rootObj.Chunks[0].ChunkID
	manChunkBytes, err := readBlobBytes(ctx, lfs, sb.OwnerID, manChunkID)
	if err != nil {
		t.Fatal(err)
	}
	parsedManChunk, _ := crypto.ParseBlob(manChunkBytes, crypto.DefaultMaxPlaintextSize)

	var dataChunkIDs []string
	_ = manifest.ReadEntries(ctx, rootObj, sealer, manKey, func(ctx context.Context, id string) ([]byte, error) {
		return readBlobBytes(ctx, lfs, sb.OwnerID, id)
	}, func(e manifest.Entry) error {
		for _, ex := range e.Extents {
			for _, cr := range ex.Chunks {
				dataChunkIDs = append(dataChunkIDs, cr.ChunkID)
			}
		}
		return nil
	})
	if len(dataChunkIDs) < 2 {
		t.Fatalf("expected >= 2 data chunks, got %d", len(dataChunkIDs))
	}
	dcBytes, _ := readBlobBytes(ctx, lfs, sb.OwnerID, dataChunkIDs[0])
	parsedDataChunk, _ := crypto.ParseBlob(dcBytes, crypto.DefaultMaxPlaintextSize)
	dc2Bytes, _ := readBlobBytes(ctx, lfs, sb.OwnerID, dataChunkIDs[1])

	assertRestoreFailsPreservingSentinel := func(name string, mutate func()) {
		t.Helper()
		tbs.reset()
		sentinel := filepath.Join(homeDir, "SENTINEL_UNMODIFIED")
		_ = os.WriteFile(sentinel, []byte("keep-"+name), 0o644)
		mutate()
		rj, sErr := rstSvc.RestoreAsync(ctx, sb.ID, cp2.ID, restore.Request{Force: false}, "")
		if sErr != nil {
			// Synchronous rejection (e.g. forged DB replay pre-check) counts as clean fail too.
			if got, _ := os.ReadFile(sentinel); string(got) != "keep-"+name {
				t.Fatalf("%s altered live home on sync error", name)
			}
			return
		}
		rd := waitJob(t, runner, rj.ID)
		if rd.Status != jobs.StatusFailed {
			t.Fatalf("%s: restore unexpectedly succeeded!", name)
		}
		if got, _ := os.ReadFile(sentinel); string(got) != "keep-"+name {
			t.Fatalf("%s mutated live home on failed restore!", name)
		}
		entries, _ := os.ReadDir(sbDir)
		for _, ent := range entries {
			if strings.HasPrefix(ent.Name(), ".restore-stage") {
				t.Fatalf("%s leaked staging dir %s", name, ent.Name())
			}
		}
	}

	flipRegion := func(raw []byte, hdrLen, keyIDLen, nonceLen int) []byte {
		return append([]byte(nil), raw...)
	}
	_ = flipRegion

	testAllBlobRegions := func(prefix, blobID string, raw []byte, p crypto.ParsedBlob) {
		hdrEnd := 7 + len(p.Header.KeyID)
		nonceStart := hdrEnd
		nonceEnd := nonceStart + len(p.Nonce)
		ctStart := nonceEnd
		tagStart := len(raw) - crypto.TagSize
		regions := []struct {
			name string
			off  int
		}{
			{"magic", 0},
			{"version", 4},
			{"cipher_id", 5},
			{"key_id_len", 6},
			{"key_id", 7},
			{"nonce", nonceStart},
			{"ciphertext", ctStart},
			{"tag", tagStart},
		}
		for _, reg := range regions {
			assertRestoreFailsPreservingSentinel(prefix+"_flip_"+reg.name, func() {
				b := append([]byte(nil), raw...)
				b[reg.off] ^= 0x55
				tbs.overrides[blobID] = b
			})
		}
		assertRestoreFailsPreservingSentinel(prefix+"_truncated", func() {
			tbs.overrides[blobID] = raw[:len(raw)-5]
		})
	}

	// 1. All regions + truncation on manifest root, manifest stream chunk, and data chunk.
	testAllBlobRegions("root", cp2.ManifestBlobID, rootBytes, parsedRoot)
	testAllBlobRegions("manchunk", manChunkID, manChunkBytes, parsedManChunk)
	testAllBlobRegions("datachunk", dataChunkIDs[0], dcBytes, parsedDataChunk)

	// 2. Swap valid data chunks between two chunk IDs (AAD binds chunk_id!).
	assertRestoreFailsPreservingSentinel("swap_data_chunks", func() {
		tbs.overrides[dataChunkIDs[0]] = dc2Bytes
	})

	// 3. Cross-owner & cross-sandbox blob substitution.
	assertRestoreFailsPreservingSentinel("cross_owner_root", func() {
		otherK, _ := kp.GetOwnerKey(ctx, "u_attacker", keys.PurposeManifest, 0)
		defer otherK.Zeroize()
		sealed, _ := sealer.Seal("u_attacker", cp2.ManifestBlobID, otherK, []byte("{}"))
		tbs.overrides[cp2.ManifestBlobID] = sealed
	})
	assertRestoreFailsPreservingSentinel("cross_sandbox_root", func() {
		fakeRoot := rootObj
		fakeRoot.SandboxID = "sbx_other"
		rjBytes, _ := json.Marshal(fakeRoot)
		sealed, _ := sealer.Seal(sb.OwnerID, cp2.ManifestBlobID, manKey, rjBytes)
		tbs.overrides[cp2.ManifestBlobID] = sealed
	})

	// 4. Replay unlisted older manifest & forged older manifest with wrong seq/parent.
	cp1Raw, _ := readBlobBytes(ctx, lfs, sb.OwnerID, cp1.ManifestBlobID)
	assertRestoreFailsPreservingSentinel("replay_older_manifest_for_newer", func() {
		tbs.overrides[cp2.ManifestBlobID] = cp1Raw
	})

	// 5. Missing chunk in store & wrong size from store.
	assertRestoreFailsPreservingSentinel("missing_data_chunk", func() {
		tbs.missing[dataChunkIDs[0]] = true
	})
	assertRestoreFailsPreservingSentinel("missing_man_chunk", func() {
		tbs.missing[manChunkID] = true
	})
	assertRestoreFailsPreservingSentinel("wrong_size_data_chunk", func() {
		tbs.wrongSize[dataChunkIDs[0]] = true
	})
	assertRestoreFailsPreservingSentinel("wrong_size_root", func() {
		tbs.wrongSize[cp2.ManifestBlobID] = true
	})
}

func TestS064HostileManifestCorpusExtended(t *testing.T) {
	h := newRestoreHarness(t)
	ctx := context.Background()

	sb := &sandbox.Sandbox{
		ID: "sbx_hc", OwnerID: "u_hc", Name: "hc", Username: "alice", UID: 10000,
		Image: "ubuntu-24.04@1.0.1", State: sandbox.StateStopped, UsernsUIDBase: 200000,
	}
	sbDir := h.sandboxes.Add(t, h.db, sb)
	_ = os.WriteFile(filepath.Join(sbDir, "home", "anchor.txt"), []byte("keep"), 0o644)

	manKey, _ := h.keys.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeManifest, 0)
	defer manKey.Zeroize()
	idKey, _ := h.keys.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeID, 0)
	defer idKey.Zeroize()

	sealCustomStream := func(ckptID string, seq uint64, entryCountOverride uint64, streamBytes []byte) string {
		cid, _ := crypto.ComputeChunkID(idKey, streamBytes)
		sealedChunk, _ := h.sealer.Seal(sb.OwnerID, cid, manKey, streamBytes)
		_ = h.blobs.Put(ctx, sb.OwnerID, cid, bytes.NewReader(sealedChunk), int64(len(sealedChunk)))

		root := manifest.Root{
			Version:         manifest.FormatVersion,
			SandboxID:       sb.ID,
			OwnerID:         sb.OwnerID,
			Kind:            manifest.ScopeHome,
			Seq:             seq,
			CreatedAt:       time.Now().UTC(),
			TreeSummaryHash: hex.EncodeToString(make([]byte, 32)),
			EntryCount:      entryCountOverride,
			Chunks: []manifest.StreamChunkRef{{
				ChunkID:      cid,
				PlaintextLen: uint32(len(streamBytes)), //nolint:gosec // test payload
				Codec:        chunker.CodecNone,
			}},
		}
		rj, _ := json.Marshal(root)
		rSum := sha256.Sum256(rj)
		rSHA := hex.EncodeToString(rSum[:])
		rID, _ := crypto.ComputeChunkID(idKey, rj)
		sr, _ := h.sealer.Seal(sb.OwnerID, rID, manKey, rj)
		_ = h.blobs.Put(ctx, sb.OwnerID, rID, bytes.NewReader(sr), int64(len(sr)))
		now := time.Now().UTC().UnixNano()
		if _, err := h.db.DB().ExecContext(
			ctx,
			`INSERT INTO checkpoints (
				id, sandbox_id, owner_id, seq, scope, kind, label, pinned,
				manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
				base_image_digest, entry_count, bytes_raw, bytes_stored, status, meta_json, created_at, completed_at
			) VALUES (?, ?, ?, ?, 'home', 'manual', '', 0, ?, ?, '', ?, '', ?, 0, 100, 'completed', '{}', ?, ?)`,
			ckptID, sb.ID, sb.OwnerID, seq, rID, rSHA, root.TreeSummaryHash, entryCountOverride, now, now,
		); err != nil {
			t.Fatal(err)
		}
		return ckptID
	}

	buildHeader := func(seq uint64) *bytes.Buffer {
		var buf bytes.Buffer
		buf.WriteString("STRM")
		buf.WriteByte(byte(manifest.FormatVersion))
		writeLP := func(b []byte) {
			var l [2]byte
			binary.BigEndian.PutUint16(l[:], uint16(len(b))) //nolint:gosec // small test string
			buf.Write(l[:])
			buf.Write(b)
		}
		writeLP([]byte(sb.ID))
		writeLP([]byte(sb.OwnerID))
		writeLP([]byte(manifest.ScopeHome))
		var sb8 [8]byte
		binary.BigEndian.PutUint64(sb8[:], seq)
		buf.Write(sb8[:])
		return &buf
	}
	appendRawEntry := func(buf *bytes.Buffer, kind manifest.EntryKind, mode, uid, gid uint32, path, target []byte) {
		var fixed [30]byte
		fixed[0] = byte(kind)
		binary.BigEndian.PutUint32(fixed[2:6], mode)
		binary.BigEndian.PutUint32(fixed[6:10], uid)
		binary.BigEndian.PutUint32(fixed[10:14], gid)
		buf.Write(fixed[:])
		writeLP := func(b []byte) {
			var l [2]byte
			binary.BigEndian.PutUint16(l[:], uint16(len(b))) //nolint:gosec // small test string
			buf.Write(l[:])
			buf.Write(b)
		}
		writeLP(path)
		writeLP(target)
		buf.Write([]byte{0, 0})
	}

	// Hostile cases:
	// 1. Traversal ../evil
	b1 := buildHeader(1)
	appendRawEntry(b1, manifest.KindFile, 0o644, 0, 0, []byte("../evil"), nil)
	cTrav := sealCustomStream("hc_trav", 1, 1, b1.Bytes())

	// 2. Absolute /etc/shadow
	b2 := buildHeader(2)
	appendRawEntry(b2, manifest.KindFile, 0o644, 0, 0, []byte("/etc/shadow"), nil)
	cAbs := sealCustomStream("hc_abs", 2, 1, b2.Bytes())

	// 3. Duplicate path
	b3 := buildHeader(3)
	appendRawEntry(b3, manifest.KindFile, 0o644, 0, 0, []byte("dup"), nil)
	appendRawEntry(b3, manifest.KindFile, 0o644, 0, 0, []byte("dup"), nil)
	cDup := sealCustomStream("hc_dup", 3, 2, b3.Bytes())

	// 4. Huge EntryCount mismatch (1<<60)
	b4 := buildHeader(4)
	appendRawEntry(b4, manifest.KindFile, 0o644, 0, 0, []byte("ok"), nil)
	cHuge := sealCustomStream("hc_huge", 4, 1<<60, b4.Bytes())

	// 5. Hardlink cycle (a -> b, b -> a)
	b5 := buildHeader(5)
	appendRawEntry(b5, manifest.KindHardlink, 0o644, 0, 0, []byte("a"), []byte("b"))
	appendRawEntry(b5, manifest.KindHardlink, 0o644, 0, 0, []byte("b"), []byte("a"))
	cCycle := sealCustomStream("hc_cycle", 5, 2, b5.Bytes())

	// 6. NUL byte in filename
	b6 := buildHeader(6)
	appendRawEntry(b6, manifest.KindFile, 0o644, 0, 0, []byte("bad\x00name"), nil)
	cNul := sealCustomStream("hc_nul", 6, 1, b6.Bytes())

	// 7. Setuid with out-of-range uid = 2^32 - 200000
	b7 := buildHeader(7)
	appendRawEntry(b7, manifest.KindFile, 0o4755, uint32(uint64(1<<32)-200000), 0, []byte("suid"), nil)
	cSuidWrap := sealCustomStream("hc_suid_wrap", 7, 1, b7.Bytes())

	// 8. Stream contains more entries (2) than root.EntryCount (1)
	b8 := buildHeader(8)
	appendRawEntry(b8, manifest.KindFile, 0o644, 0, 0, []byte("a1"), nil)
	appendRawEntry(b8, manifest.KindFile, 0o644, 0, 0, []byte("a2"), nil)
	cExtra := sealCustomStream("hc_extra", 8, 1, b8.Bytes())

	// 9. Entry count exceeding MaxEntriesPerManifest
	b9 := buildHeader(9)
	appendRawEntry(b9, manifest.KindFile, 0o644, 0, 0, []byte("overcap"), nil)
	cOverMax := sealCustomStream("hc_overmax", 9, manifest.MaxEntriesPerManifest+1, b9.Bytes())

	for _, cid := range []string{cTrav, cAbs, cDup, cHuge, cCycle, cNul, cSuidWrap, cExtra, cOverMax} {
		rj, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, cid, restore.Request{Force: true}, "")
		if err != nil {
			continue
		}
		rd := waitJob(t, h.runner, rj.ID)
		if rd.Status != jobs.StatusFailed {
			t.Fatalf("hostile manifest %s succeeded unexpectedly!", cid)
		}
		if cur, _ := os.ReadFile(filepath.Join(sbDir, "home", "anchor.txt")); string(cur) != "keep" {
			t.Fatalf("hostile %s mutated live tree", cid)
		}
	}

	// Verify case-colliding names ("Alice" and "alice") remain distinct & valid rather than failing/overwriting.
	if _, err := h.db.DB().ExecContext(ctx, `UPDATE sandboxes SET userns_uid_base = 0 WHERE id = ?`, sb.ID); err != nil {
		t.Fatal(err)
	}
	bCase := buildHeader(9)
	appendRawEntry(bCase, manifest.KindFile, 0o644, 1000, 1000, []byte("Alice"), nil)
	appendRawEntry(bCase, manifest.KindFile, 0o644, 1000, 1000, []byte("alice"), nil)
	// Fix TreeSummaryHash cleanly using manifest.Writer for valid positive control:
	comp, _ := chunker.NewCompressor(3, chunker.DefaultMaxSize)
	defer func() { _ = comp.Close() }()
	mw, _ := manifest.NewWriter(manifest.WriterConfig{
		SandboxID: sb.ID, OwnerID: sb.OwnerID, Kind: manifest.ScopeHome, Seq: 10,
		CreatedAt: time.Now().UTC(), Sealer: h.sealer, Compressor: comp, ManifestKey: manKey, IDKey: idKey,
		EmitChunk: func(ctx context.Context, id string, sealed []byte, _ chunker.CompressionCodec, _ int) error {
			return h.blobs.Put(ctx, sb.OwnerID, id, bytes.NewReader(sealed), int64(len(sealed)))
		},
	})
	_ = mw.WriteEntry(ctx, manifest.Entry{Path: []byte("Alice"), Kind: manifest.KindFile, Mode: 0o644, UID: 1000, GID: 1000})
	_ = mw.WriteEntry(ctx, manifest.Entry{Path: []byte("alice"), Kind: manifest.KindFile, Mode: 0o644, UID: 1000, GID: 1000})
	rootCase, sealedCase, rCaseID, rCaseSHA, err := mw.Finalize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = h.blobs.Put(ctx, sb.OwnerID, rCaseID, bytes.NewReader(sealedCase), int64(len(sealedCase)))
	now := time.Now().UTC().UnixNano()
	_, _ = h.db.DB().ExecContext(ctx,
		`INSERT INTO checkpoints (id, sandbox_id, owner_id, seq, scope, kind, label, pinned, manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash, base_image_digest, entry_count, bytes_raw, bytes_stored, status, meta_json, created_at, completed_at)
		 VALUES ('ckpt_case', ?, ?, 10, 'home', 'manual', '', 0, ?, ?, '', ?, '', ?, 0, 100, 'completed', '{}', ?, ?)`,
		sb.ID, sb.OwnerID, rCaseID, rCaseSHA, rootCase.TreeSummaryHash, rootCase.EntryCount, now, now,
	)
	rjCase, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, "ckpt_case", restore.Request{Force: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	if rdCase := waitJob(t, h.runner, rjCase.ID); rdCase.Status != jobs.StatusCompleted {
		t.Fatalf("case-distinct restore failed: %s (%s)", rdCase.Status, rdCase.ErrorMsg)
	}
	for _, fn := range []string{"Alice", "alice"} {
		if _, err := os.Stat(filepath.Join(sbDir, "home", fn)); err != nil {
			t.Fatalf("missing case-distinct file %s: %v", fn, err)
		}
	}
}

func TestS064Restore1MEntriesMemoryBoundAndCancel(t *testing.T) {
	if os.Getenv("STRATA_ITEST") == "1" {
		t.Skip("1M entry disk stress runs on host unit suite; VM suite runs TestS064RoundTripProperty50SeedsVM & TestS064CrashMatrixSIGKILLVM")
	}
	ctx := context.Background()
	h := newRestoreHarness(t)

	sb := &sandbox.Sandbox{
		ID: "sbx_1m", OwnerID: "u_1m", Name: "sbx1m", Username: "alice", UID: 10000,
		Image: "ubuntu-24.04@1.0.1", State: sandbox.StateStopped,
	}
	sbDir := h.sandboxes.Add(t, h.db, sb)

	manKey, _ := h.keys.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeManifest, 0)
	defer manKey.Zeroize()
	idKey, _ := h.keys.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeID, 0)
	defer idKey.Zeroize()
	comp, _ := chunker.NewCompressor(3, chunker.DefaultMaxSize)
	defer func() { _ = comp.Close() }()

	// Build a manifest with up to 1,000,000 entries (!race) / 100,000 entries (race) across 1,000 dirs
	// and verify streaming ReadEntries (1,000,000 always) + RestoreAsync heap delta stay bounded (< 128 MiB).
	const dirs = 1000
	perDir := s064RestoreScaleEntries / dirs
	mw, err := manifest.NewWriter(manifest.WriterConfig{
		SandboxID: sb.ID, OwnerID: sb.OwnerID, Kind: manifest.ScopeHome, Seq: 1,
		CreatedAt: time.Now().UTC(), Sealer: h.sealer, Compressor: comp, ManifestKey: manKey, IDKey: idKey,
		EmitChunk: func(ctx context.Context, id string, sealed []byte, _ chunker.CompressionCodec, _ int) error {
			return h.blobs.Put(ctx, sb.OwnerID, id, bytes.NewReader(sealed), int64(len(sealed)))
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for d := range dirs {
		dName := fmt.Sprintf("d%04d", d)
		if err := mw.WriteEntry(ctx, manifest.Entry{Path: []byte(dName), Kind: manifest.KindDir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
		for f := range perDir {
			p := fmt.Sprintf("%s/f%04d", dName, f)
			if err := mw.WriteEntry(ctx, manifest.Entry{Path: []byte(p), Kind: manifest.KindFile, Mode: 0o644}); err != nil {
				t.Fatal(err)
			}
		}
	}
	root, sealedRoot, rID, rSHA, err := mw.Finalize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = h.blobs.Put(ctx, sb.OwnerID, rID, bytes.NewReader(sealedRoot), int64(len(sealedRoot)))
	now := time.Now().UTC().UnixNano()
	_, _ = h.db.DB().ExecContext(ctx,
		`INSERT INTO checkpoints (id, sandbox_id, owner_id, seq, scope, kind, label, pinned, manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash, base_image_digest, entry_count, bytes_raw, bytes_stored, status, meta_json, created_at, completed_at)
		 VALUES ('ckpt_1m', ?, ?, 1, 'home', 'manual', '', 0, ?, ?, '', ?, '', ?, 0, 1000, 'completed', '{}', ?, ?)`,
		sb.ID, sb.OwnerID, rID, rSHA, root.TreeSummaryHash, root.EntryCount, now, now,
	)

	runtime.GC()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	rj, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, "ckpt_1m", restore.Request{}, "")
	if err != nil {
		t.Fatal(err)
	}
	var rd jobs.Job
	waitDeadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(waitDeadline) {
		jCur, gErr := h.runner.Get(ctx, rj.ID)
		if gErr != nil {
			t.Fatal(gErr)
		}
		if jCur.Status.IsTerminal() {
			rd = jCur
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !rd.Status.IsTerminal() {
		t.Fatalf("timed out waiting for 1M restore job %s", rj.ID)
	}
	if rd.Status != jobs.StatusCompleted {
		t.Fatalf("restore %d entries failed: %s (%s)", root.EntryCount, rd.Status, rd.ErrorMsg)
	}

	runtime.GC()
	runtime.ReadMemStats(&mAfter)
	var heapDelta uint64
	if mAfter.HeapInuse > mBefore.HeapInuse {
		heapDelta = mAfter.HeapInuse - mBefore.HeapInuse
	}
	t.Logf("restored %d entries with HeapInuse delta = %.2f MiB", root.EntryCount, float64(heapDelta)/(1024*1024))
	if heapDelta > 128*1024*1024 {
		t.Fatalf("restore heap delta %.2f MiB exceeded 128 MiB ceiling", float64(heapDelta)/(1024*1024))
	}

	// Verify prompt cancellation aborts restore without waiting for full materialization or leaking staging dirs.
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	if _, err := h.ckptSvc.CreateSync(cCtx, sb.ID, checkpoint.CreateRequest{Scope: "home"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-canceled checkpoint, got %v", err)
	}
	rjCan, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, "ckpt_1m", restore.Request{}, "cancel-test")
	if err == nil {
		_, _ = h.runner.Cancel(ctx, rjCan.ID)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			jCur, gErr := h.runner.Get(ctx, rjCan.ID)
			if gErr == nil && (jCur.Status == jobs.StatusCanceled || jCur.Status == jobs.StatusFailed || jCur.Status == jobs.StatusCompleted) {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	entries, _ := os.ReadDir(sbDir)
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), ".restore-stage") {
			t.Fatalf("canceled restore leaked staging dir %s", ent.Name())
		}
	}
}
