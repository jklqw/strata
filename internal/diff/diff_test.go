package diff_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/diff"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/pkg/client"
)

func extRef(id string, sz int64) []manifest.Extent {
	return []manifest.Extent{{
		Kind:   manifest.ExtentData,
		Offset: 0,
		Length: sz,
		Chunks: []manifest.ChunkRef{{ChunkID: id, PlaintextLen: uint32(sz)}},
	}}
}

func TestMergeTableCases(t *testing.T) {
	left := []manifest.Entry{
		{Path: []byte("dir-keep/a"), Kind: manifest.KindFile, Mode: 0o644, Size: 5, Extents: extRef("c1", 5)},
		{Path: []byte("dirreplace"), Kind: manifest.KindDir, Mode: 0o755},
		{Path: []byte("dirreplace-sibling"), Kind: manifest.KindFile, Mode: 0o644, Size: 7, Extents: extRef("c3", 7)},
		{Path: []byte("dirreplace/old"), Kind: manifest.KindFile, Mode: 0o644, Size: 20, Extents: extRef("c2", 20)},
		{Path: []byte("hl"), Kind: manifest.KindHardlink, LinkTarget: []byte("dir-keep/a"), Mode: 0o644},
		{Path: []byte("metaonly"), Kind: manifest.KindFile, Mode: 0o644, UID: 1000, Size: 8, Extents: extRef("c4", 8)},
		{Path: []byte("modfile"), Kind: manifest.KindFile, Mode: 0o644, Size: 10, Extents: extRef("c5", 10)},
		{Path: []byte("rename_old"), Kind: manifest.KindFile, Mode: 0o644, Size: 4, Extents: extRef("c6", 4)},
		{Path: []byte("sparse"), Kind: manifest.KindFile, Size: 4096, Extents: []manifest.Extent{{Kind: manifest.ExtentData, Offset: 0, Length: 4096, Chunks: []manifest.ChunkRef{{ChunkID: "sp1", PlaintextLen: 4096}}}}},
		{Path: []byte("typechg"), Kind: manifest.KindFile, Mode: 0o644, Size: 3, Extents: extRef("c7", 3)},
		{Path: []byte("whsame"), Kind: manifest.KindWhiteout, MtimeNs: 10},
	}
	right := []manifest.Entry{
		{Path: []byte("added"), Kind: manifest.KindFile, Mode: 0o644, Size: 12, Extents: extRef("c8", 12)},
		{Path: []byte("dirreplace"), Kind: manifest.KindDir, Mode: 0o755, Opaque: true},
		{Path: []byte("dirreplace/new"), Kind: manifest.KindFile, Mode: 0o644, Size: 9, Extents: extRef("c9", 9)},
		{Path: []byte("hl"), Kind: manifest.KindHardlink, LinkTarget: []byte("added"), Mode: 0o644},
		{Path: []byte("metaonly"), Kind: manifest.KindFile, Mode: 0o600, UID: 1000, Size: 8, Extents: extRef("c4", 8)},
		{Path: []byte("modfile"), Kind: manifest.KindFile, Mode: 0o644, Size: 11, Extents: extRef("c5b", 11)},
		{Path: []byte("rename_new"), Kind: manifest.KindFile, Mode: 0o644, Size: 4, Extents: extRef("c6", 4)},
		{Path: []byte("sparse"), Kind: manifest.KindFile, Size: 4096, Extents: []manifest.Extent{{Kind: manifest.ExtentHole, Offset: 0, Length: 4096}}},
		{Path: []byte("typechg"), Kind: manifest.KindSymlink, Mode: 0o777, LinkTarget: []byte("/etc/hosts")},
		{Path: []byte("whsame"), Kind: manifest.KindWhiteout, MtimeNs: 999}, // ignored mtime/uid differences on whiteout
	}

	out, err := diff.Merge(t.Context(), diff.NewSliceSource(left), diff.NewSliceSource(right), diff.MergeOptions{
		AgainstBaseOverlay: true,
		Limit:              100,
	})
	if err != nil {
		t.Fatalf("Merge failed: %v", err)
	}

	got := make(map[string]string, len(out.Items))
	for _, it := range out.Items {
		got[it.Path] = it.Change
	}

	want := map[string]string{
		"added":          diff.ChangeAdded,
		"dirreplace":     diff.ChangeModified,
		"dirreplace/old": diff.ChangeDeleted, // suppressed base child under opaque dir
		"dirreplace/new": diff.ChangeAdded,
		"hl":             diff.ChangeModified,
		"metaonly":       diff.ChangeMetadata,
		"modfile":        diff.ChangeModified,
		"rename_new":     diff.ChangeAdded,
		"sparse":         diff.ChangeModified,
		"typechg":        diff.ChangeTypeChanged,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries %+v, want %d %+v", len(got), got, len(want), want)
	}
	for k, wv := range want {
		if got[k] != wv {
			t.Errorf("path %q change=%q, want %q", k, got[k], wv)
		}
	}
	// dir-keep/a, dirreplace-sibling (not under dirreplace/), rename_old (base-only), and whsame must NOT appear!
	for _, absent := range []string{"dir-keep/a", "dirreplace-sibling", "rename_old", "whsame"} {
		if _, exists := got[absent]; exists {
			t.Errorf("unexpected entry emitted for %q (%s)", absent, got[absent])
		}
	}
}

func TestMergePropertyAgainstBruteForceReference(t *testing.T) {
	rng := rand.New(rand.NewSource(42)) //nolint:gosec // deterministic property test seed
	kinds := []manifest.EntryKind{manifest.KindFile, manifest.KindDir, manifest.KindSymlink, manifest.KindHardlink, manifest.KindWhiteout}
	pathPool := []string{
		"a", "a/1", "a/2", "b", "b-2", "b.bak", "b/1", "b/2", "b/sub", "b/sub/x", "b0",
		"c", "c/file", "d/line\nbreak", string([]byte{'z', 0xff, 'y'}),
	}

	for round := 0; round < 60; round++ {
		againstBase := round%2 == 0
		left := buildRandomSortedTree(rng, pathPool, kinds, !againstBase)
		right := buildRandomSortedTree(rng, pathPool, kinds, true)

		gotOut, err := diff.Merge(t.Context(), diff.NewSliceSource(left), diff.NewSliceSource(right), diff.MergeOptions{
			AgainstBaseOverlay: againstBase,
			Limit:              100,
		})
		if err != nil {
			t.Fatalf("round %d Merge error: %v", round, err)
		}

		wantItems := referenceBruteForceDiff(left, right, againstBase)
		if len(gotOut.Items) != len(wantItems) {
			t.Fatalf("round %d (base=%t): len(items)=%d != want %d\ngot=%+v\nwant=%+v",
				round, againstBase, len(gotOut.Items), len(wantItems), gotOut.Items, wantItems)
		}
		for i := range wantItems {
			if gotOut.Items[i].RawPathB64 != wantItems[i].RawPathB64 || gotOut.Items[i].Change != wantItems[i].Change {
				t.Fatalf("round %d item[%d]: got (%s,%s), want (%s,%s)",
					round, i, gotOut.Items[i].RawPathB64, gotOut.Items[i].Change, wantItems[i].RawPathB64, wantItems[i].Change)
			}
		}
	}
}

func buildRandomSortedTree(rng *rand.Rand, pool []string, kinds []manifest.EntryKind, allowWhiteout bool) []manifest.Entry {
	chosen := make([]manifest.Entry, 0, len(pool))
	for _, p := range pool {
		if rng.Intn(2) == 0 {
			continue
		}
		k := kinds[rng.Intn(len(kinds))]
		if k == manifest.KindWhiteout && !allowWhiteout {
			k = manifest.KindFile
		}
		ent := manifest.Entry{
			Path: []byte(p),
			Kind: k,
			Mode: uint32(0o644 + rng.Intn(2)*0o111), //nolint:gosec // small bounded test value
			UID:  uint32(rng.Intn(3)),               //nolint:gosec // small bounded test value
		}
		switch k {
		case manifest.KindDir:
			ent.Mode = 0o755
			if allowWhiteout && rng.Intn(3) == 0 {
				ent.Opaque = true
			}
		case manifest.KindFile:
			sz := int64(10 + rng.Intn(200))
			ent.Size = sz
			ent.Extents = extRef(fmt.Sprintf("ch_%d", rng.Intn(4)), sz)
		case manifest.KindSymlink, manifest.KindHardlink:
			ent.LinkTarget = []byte(fmt.Sprintf("tgt_%d", rng.Intn(3)))
		}
		chosen = append(chosen, ent)
	}
	sort.Slice(chosen, func(i, j int) bool {
		return bytes.Compare(chosen[i].Path, chosen[j].Path) < 0
	})
	return chosen
}

func referenceBruteForceDiff(left, right []manifest.Entry, againstBase bool) []diff.EntryDiff {
	lMap := make(map[string]manifest.Entry, len(left))
	rMap := make(map[string]manifest.Entry, len(right))
	keySet := make(map[string]struct{})
	for _, e := range left {
		lMap[string(e.Path)] = e
		keySet[string(e.Path)] = struct{}{}
	}
	for _, e := range right {
		rMap[string(e.Path)] = e
		keySet[string(e.Path)] = struct{}{}
	}
	keysSorted := make([]string, 0, len(keySet))
	for k := range keySet {
		keysSorted = append(keysSorted, k)
	}
	sort.Strings(keysSorted)

	var replaced []string
	for k, rEnt := range rMap {
		if lEnt, ok := lMap[k]; ok && lEnt.Kind == manifest.KindDir && (rEnt.Kind != manifest.KindDir || rEnt.Opaque) {
			replaced = append(replaced, k+"/")
		}
	}
	inReplaced := func(k string) bool {
		for _, pref := range replaced {
			if len(k) > len(pref) && k[:len(pref)] == pref {
				return true
			}
		}
		return false
	}

	var out []diff.EntryDiff
	for _, k := range keysSorted {
		lEnt, okL := lMap[k]
		rEnt, okR := rMap[k]
		switch {
		case okL && !okR:
			if againstBase {
				if inReplaced(k) {
					out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeDeleted))
				}
			} else {
				if lEnt.Kind == manifest.KindWhiteout {
					out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeAdded))
				} else {
					out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeDeleted))
				}
			}
		case !okL && okR:
			if rEnt.Kind == manifest.KindWhiteout {
				out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeDeleted))
			} else {
				out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeAdded))
			}
		case okL && okR:
			if rEnt.Kind == manifest.KindWhiteout {
				if lEnt.Kind != manifest.KindWhiteout {
					out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeDeleted))
				}
				continue
			}
			if lEnt.Kind == manifest.KindWhiteout {
				out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeAdded))
				continue
			}
			if lEnt.Kind != rEnt.Kind {
				out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeTypeChanged))
				continue
			}
			metaChanged := lEnt.Mode != rEnt.Mode || lEnt.UID != rEnt.UID || lEnt.GID != rEnt.GID || lEnt.MtimeNs != rEnt.MtimeNs
			switch rEnt.Kind {
			case manifest.KindDir:
				if againstBase && rEnt.Opaque {
					out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeModified))
				} else if metaChanged || lEnt.Opaque != rEnt.Opaque {
					out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeMetadata))
				}
			case manifest.KindSymlink, manifest.KindHardlink:
				if !bytes.Equal(lEnt.LinkTarget, rEnt.LinkTarget) {
					out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeModified))
				} else if metaChanged {
					out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeMetadata))
				}
			case manifest.KindFile:
				if lEnt.Size != rEnt.Size || !diff.ExtentsEqual(lEnt.Extents, rEnt.Extents) {
					out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeModified))
				} else if metaChanged {
					out = append(out, diff.NewEntryDiff([]byte(k), diff.ChangeMetadata))
				}
			}
		}
	}
	return out
}

func TestNonUTF8AndNewlinePathsLossless(t *testing.T) {
	badUTF8 := []byte{'f', 'i', 'l', 'e', '_', 0xff, 0xfe}
	newline := []byte("dir/line1\nline2.txt")

	out, err := diff.Merge(t.Context(), diff.EmptySource{}, diff.NewSliceSource([]manifest.Entry{
		{Path: newline, Kind: manifest.KindFile, Size: 3},
		{Path: badUTF8, Kind: manifest.KindFile, Size: 4},
	}), diff.MergeOptions{Limit: 10})
	if err != nil {
		t.Fatalf("Merge failed: %v", err)
	}
	if len(out.Items) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(out.Items))
	}
	if out.Items[0].Path != string(newline) || out.Items[0].RawPathB64 != base64.StdEncoding.EncodeToString(newline) {
		t.Fatalf("unexpected valid-UTF8 newline entry: %+v", out.Items[0])
	}
	if out.Items[1].Path != "" || out.Items[1].RawPathB64 != base64.StdEncoding.EncodeToString(badUTF8) {
		t.Fatalf("expected omitted Path + exact raw_path_b64 for invalid UTF-8, got %+v", out.Items[1])
	}
}

type synthSource struct {
	cur int
	max int
	mod int64
}

func (s *synthSource) Next(_ context.Context) (manifest.Entry, bool, error) {
	if s.cur >= s.max {
		return manifest.Entry{}, false, nil
	}
	p := []byte(fmt.Sprintf("f/%07d", s.cur))
	sz := int64(100)
	if s.mod > 0 && int64(s.cur)%s.mod == 0 {
		sz = 101
	}
	s.cur++
	return manifest.Entry{
		Path: p,
		Kind: manifest.KindFile,
		Size: sz,
	}, true, nil
}
func (s *synthSource) Close() error { return nil }

func TestOneMillionEntriesBoundedMemory(t *testing.T) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	out, err := diff.Merge(
		t.Context(),
		&synthSource{max: 1_000_000},
		&synthSource{max: 1_000_000, mod: 100_000},
		diff.MergeOptions{Limit: 25, TopN: 5},
	)
	if err != nil {
		t.Fatalf("Merge 1M failed: %v", err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)

	if out.Summary.ModifiedCount != 10 {
		t.Fatalf("ModifiedCount=%d, want 10", out.Summary.ModifiedCount)
	}
	if len(out.Items) != 10 || out.HasMore {
		t.Fatalf("unexpected page len=%d hasMore=%t", len(out.Items), out.HasMore)
	}
	if after.HeapAlloc > before.HeapAlloc {
		deltaMiB := float64(after.HeapAlloc-before.HeapAlloc) / (1024 * 1024)
		if deltaMiB > 24 {
			t.Fatalf("heap grew by %.2f MiB during 1M-entry merge; expected bounded < 24 MiB", deltaMiB)
		}
	}
}

type fakeSandboxStore struct {
	dir string
	m   map[string]*sandbox.Sandbox
}

func (f *fakeSandboxStore) Get(_ context.Context, id string) (*sandbox.Sandbox, error) {
	sb, ok := f.m[id]
	if !ok {
		return nil, sandbox.ErrNotFound
	}
	cp := *sb
	return &cp, nil
}
func (f *fakeSandboxStore) SandboxDir(id string) (string, error) {
	return filepath.Join(f.dir, id), nil
}

func TestServiceCheckpointDiffPaginationTamperAndAuth(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "strata.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	blobs, err := blobstore.NewLocalFS(filepath.Join(tmp, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	mk := bytes.Repeat([]byte{0x42}, 32)
	masterPath := filepath.Join(tmp, "master.key")
	if err := os.WriteFile(masterPath, mk, 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keys.NewLocalProvider(masterPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = kp.Close() }()

	sbA := &sandbox.Sandbox{ID: "sbx_a", OwnerID: "u_alice", Name: "a", Username: "alice", Image: "ubuntu-24.04@1.0.1", State: sandbox.StateCold}
	sbB := &sandbox.Sandbox{ID: "sbx_b", OwnerID: "u_bob", Name: "b", Username: "bob", Image: "ubuntu-24.04@1.0.1", State: sandbox.StateStopped}
	for _, sb := range []*sandbox.Sandbox{sbA, sbB} {
		if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO sandboxes (id, owner_id, name, username, uid, image, toolchains_json, state, limits_json, idle_policy_json, env_json, created_at, updated_at)
			VALUES (?, ?, ?, ?, 10000, ?, '[]', ?, '{}', '{}', '{}', 1, 1)
		`, sb.ID, sb.OwnerID, sb.Name, sb.Username, sb.Image, string(sb.State)); err != nil {
			t.Fatal(err)
		}
	}

	writeManifest := func(sb *sandbox.Sandbox, cpID string, seq uint64, entries []manifest.Entry) {
		sealer, _ := crypto.NewSealer(crypto.WithCipher(crypto.CipherXChaCha20Poly1305))
		comp, _ := chunker.NewCompressor(3, 16<<20)
		defer func() { _ = comp.Close() }()
		manKey, _ := kp.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeManifest, 0)
		defer manKey.Zeroize()
		idKey, _ := kp.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeID, 0)
		defer idKey.Zeroize()

		mw, mErr := manifest.NewWriter(manifest.WriterConfig{
			SandboxID:   sb.ID,
			OwnerID:     sb.OwnerID,
			Kind:        manifest.ScopeHome,
			Seq:         seq,
			CreatedAt:   time.Now().UTC(),
			Sealer:      sealer,
			Compressor:  comp,
			ManifestKey: manKey,
			IDKey:       idKey,
			EmitChunk: func(cCtx context.Context, cid string, sealed []byte, _ chunker.CompressionCodec, _ int) error {
				return blobs.Put(cCtx, sb.OwnerID, cid, bytes.NewReader(sealed), int64(len(sealed)))
			},
		})
		if mErr != nil {
			t.Fatal(mErr)
		}
		for _, e := range entries {
			if err := mw.WriteEntry(ctx, e); err != nil {
				t.Fatal(err)
			}
		}
		root, sealedRoot, rootID, rootSHA, err := mw.Finalize(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := blobs.Put(ctx, sb.OwnerID, rootID, bytes.NewReader(sealedRoot), int64(len(sealedRoot))); err != nil {
			t.Fatal(err)
		}
		if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO checkpoints (id, sandbox_id, owner_id, seq, scope, kind, pinned, manifest_blob_id, manifest_sha256, tree_summary_hash, entry_count, bytes_raw, bytes_stored, status, created_at, completed_at)
			VALUES (?, ?, ?, ?, 'home', 'manual', 0, ?, ?, ?, ?, ?, 100, 'completed', 10, 10)
		`, cpID, sb.ID, sb.OwnerID, int64(seq), rootID, rootSHA, root.TreeSummaryHash, int64(root.EntryCount), int64(root.TotalDataBytes)); err != nil {
			t.Fatal(err)
		}
	}

	writeManifest(sbA, "cp_a1", 1, []manifest.Entry{
		{Path: []byte("f1"), Kind: manifest.KindFile, Size: 5, Extents: extRef(fmt.Sprintf("%064x", 1), 5)},
		{Path: []byte("f2"), Kind: manifest.KindFile, Size: 5, Extents: extRef(fmt.Sprintf("%064x", 2), 5)},
	})
	var many []manifest.Entry
	for i := 0; i < 7; i++ {
		many = append(many, manifest.Entry{Path: []byte(fmt.Sprintf("f%d", i)), Kind: manifest.KindFile, Size: int64(10 + i), Extents: extRef(fmt.Sprintf("%064x", 100+i), int64(10+i))})
	}
	writeManifest(sbA, "cp_a2", 2, many)

	sbStore := &fakeSandboxStore{
		dir: filepath.Join(tmp, "sandboxes"),
		m:   map[string]*sandbox.Sandbox{sbA.ID: sbA, sbB.ID: sbB},
	}
	svc, err := diff.NewService(diff.Options{
		DB:           st,
		BlobStore:    blobs,
		Keys:         kp,
		Sandboxes:    sbStore,
		CursorSecret: bytes.Repeat([]byte{0x77}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	diff.RegisterRoutes(mux, svc)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	cl, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatal(err)
	}

	// Cold sandbox cannot diff to=now (409).
	_, err = cl.DiffSandbox(ctx, sbA.ID, client.DiffRequest{Kind: "home", Against: "base", To: "now"})
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for cold to=now, got %v", err)
	}

	// Cross-sandbox checkpoint access denied (404).
	_, err = cl.DiffSandbox(ctx, sbB.ID, client.DiffRequest{Kind: "home", Against: "checkpoint:cp_a1", To: "checkpoint:cp_a2"})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-sandbox checkpoint, got %v", err)
	}

	// Paginated cold diff checkpoint:cp_a1 -> checkpoint:cp_a2 with limit=3.
	var collected []string
	cur := ""
	for page := 0; page < 5; page++ {
		resp, dErr := cl.DiffSandbox(ctx, sbA.ID, client.DiffRequest{
			Kind:     "home",
			Against:  "checkpoint:cp_a1",
			To:       "checkpoint:cp_a2",
			Cursor:   cur,
			Limit:    3,
			HasLimit: true,
		})
		if dErr != nil {
			t.Fatalf("page %d diff error: %v", page, dErr)
		}
		if resp.Summary.TotalChanges != 7 {
			t.Fatalf("TotalChanges=%d, want 7", resp.Summary.TotalChanges)
		}
		for _, it := range resp.Items {
			collected = append(collected, it.Path)
		}
		if page == 0 {
			// Tamper cursor -> 400.
			bad := resp.NextCursor + "x"
			if _, tErr := cl.DiffSandbox(ctx, sbA.ID, client.DiffRequest{
				Kind: "home", Against: "checkpoint:cp_a1", To: "checkpoint:cp_a2", Cursor: bad, Limit: 3, HasLimit: true,
			}); !errors.As(tErr, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
				t.Fatalf("expected 400 on tampered cursor, got %v", tErr)
			}
			// Reusing cursor with different prefix -> 400.
			if _, pErr := cl.DiffSandbox(ctx, sbA.ID, client.DiffRequest{
				Kind: "home", Against: "checkpoint:cp_a1", To: "checkpoint:cp_a2", Prefix: "f", Cursor: resp.NextCursor, Limit: 3, HasLimit: true,
			}); !errors.As(pErr, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
				t.Fatalf("expected 400 on cross-query cursor reuse, got %v", pErr)
			}
		}
		if resp.NextCursor == "" {
			break
		}
		cur = resp.NextCursor
	}
	wantPaths := []string{"f0", "f1", "f2", "f3", "f4", "f5", "f6"}
	if len(collected) != len(wantPaths) {
		t.Fatalf("paginated collected %v, want %v", collected, wantPaths)
	}
	for i := range wantPaths {
		if collected[i] != wantPaths[i] {
			t.Fatalf("collected[%d]=%q, want %q", i, collected[i], wantPaths[i])
		}
	}
	_ = checkpoint.KindManual
	_ = json.Marshal
}

func TestMergeRejectsOutOfRangeUID(t *testing.T) {
	bad := diff.NewSliceSource([]manifest.Entry{
		{Path: []byte("bad"), Kind: manifest.KindFile, Mode: 0o4755, UID: 65536, Size: 1},
	})
	if _, err := diff.Merge(context.Background(), diff.EmptySource{}, bad, diff.MergeOptions{NamespaceSize: 65536}); !errors.Is(err, manifest.ErrInvalidManifest) {
		t.Fatalf("expected ErrInvalidManifest for out-of-range UID in diff, got %v", err)
	}
}
