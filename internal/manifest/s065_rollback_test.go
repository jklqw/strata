package manifest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/store"
)

func TestS065RollbackAndForkProtectionMatrix(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	wm, err := NewWatermarkStore(st)
	if err != nil {
		t.Fatal(err)
	}

	// Seed 2 independent sandboxes: sbx_a has seq 1 -> 2 -> 3; sbx_clone starts independently at seq 1.
	h1 := stringsRepeatHex('1')
	h2 := stringsRepeatHex('2')
	h3 := stringsRepeatHex('3')
	cloneH1 := stringsRepeatHex('c')

	for _, id := range []string{"sbx_a", "sbx_clone", "sbx_rebase"} {
		_, _ = st.DB().ExecContext(ctx,
			`INSERT INTO sandboxes (id, owner_id, name, username, uid, image, toolchains_json, limits_json, idle_policy_json, env_json, hooks_json, state, userns_uid_base, userns_gid_base, created_at, updated_at)
			 VALUES (?, 'u_a', ?, 'alice', 10000, 'ubuntu-24.04@1.0.0', '[]', '{}', '{}', '{}', '{}', 'stopped', 100000, 100000, 1, 1)`,
			id, "name-"+id,
		)
	}

	insertCkpt := func(id, sbID string, seq uint64, sha, parent, blob string) {
		t.Helper()
		_, iErr := st.DB().ExecContext(ctx,
			`INSERT INTO checkpoints (id, sandbox_id, owner_id, seq, scope, kind, label, pinned, manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash, base_image_digest, entry_count, bytes_raw, bytes_stored, status, meta_json, created_at, completed_at)
			 VALUES (?, ?, 'u_a', ?, 'system', 'manual', '', 0, ?, ?, ?, 'sum', 'base', 1, 1, 1, 'completed', '{}', 1, 1)`,
			id, sbID, int64(seq), blob, sha, parent, //nolint:gosec // small test seq
		)
		if iErr != nil {
			t.Fatal(iErr)
		}
	}

	insertCkpt("cp_1", "sbx_a", 1, h1, "", h1)
	insertCkpt("cp_2", "sbx_a", 2, h2, h1, h2)
	insertCkpt("cp_3", "sbx_a", 3, h3, h2, h3)
	if err := wm.VerifyAndAdvance(ctx, "sbx_a", "u_a", ScopeSystem, 3, h3, h2, false, "test"); err != nil {
		t.Fatal(err)
	}

	insertCkpt("cp_clone_1", "sbx_clone", 1, cloneH1, "", cloneH1)
	if err := wm.VerifyAndAdvance(ctx, "sbx_clone", "u_a", ScopeSystem, 1, cloneH1, "", false, "test"); err != nil {
		t.Fatal(err)
	}

	// 1. Time-travel restore to DB-listed older checkpoint (seq=1) SUCCEEDS without force when hashes/chain match DB.
	if err := wm.Check(ctx, "sbx_a", ScopeSystem, 1, h1, "", false); err != nil {
		t.Fatalf("expected DB-listed time-travel seq=1 restore to succeed, got %v", err)
	}
	if err := wm.VerifyAndAdvance(ctx, "sbx_a", "u_a", ScopeSystem, 1, h1, "", false, "test"); err != nil {
		t.Fatalf("time-travel VerifyAndAdvance(seq=1): %v", err)
	}
	// Watermark stays at seq=3!
	gotWM, err := wm.Get(ctx, "sbx_a", ScopeSystem)
	if err != nil || gotWM.HighestSeq != 3 || gotWM.ManifestHash != h3 {
		t.Fatalf("watermark lowered unexpectedly during time-travel: %+v err=%v", gotWM, err)
	}

	// 2. Per-sandbox isolation: sbx_clone and sbx_rebase have independent watermarks.
	cloneWM, err := wm.Get(ctx, "sbx_clone", ScopeSystem)
	if err != nil || cloneWM.HighestSeq != 1 || cloneWM.ManifestHash != cloneH1 {
		t.Fatalf("clone watermark mismatch: %+v err=%v", cloneWM, err)
	}
	if err := wm.VerifyAndAdvance(ctx, "sbx_rebase", "u_a", ScopeSystem, 1, stringsRepeatHex('a'), "", false, "test"); err != nil {
		t.Fatalf("independent rebase watermark failed: %v", err)
	}

	// 3. Forged / unlisted older seq (not in DB) REFUSED with ErrRollbackDetected.
	unlistedH := stringsRepeatHex('f')
	if err := wm.Check(ctx, "sbx_a", ScopeSystem, 0, h1, "", false); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("seq=0 should fail ErrInvalidManifest, got %v", err)
	}
	// Simulate seq=1 absent from DB (deleted checkpoint) -> watermark=3 refuses unlisted seq=1!
	_, _ = st.DB().ExecContext(ctx, `DELETE FROM checkpoints WHERE id = 'cp_1'`)
	if err := wm.Check(ctx, "sbx_a", ScopeSystem, 1, unlistedH, "", false); !errors.Is(err, ErrRollbackDetected) {
		t.Fatalf("forged unlisted seq=1: want ErrRollbackDetected, got %v", err)
	}

	// 4. Same-seq different-hash manifest -> REFUSED with ErrForkDetected (checked against DB and watermark).
	forgedSameSeq := stringsRepeatHex('e')
	if err := wm.Check(ctx, "sbx_a", ScopeSystem, 2, forgedSameSeq, h1, false); !errors.Is(err, ErrForkDetected) {
		t.Fatalf("same-seq different-hash vs DB seq=2: want ErrForkDetected, got %v", err)
	}
	if err := wm.Check(ctx, "sbx_a", ScopeSystem, 3, forgedSameSeq, h2, false); !errors.Is(err, ErrForkDetected) {
		t.Fatalf("same-seq different-hash vs watermark seq=3: want ErrForkDetected, got %v", err)
	}

	// 5. Chain with wrong parent hash -> REFUSED with ErrForkDetected.
	if err := wm.Check(ctx, "sbx_a", ScopeSystem, 2, h2, stringsRepeatHex('9'), false); !errors.Is(err, ErrForkDetected) {
		t.Fatalf("wrong parent hash on seq=2: want ErrForkDetected, got %v", err)
	}

	// 6. Force override succeeds AND ALWAYS writes an audit row!
	if err := wm.VerifyAndAdvance(ctx, "sbx_a", "u_a", ScopeSystem, 1, unlistedH, "", true, "security-admin"); err != nil {
		t.Fatalf("force override VerifyAndAdvance failed: %v", err)
	}
	var auditOutcome, auditActor string
	var auditCount int
	if err := st.DB().QueryRowContext(ctx,
		`SELECT COUNT(*), MAX(actor), MAX(outcome) FROM audit WHERE sandbox_id = 'sbx_a' AND action = 'manifest.rollback_override'`,
	).Scan(&auditCount, &auditActor, &auditOutcome); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 || auditActor != "security-admin" || auditOutcome != "forced" {
		t.Fatalf("unexpected audit row for force override: count=%d actor=%q outcome=%q", auditCount, auditActor, auditOutcome)
	}
	_ = blobstore.ErrNotFound
}

func stringsRepeatHex(ch byte) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = ch
	}
	return string(b)
}

func FuzzS065OpenRootDecode(f *testing.F) {
	sealer, err := crypto.NewSealer(crypto.WithCipher(crypto.CipherXChaCha20Poly1305))
	if err != nil {
		f.Fatal(err)
	}
	dir := f.TempDir()
	keyPath := filepath.Join(dir, "k.key")
	var raw [keys.KeySize]byte
	_, _ = rand.Read(raw[:])
	_ = os.WriteFile(keyPath, raw[:], 0o600)
	kp, err := keys.NewLocalProvider(keyPath)
	if err != nil {
		f.Fatal(err)
	}
	defer func() { _ = kp.Close() }()
	mk, err := kp.GetOwnerKey(f.Context(), "u_fuzz", keys.PurposeManifest, 1)
	if err != nil {
		f.Fatal(err)
	}
	defer mk.Zeroize()

	sampleRoot, _ := json.Marshal(Root{
		Version:    FormatVersion,
		SandboxID:  "sbx_fuzz",
		OwnerID:    "u_fuzz",
		Kind:       ScopeSystem,
		Seq:        1,
		CreatedAt:  time.Now().UTC(),
		EntryCount: 0,
		Chunks:     nil,
	})
	f.Add(sampleRoot)
	f.Add([]byte(`{"format_version":1,"entry_count":999999999999}`))
	f.Add([]byte(`{invalid-json`))

	f.Fuzz(func(_ *testing.T, rootJSON []byte) {
		if len(rootJSON) > MaxRootBlobPlaintext {
			return
		}
		sum := sha256.Sum256(rootJSON)
		rootSHA := hex.EncodeToString(sum[:])
		blobID := fmt.Sprintf("%064x", sum)
		sealed, sErr := sealer.Seal("u_fuzz", blobID, mk, rootJSON)
		if sErr != nil {
			return
		}
		_, _, _ = OpenRoot(sealer, mk, "u_fuzz", "sbx_fuzz", ScopeSystem, blobID, rootSHA, sealed)
	})
}
