package backup

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jklqw/strata/internal/store"
)

func TestOnlineBackupRestoreAndTamperRejection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srcData := filepath.Join(t.TempDir(), "src-data")
	if err := os.MkdirAll(filepath.Join(srcData, "images", "ubuntu-24.04"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcData, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("data_dir: "+srcData+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcData, "images", "ubuntu-24.04", "1.0.1.json"), []byte(`{"name":"ubuntu-24.04"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcData, "keys", "master.key"), make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}

	// Open live WAL store and keep it open during online VACUUM INTO backup.
	st, err := store.Open(ctx, filepath.Join(srcData, DBFileName))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := st.DB().ExecContext(ctx, `INSERT INTO audit (actor, owner_id, sandbox_id, action, resource, outcome, details_json, created_at) VALUES ('dr', 'u_1', 'sbx_1', 'dr.drill', 'test', 'ok', '{}', 123)`); err != nil {
		t.Fatal(err)
	}

	backupDir := filepath.Join(t.TempDir(), "backup")
	m, err := Create(ctx, Options{
		DataDir:          srcData,
		ConfigPath:       cfgPath,
		OutDir:           backupDir,
		StrataVersion:    "0.1.0",
		IncludeMasterKey: false,
	})
	if err != nil {
		t.Fatalf("online Create failed: %v", err)
	}
	if m.SchemaVersion <= 0 || m.IncludeMasterKey {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	if _, ok := m.Files[MasterKeyFileName]; ok {
		t.Fatal("master.key must not be included by default")
	}

	// Tamper negative test: flip one byte in backed-up strata.db -> Restore MUST reject.
	tamperDir := filepath.Join(t.TempDir(), "tampered")
	if err := os.MkdirAll(tamperDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name := range m.Files {
		if err := copyFileSecure(filepath.Join(backupDir, filepath.FromSlash(name)), filepath.Join(tamperDir, filepath.FromSlash(name)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyFileSecure(filepath.Join(backupDir, ManifestFileName), filepath.Join(tamperDir, ManifestFileName), 0o600); err != nil {
		t.Fatal(err)
	}
	dbBytes, err := os.ReadFile(filepath.Join(tamperDir, DBFileName))
	if err != nil {
		t.Fatal(err)
	}
	dbBytes[len(dbBytes)-1] ^= 0xff
	if err := os.WriteFile(filepath.Join(tamperDir, DBFileName), dbBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	dstBad := filepath.Join(t.TempDir(), "dst-bad")
	if _, err := Restore(ctx, RestoreOptions{BackupDir: tamperDir, DataDir: dstBad}); !errors.Is(err, ErrCorruptBackup) {
		t.Fatalf("expected ErrCorruptBackup on tampered bundle, got %v", err)
	}

	// Traversal negative test: craft manifest with ../escape -> Verify MUST reject.
	travDir := filepath.Join(t.TempDir(), "trav")
	if err := os.MkdirAll(travDir, 0o700); err != nil {
		t.Fatal(err)
	}
	badManifest, _ := json.Marshal(Manifest{
		Version: ManifestVersion,
		Files:   map[string]FileRecord{"../escape": {SHA256: "abc", Size: 1}},
	})
	if err := os.WriteFile(filepath.Join(travDir, ManifestFileName), badManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(travDir); !errors.Is(err, ErrCorruptBackup) {
		t.Fatalf("expected ErrCorruptBackup on traversal path, got %v", err)
	}

	// Genuine restore drill into clean destination directory.
	dstData := filepath.Join(t.TempDir(), "dst-data")
	dstCfg := filepath.Join(t.TempDir(), "dst-config.yaml")
	if _, err := Restore(ctx, RestoreOptions{BackupDir: backupDir, DataDir: dstData, ConfigOutPath: dstCfg}); err != nil {
		t.Fatalf("genuine Restore failed: %v", err)
	}
	restored, err := store.Open(ctx, filepath.Join(dstData, DBFileName))
	if err != nil {
		t.Fatalf("open restored store: %v", err)
	}
	defer func() { _ = restored.Close() }()
	var count int
	if err := restored.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE action = 'dr.drill'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected restored dr.drill audit row count=1, got %d err=%v", count, err)
	}
}
