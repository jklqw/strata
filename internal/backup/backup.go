// Package backup implements consistent online SQLite backup (VACUUM INTO) and
// SHA-256-verified restore of Strata daemon control-plane state (§S084).
package backup

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // SQLite driver for online VACUUM INTO and integrity_check.
)

const (
	// ManifestVersion is the backup manifest format version.
	ManifestVersion = 1
	// DBFileName is the snapshot filename inside a backup bundle.
	DBFileName = "strata.db"
	// ConfigFileName is the copied config filename inside a backup bundle.
	ConfigFileName = "config.yaml"
	// MasterKeyFileName is the optional master key filename inside a backup bundle.
	MasterKeyFileName = "master.key"
	// ManifestFileName is the manifest filename inside a backup bundle.
	ManifestFileName = "manifest.json"
)

// ErrCorruptBackup indicates a checksum mismatch, missing file, or invalid manifest path.
var ErrCorruptBackup = errors.New("backup integrity verification failed")

// FileRecord stores SHA-256 integrity metadata for one file in a backup bundle.
type FileRecord struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode"`
}

// Manifest describes the contents and integrity digests of a backup bundle.
type Manifest struct {
	Version          int                   `json:"version"`
	StrataVersion    string                `json:"strata_version"`
	CreatedAt        time.Time             `json:"created_at"`
	SchemaVersion    int64                 `json:"schema_version"`
	IncludeMasterKey bool                  `json:"include_master_key"`
	Files            map[string]FileRecord `json:"files"`
}

// Options configures an online daemon-state backup.
type Options struct {
	DataDir          string
	ConfigPath       string
	MasterKeyPath    string
	OutDir           string
	StrataVersion    string
	IncludeMasterKey bool
	Logger           *slog.Logger
}

// RestoreOptions configures a verified daemon-state restore.
type RestoreOptions struct {
	BackupDir     string
	DataDir       string
	ConfigOutPath string
	Force         bool
	Logger        *slog.Logger
}

// Create performs a consistent online backup using SQLite VACUUM INTO (safe while WAL is active).
func Create(ctx context.Context, opts Options) (*Manifest, error) {
	if opts.DataDir == "" || opts.OutDir == "" {
		return nil, errors.New("backup requires DataDir and OutDir")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	srcDB := filepath.Join(opts.DataDir, DBFileName)
	if _, err := os.Stat(srcDB); err != nil {
		return nil, fmt.Errorf("stat source db %s: %w", srcDB, err)
	}
	if err := os.MkdirAll(opts.OutDir, 0o700); err != nil {
		return nil, fmt.Errorf("create backup dir: %w", err)
	}
	if err := os.Chmod(opts.OutDir, 0o700); err != nil { // #nosec G302 -- backup directory must be owner-traversable (0700)
		return nil, fmt.Errorf("chmod backup dir: %w", err)
	}

	m := &Manifest{
		Version:          ManifestVersion,
		StrataVersion:    opts.StrataVersion,
		CreatedAt:        time.Now().UTC(),
		IncludeMasterKey: opts.IncludeMasterKey,
		Files:            make(map[string]FileRecord),
	}

	// 1. Consistent online SQLite snapshot via VACUUM INTO.
	dstDB := filepath.Join(opts.OutDir, DBFileName)
	_ = os.Remove(dstDB)
	schemaVer, err := vacuumIntoAndVerify(ctx, srcDB, dstDB)
	if err != nil {
		return nil, err
	}
	m.SchemaVersion = schemaVer
	if err := addFileRecord(m.Files, opts.OutDir, DBFileName); err != nil {
		return nil, err
	}

	// 2. Optional config.yaml copy.
	if opts.ConfigPath != "" {
		if _, sErr := os.Stat(opts.ConfigPath); sErr == nil {
			if err := copyFileSecure(opts.ConfigPath, filepath.Join(opts.OutDir, ConfigFileName), 0o600); err != nil {
				return nil, fmt.Errorf("copy config: %w", err)
			}
			if err := addFileRecord(m.Files, opts.OutDir, ConfigFileName); err != nil {
				return nil, err
			}
		}
	}

	// 3. Image metadata JSON files (layers/ are content-addressed and stored separately).
	imagesDir := filepath.Join(opts.DataDir, "images")
	if info, sErr := os.Stat(imagesDir); sErr == nil && info.IsDir() {
		if err := filepath.WalkDir(imagesDir, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
				return wErr
			}
			rel, rErr := filepath.Rel(opts.DataDir, p)
			if rErr != nil {
				return rErr
			}
			relSlash := filepath.ToSlash(rel)
			if err := copyFileSecure(p, filepath.Join(opts.OutDir, rel), 0o600); err != nil {
				return err
			}
			return addFileRecord(m.Files, opts.OutDir, relSlash)
		}); err != nil {
			return nil, fmt.Errorf("backup images metadata: %w", err)
		}
	}

	// 4. Optional master key (default OFF; warns loudly because keys belong in KMS/vault).
	if opts.IncludeMasterKey {
		keyPath := opts.MasterKeyPath
		if keyPath == "" {
			keyPath = filepath.Join(opts.DataDir, "keys", MasterKeyFileName)
		}
		logger.Warn("SECURITY WARNING: --include-master-key enabled; store backup bundle offline/encrypted with mode 0600")
		if err := copyFileSecure(keyPath, filepath.Join(opts.OutDir, MasterKeyFileName), 0o600); err != nil {
			return nil, fmt.Errorf("copy master key: %w", err)
		}
		if err := addFileRecord(m.Files, opts.OutDir, MasterKeyFileName); err != nil {
			return nil, err
		}
	}

	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(opts.OutDir, ManifestFileName), raw, 0o600); err != nil {
		return nil, fmt.Errorf("write manifest: %w", err)
	}
	return m, nil
}

// Verify checks manifest.json and every file's SHA-256 digest and path safety without modifying any destination.
func Verify(backupDir string) (*Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(backupDir, ManifestFileName)) // #nosec G304 -- caller-specified backup bundle path
	if err != nil {
		return nil, fmt.Errorf("%w: read manifest: %w", ErrCorruptBackup, err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%w: parse manifest: %w", ErrCorruptBackup, err)
	}
	if m.Version != ManifestVersion || len(m.Files) == 0 {
		return nil, fmt.Errorf("%w: unsupported manifest version %d or empty file list", ErrCorruptBackup, m.Version)
	}
	for rel, rec := range m.Files {
		if err := validateRelPath(rel); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCorruptBackup, err)
		}
		p := filepath.Join(backupDir, filepath.FromSlash(rel))
		gotSum, gotSize, err := sha256File(p)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrCorruptBackup, rel, err)
		}
		if gotSize != rec.Size || gotSum != rec.SHA256 {
			return nil, fmt.Errorf("%w: checksum mismatch for %s (got %s/%d, want %s/%d)", ErrCorruptBackup, rel, gotSum, gotSize, rec.SHA256, rec.Size)
		}
	}
	return &m, nil
}

// Restore verifies the backup bundle before staging and atomically restoring strata.db and metadata.
func Restore(ctx context.Context, opts RestoreOptions) (*Manifest, error) {
	if opts.BackupDir == "" || opts.DataDir == "" {
		return nil, errors.New("restore requires BackupDir and DataDir")
	}
	m, err := Verify(opts.BackupDir)
	if err != nil {
		return nil, err
	}
	if _, ok := m.Files[DBFileName]; !ok {
		return nil, fmt.Errorf("%w: manifest missing %s", ErrCorruptBackup, DBFileName)
	}
	dstDB := filepath.Join(opts.DataDir, DBFileName)
	if !opts.Force {
		if _, sErr := os.Stat(dstDB); sErr == nil {
			return nil, fmt.Errorf("destination %s already exists (stop stratad and pass force=true to replace)", dstDB)
		}
	}
	if err := os.MkdirAll(opts.DataDir, 0o711); err != nil { // #nosec G301 -- 0711 required so unprivileged userns crun workers can traverse into sandboxes
		return nil, fmt.Errorf("mkdir data dir: %w", err)
	}

	// Stage DB restore and verify SQLite integrity before swapping into DataDir.
	stagedDB := filepath.Join(opts.DataDir, ".strata.db.restore.tmp")
	_ = os.Remove(stagedDB)
	if err := copyFileSecure(filepath.Join(opts.BackupDir, DBFileName), stagedDB, 0o600); err != nil {
		return nil, fmt.Errorf("stage restored db: %w", err)
	}
	if err := checkSQLiteIntegrity(ctx, stagedDB); err != nil {
		_ = os.Remove(stagedDB)
		return nil, fmt.Errorf("restored db integrity check failed: %w", err)
	}
	// Remove stale WAL/SHM files before atomic swap so old journal frames cannot corrupt the restored DB.
	_ = os.Remove(dstDB + "-wal")
	_ = os.Remove(dstDB + "-shm")
	if err := os.Rename(stagedDB, dstDB); err != nil {
		_ = os.Remove(stagedDB)
		return nil, fmt.Errorf("swap restored db: %w", err)
	}

	// Restore image metadata and optional master key / config.
	for rel := range m.Files {
		switch rel {
		case DBFileName:
			continue
		case ConfigFileName:
			if opts.ConfigOutPath != "" {
				if err := copyFileSecure(filepath.Join(opts.BackupDir, rel), opts.ConfigOutPath, 0o640); err != nil {
					return nil, fmt.Errorf("restore config: %w", err)
				}
			}
		case MasterKeyFileName:
			keyDir := filepath.Join(opts.DataDir, "keys")
			if err := os.MkdirAll(keyDir, 0o700); err != nil {
				return nil, fmt.Errorf("mkdir keys dir: %w", err)
			}
			if err := copyFileSecure(filepath.Join(opts.BackupDir, rel), filepath.Join(keyDir, MasterKeyFileName), 0o600); err != nil {
				return nil, fmt.Errorf("restore master key: %w", err)
			}
		default:
			dst := filepath.Join(opts.DataDir, filepath.FromSlash(rel))
			if err := copyFileSecure(filepath.Join(opts.BackupDir, rel), dst, 0o600); err != nil {
				return nil, fmt.Errorf("restore %s: %w", rel, err)
			}
		}
	}
	return m, nil
}

func vacuumIntoAndVerify(ctx context.Context, srcDB, dstDB string) (int64, error) {
	db, err := sql.Open("sqlite", srcDB)
	if err != nil {
		return 0, fmt.Errorf("open source sqlite: %w", err)
	}
	defer func() { _ = db.Close() }()

	escaped := strings.ReplaceAll(dstDB, "'", "''")
	if _, err := db.ExecContext(ctx, "VACUUM INTO '"+escaped+"'"); err != nil { // #nosec G202 -- SQLite VACUUM INTO requires quoted literal; single quotes escaped
		return 0, fmt.Errorf("sqlite VACUUM INTO: %w", err)
	}
	if err := os.Chmod(dstDB, 0o600); err != nil {
		return 0, fmt.Errorf("chmod backup db: %w", err)
	}
	var schemaVer int64
	_ = db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&schemaVer)

	if err := checkSQLiteIntegrity(ctx, dstDB); err != nil {
		return 0, fmt.Errorf("backup db integrity check failed: %w", err)
	}
	return schemaVer, nil
}

func checkSQLiteIntegrity(ctx context.Context, dbPath string) error {
	db, err := sql.Open("sqlite", dbPath+"?mode=ro")
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	var res string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&res); err != nil {
		return err
	}
	if res != "ok" {
		return fmt.Errorf("PRAGMA integrity_check returned %q", res)
	}
	return nil
}

func validateRelPath(rel string) error {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, 0) {
		return fmt.Errorf("invalid relative path %q", rel)
	}
	cleaned := filepath.Clean(filepath.FromSlash(rel))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return fmt.Errorf("path escapes bundle root: %q", rel)
	}
	return nil
}

func copyFileSecure(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	in, err := os.Open(src) // #nosec G304 -- daemon-controlled backup/restore path
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode) // #nosec G304 -- atomic staging file
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func addFileRecord(files map[string]FileRecord, root, rel string) error {
	p := filepath.Join(root, filepath.FromSlash(rel))
	sum, size, err := sha256File(p)
	if err != nil {
		return err
	}
	info, err := os.Stat(p)
	if err != nil {
		return err
	}
	files[rel] = FileRecord{SHA256: sum, Size: size, Mode: uint32(info.Mode().Perm())}
	return nil
}

func sha256File(p string) (string, int64, error) {
	f, err := os.Open(p) // #nosec G304 -- caller/bundle validated path
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
