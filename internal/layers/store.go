package layers

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/store"
)

const (
	metaFileName   = "meta.json"
	sealMarkerName = ".sealed"
	diffDirName    = "diff"
	maxMetaBytes   = 32 << 20 // 32 MiB cap for SBOM-heavy metadata files
	maxMarkerBytes = 64 << 10
	dirImmutable   = os.FileMode(0o555)
	fileImmutable  = os.FileMode(0o444)
	dirStagingMode = os.FileMode(0o755)
)

// Stage represents a temporary writable staging directory on the same filesystem as LayersDir.
type Stage struct {
	RootDir string
	DiffDir string
}

// Cleanup removes the temporary staging directory if it has not yet been sealed into the store.
func (st *Stage) Cleanup() error {
	if st == nil || st.RootDir == "" {
		return nil
	}
	return forceRemoveTree(st.RootDir)
}

// Store manages content-addressed immutable layers under layers/<sha256>/ and SQLite layer metadata.
type Store struct {
	layersDir        string
	tmpDir           string
	db               *store.Store
	requireRootOwner bool
}

// Options configures a Layer Store.
type Options struct {
	LayersDir        string
	TmpDir           string
	DB               *store.Store
	RequireRootOwner *bool
}

// NewStore initializes a Layer Store under opts.LayersDir.
func NewStore(opts Options) (*Store, error) {
	layersDir := strings.TrimSpace(opts.LayersDir)
	if layersDir == "" {
		return nil, errors.New("layers directory must not be empty")
	}
	layersDir = filepath.Clean(layersDir)
	if err := os.MkdirAll(layersDir, 0o755); err != nil { // #nosec G301 -- layers dir needs traversable permissions for sealed subdirs
		return nil, fmt.Errorf("create layers directory %q: %w", layersDir, err)
	}

	tmpDir := strings.TrimSpace(opts.TmpDir)
	if tmpDir == "" {
		tmpDir = filepath.Join(filepath.Dir(layersDir), "tmp")
	}
	tmpDir = filepath.Clean(tmpDir)
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("create layer tmp directory %q: %w", tmpDir, err)
	}

	reqRoot := os.Geteuid() == 0
	if opts.RequireRootOwner != nil {
		reqRoot = *opts.RequireRootOwner
	}

	return &Store{
		layersDir:        layersDir,
		tmpDir:           tmpDir,
		db:               opts.DB,
		requireRootOwner: reqRoot,
	}, nil
}

// LayersDir returns the cleaned root directory containing <sha256>/ subdirectories.
func (s *Store) LayersDir() string {
	return s.layersDir
}

// NewStage allocates a writable staging workspace on the same filesystem for building a layer tree.
func (s *Store) NewStage(prefix string) (*Stage, error) {
	safePrefix := sanitizeStagePrefix(prefix)
	root, err := os.MkdirTemp(s.tmpDir, "layer-stage-"+safePrefix+"-*")
	if err != nil {
		return nil, fmt.Errorf("create layer staging dir: %w", err)
	}
	diff := filepath.Join(root, diffDirName)
	if err := os.MkdirAll(diff, dirStagingMode); err != nil { // #nosec G301 -- staged rootfs root follows standard 0755 until sealed to 0555
		_ = os.RemoveAll(root)
		return nil, fmt.Errorf("create staging diff dir: %w", err)
	}
	return &Stage{RootDir: root, DiffDir: diff}, nil
}

// Seal finalizes a populated Stage into an immutable content-addressed layer at layers/<sha256>/.
// If an intact sealed layer with identical content digest already exists, staging is discarded
// and the existing verified layer metadata is returned.
func (s *Store) Seal(ctx context.Context, st *Stage, in SealInput) (Meta, error) {
	if st == nil || strings.TrimSpace(st.RootDir) == "" || strings.TrimSpace(st.DiffDir) == "" {
		return Meta{}, errors.New("stage must not be empty")
	}
	if strings.TrimSpace(in.Name) == "" {
		return Meta{}, errors.New("layer name must not be empty")
	}
	if strings.TrimSpace(in.Version) == "" {
		return Meta{}, errors.New("layer version must not be empty")
	}
	if err := ValidateKind(in.Kind); err != nil {
		return Meta{}, err
	}
	if in.ParentDigest != "" {
		if err := ValidateDigest(in.ParentDigest); err != nil {
			return Meta{}, fmt.Errorf("parent digest: %w", err)
		}
	}

	if s.requireRootOwner {
		if err := chownRootOnly(st.RootDir); err != nil {
			return Meta{}, fmt.Errorf("chown staging root: %w", err)
		}
		if err := chownRootOnly(st.DiffDir); err != nil {
			return Meta{}, fmt.Errorf("chown staging diff: %w", err)
		}
	}

	// Lock top-level diff permissions to 0555 before computing the deterministic tree digest
	// so the root "." entry's mode matches its sealed state forever.
	if err := os.Chmod(st.DiffDir, dirImmutable); err != nil {
		return Meta{}, fmt.Errorf("chmod staging diff 0555: %w", err)
	}

	digest, stats, err := ComputeTreeDigest(st.DiffDir)
	if err != nil {
		return Meta{}, err
	}

	finalDir := filepath.Join(s.layersDir, digest)
	if _, statErr := os.Lstat(finalDir); statErr == nil {
		existingMeta, vErr := s.VerifyFast(ctx, digest)
		if vErr != nil {
			return Meta{}, fmt.Errorf("%w: existing layer %s is invalid: %w", ErrTampered, digest, vErr)
		}
		_ = st.Cleanup()
		return existingMeta, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return Meta{}, fmt.Errorf("stat target layer %s: %w", digest, statErr)
	}

	statDigest, statStats, err := ComputeStatDigest(st.DiffDir)
	if err != nil {
		return Meta{}, fmt.Errorf("compute stat digest: %w", err)
	}
	if statStats != stats {
		return Meta{}, fmt.Errorf("internal stats mismatch between tree (%+v) and stat (%+v) walks", stats, statStats)
	}

	now := time.Now().UTC()
	meta := Meta{
		Digest:       digest,
		Name:         strings.TrimSpace(in.Name),
		Version:      strings.TrimSpace(in.Version),
		Kind:         in.Kind,
		SizeBytes:    stats.SizeBytes,
		FileCount:    stats.EntryCount,
		ParentDigest: in.ParentDigest,
		Labels:       cloneMap(in.Labels),
		SBOM:         in.SBOM,
		CreatedAt:    now,
	}

	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return Meta{}, fmt.Errorf("marshal meta.json: %w", err)
	}
	metaBytes = append(metaBytes, '\n')
	metaHash := sha256.Sum256(metaBytes)

	marker := SealMarker{
		Version:    MarkerVersion,
		Digest:     digest,
		MetaSHA256: hex.EncodeToString(metaHash[:]),
		StatDigest: statDigest,
		EntryCount: stats.EntryCount,
		SizeBytes:  stats.SizeBytes,
		SealedAt:   now,
	}
	markerBytes, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		return Meta{}, fmt.Errorf("marshal .sealed marker: %w", err)
	}
	markerBytes = append(markerBytes, '\n')

	stageMetaPath := filepath.Join(st.RootDir, metaFileName)
	stageMarkerPath := filepath.Join(st.RootDir, sealMarkerName)
	if err := os.WriteFile(stageMetaPath, metaBytes, fileImmutable); err != nil {
		return Meta{}, fmt.Errorf("write meta.json: %w", err)
	}
	if err := os.WriteFile(stageMarkerPath, markerBytes, fileImmutable); err != nil {
		return Meta{}, fmt.Errorf("write .sealed: %w", err)
	}

	if err := os.Rename(st.RootDir, finalDir); err != nil {
		if _, checkErr := os.Lstat(finalDir); checkErr == nil {
			existingMeta, vErr := s.VerifyFast(ctx, digest)
			if vErr == nil {
				_ = st.Cleanup()
				return existingMeta, nil
			}
		}
		return Meta{}, fmt.Errorf("publish layer %s: %w", digest, err)
	}

	if err := os.Chmod(finalDir, dirImmutable); err != nil {
		return Meta{}, fmt.Errorf("seal layer directory 0555: %w", err)
	}

	if err := s.upsertDB(ctx, meta); err != nil {
		return Meta{}, err
	}

	return meta, nil
}

// DiffDir validates digest and returns the path to its immutable diff/ root directory.
// Callers must verify layer integrity (VerifyFast / VerifyFull) before mounting.
func (s *Store) DiffDir(digest string) (string, error) {
	if err := ValidateDigest(digest); err != nil {
		return "", err
	}
	return filepath.Join(s.layersDir, digest, diffDirName), nil
}

// Get loads and returns metadata for digest from disk (and validates .sealed presence).
func (s *Store) Get(ctx context.Context, digest string) (Meta, error) {
	return s.VerifyFast(ctx, digest)
}

// List returns all verified layers currently stored under layersDir sorted by CreatedAt desc.
func (s *Store) List(ctx context.Context) ([]Meta, error) {
	entries, err := os.ReadDir(s.layersDir)
	if err != nil {
		return nil, fmt.Errorf("read layers dir: %w", err)
	}
	var out []Meta
	for _, e := range entries {
		if !e.IsDir() || ValidateDigest(e.Name()) != nil {
			continue
		}
		m, err := s.loadMetaUnchecked(e.Name())
		if err != nil {
			continue
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b Meta) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.Digest, b.Digest)
	})
	_ = ctx
	return out, nil
}

// VerifyFast performs cheap pre-mount layer verification using .sealed, meta.json SHA-256,
// immutable ownership/permissions, and ComputeStatDigest without reading regular file payloads.
func (s *Store) VerifyFast(_ context.Context, digest string) (Meta, error) {
	return s.verifyLayer(digest, false)
}

// VerifyFull performs full byte-by-byte verification of every file, permission, owner, symlink,
// and xattr in the layer against its content-addressed SHA-256 digest and .sealed marker.
func (s *Store) VerifyFull(_ context.Context, digest string) (Meta, error) {
	return s.verifyLayer(digest, true)
}

var errStatMarkerMismatch = errors.New("diff tree metadata changed after sealing")

func (s *Store) verifyLayer(digest string, fullTree bool) (Meta, error) {
	if err := ValidateDigest(digest); err != nil {
		return Meta{}, err
	}
	layerDir := filepath.Join(s.layersDir, digest)
	linfo, err := os.Lstat(layerDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Meta{}, fmt.Errorf("%w: %s", ErrNotFound, digest)
		}
		return Meta{}, fmt.Errorf("stat layer %s: %w", digest, err)
	}
	if !linfo.IsDir() || linfo.Mode()&os.ModeSymlink != 0 {
		return Meta{}, fmt.Errorf("%w: layer path %s is not a real directory", ErrTampered, digest)
	}
	if linfo.Mode().Perm()&0o222 != 0 {
		return Meta{}, fmt.Errorf("%w: layer directory %s is writable (%#o)", ErrTampered, digest, linfo.Mode().Perm())
	}
	if err := checkRootOwned(layerDir, linfo, s.requireRootOwner); err != nil {
		return Meta{}, err
	}

	diffDir := filepath.Join(layerDir, diffDirName)
	dinfo, err := os.Lstat(diffDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Meta{}, fmt.Errorf("%w: missing diff directory for %s", ErrTampered, digest)
		}
		return Meta{}, fmt.Errorf("stat diff %s: %w", digest, err)
	}
	if !dinfo.IsDir() || dinfo.Mode()&os.ModeSymlink != 0 {
		return Meta{}, fmt.Errorf("%w: diff path for %s is not a real directory", ErrTampered, digest)
	}
	if dinfo.Mode().Perm()&0o222 != 0 {
		return Meta{}, fmt.Errorf("%w: diff directory for %s is writable (%#o)", ErrTampered, digest, dinfo.Mode().Perm())
	}
	if err := checkRootOwned(diffDir, dinfo, s.requireRootOwner); err != nil {
		return Meta{}, err
	}

	markerRaw, err := readFileBeneath(layerDir, sealMarkerName, maxMarkerBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Meta{}, fmt.Errorf("%w: %s", ErrUnsealed, digest)
		}
		return Meta{}, fmt.Errorf("%w: read .sealed for %s: %w", ErrUnsealed, digest, err)
	}
	var marker SealMarker
	if err := json.Unmarshal(markerRaw, &marker); err != nil {
		return Meta{}, fmt.Errorf("%w: corrupt .sealed marker for %s: %w", ErrTampered, digest, err)
	}
	if marker.Version != MarkerVersion || marker.Digest != digest || ValidateDigest(marker.StatDigest) != nil {
		return Meta{}, fmt.Errorf("%w: invalid .sealed metadata for %s", ErrTampered, digest)
	}

	metaRaw, err := readFileBeneath(layerDir, metaFileName, maxMetaBytes)
	if err != nil {
		return Meta{}, fmt.Errorf("%w: read meta.json for %s: %w", ErrTampered, digest, err)
	}
	actualMetaHash := sha256.Sum256(metaRaw)
	if hex.EncodeToString(actualMetaHash[:]) != marker.MetaSHA256 {
		return Meta{}, fmt.Errorf("%w: meta.json checksum mismatch for %s", ErrTampered, digest)
	}
	var meta Meta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return Meta{}, fmt.Errorf("%w: parse meta.json for %s: %w", ErrTampered, digest, err)
	}
	if meta.Digest != digest {
		return Meta{}, fmt.Errorf("%w: meta.json digest mismatch (%s vs %s)", ErrTampered, meta.Digest, digest)
	}

	statDigest, stats, err := ComputeStatDigest(diffDir)
	if err != nil {
		return Meta{}, fmt.Errorf("%w: inspect diff tree %s: %w", ErrTampered, digest, err)
	}
	if !fullTree {
		if statDigest != marker.StatDigest || stats.EntryCount != marker.EntryCount || stats.SizeBytes != marker.SizeBytes {
			return Meta{}, fmt.Errorf("%w: %w for %s", ErrTampered, errStatMarkerMismatch, digest)
		}
	}

	if fullTree {
		treeDigest, treeStats, err := ComputeTreeDigest(diffDir)
		if err != nil {
			return Meta{}, fmt.Errorf("%w: hash diff tree %s: %w", ErrTampered, digest, err)
		}
		if treeDigest != digest || treeStats != stats {
			return Meta{}, fmt.Errorf("%w: full tree digest mismatch for %s (got %s)", ErrTampered, digest, treeDigest)
		}
	}

	return meta, nil
}

// refreshSealMarker rewrites .sealed with fresh stat metadata after VerifyFull has proven
// that tree content, ownership, permissions, and meta.json match the sealed digest.
func (s *Store) refreshSealMarker(digest string) error {
	if err := ValidateDigest(digest); err != nil {
		return err
	}
	layerDir := filepath.Join(s.layersDir, digest)
	diffDir := filepath.Join(layerDir, diffDirName)

	metaRaw, err := readFileBeneath(layerDir, metaFileName, maxMetaBytes)
	if err != nil {
		return fmt.Errorf("read meta.json: %w", err)
	}
	metaHash := sha256.Sum256(metaRaw)

	statDigest, stats, err := ComputeStatDigest(diffDir)
	if err != nil {
		return fmt.Errorf("compute stat digest: %w", err)
	}

	marker := SealMarker{
		Version:    MarkerVersion,
		Digest:     digest,
		MetaSHA256: hex.EncodeToString(metaHash[:]),
		StatDigest: statDigest,
		EntryCount: stats.EntryCount,
		SizeBytes:  stats.SizeBytes,
		SealedAt:   time.Now().UTC(),
	}
	markerBytes, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal .sealed marker: %w", err)
	}
	markerBytes = append(markerBytes, '\n')

	if err := os.Chmod(layerDir, dirStagingMode); err != nil { // #nosec G302 -- temporarily unlock sealed layer dir to refresh .sealed after VerifyFull
		return fmt.Errorf("unlock layer dir %s: %w", digest, err)
	}
	defer func() {
		_ = os.Chmod(layerDir, dirImmutable)
	}()

	tmp, err := os.CreateTemp(layerDir, ".sealed.tmp-*")
	if err != nil {
		return fmt.Errorf("create temp .sealed marker: %w", err)
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(markerBytes); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(fileImmutable); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(layerDir, sealMarkerName)); err != nil {
		return fmt.Errorf("replace .sealed marker: %w", err)
	}
	renamed = true
	return os.Chmod(layerDir, dirImmutable)
}

// GC removes sealed layers not present in keepDigests or referenced by any registered image in SQLite.
func (s *Store) GC(ctx context.Context, keepDigests map[string]struct{}) ([]string, error) {
	referenced := make(map[string]struct{}, len(keepDigests))
	for d := range keepDigests {
		referenced[d] = struct{}{}
	}
	if s.db != nil {
		dbRefs, err := s.queryImageReferencedDigests(ctx)
		if err != nil {
			return nil, fmt.Errorf("query image layer references: %w", err)
		}
		for d := range dbRefs {
			referenced[d] = struct{}{}
		}
	}

	entries, err := os.ReadDir(s.layersDir)
	if err != nil {
		return nil, fmt.Errorf("read layers directory: %w", err)
	}

	var deleted []string
	for _, e := range entries {
		digest := e.Name()
		if !e.IsDir() || ValidateDigest(digest) != nil {
			continue
		}
		if _, inUse := referenced[digest]; inUse {
			continue
		}
		layerDir := filepath.Join(s.layersDir, digest)
		if err := forceRemoveTree(layerDir); err != nil {
			return deleted, fmt.Errorf("remove unreferenced layer %s: %w", digest, err)
		}
		if s.db != nil {
			if _, err := s.db.DB().ExecContext(ctx, `DELETE FROM layers WHERE digest = ?`, digest); err != nil {
				return deleted, fmt.Errorf("delete layer %s from db: %w", digest, err)
			}
		}
		deleted = append(deleted, digest)
	}
	slices.Sort(deleted)
	return deleted, nil
}

// Delete explicitly removes one layer digest, failing with ErrInUse if referenced.
func (s *Store) Delete(ctx context.Context, digest string, inUse map[string]struct{}) error {
	if err := ValidateDigest(digest); err != nil {
		return err
	}
	if _, used := inUse[digest]; used {
		return fmt.Errorf("%w: %s", ErrInUse, digest)
	}
	if s.db != nil {
		refs, err := s.queryImageReferencedDigests(ctx)
		if err != nil {
			return err
		}
		if _, used := refs[digest]; used {
			return fmt.Errorf("%w: %s", ErrInUse, digest)
		}
	}
	layerDir := filepath.Join(s.layersDir, digest)
	if _, err := os.Lstat(layerDir); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrNotFound, digest)
	}
	if err := forceRemoveTree(layerDir); err != nil {
		return err
	}
	if s.db != nil {
		_, err := s.db.DB().ExecContext(ctx, `DELETE FROM layers WHERE digest = ?`, digest)
		return err
	}
	return nil
}

func (s *Store) loadMetaUnchecked(digest string) (Meta, error) {
	layerDir := filepath.Join(s.layersDir, digest)
	raw, err := readFileBeneath(layerDir, metaFileName, maxMetaBytes)
	if err != nil {
		return Meta{}, err
	}
	var m Meta
	if err := json.Unmarshal(raw, &m); err != nil {
		return Meta{}, err
	}
	return m, nil
}

func (s *Store) upsertDB(ctx context.Context, meta Meta) error {
	if s.db == nil {
		return nil
	}
	labelsJSON, err := json.Marshal(nonNilMap(meta.Labels))
	if err != nil {
		return err
	}
	sbomJSON, err := json.Marshal(meta.SBOM)
	if err != nil {
		return err
	}
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO layers(digest, name, version, kind, size_bytes, labels_json, sbom_json, created_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(digest) DO UPDATE SET
				name = excluded.name,
				version = excluded.version,
				kind = excluded.kind,
				size_bytes = excluded.size_bytes,
				labels_json = excluded.labels_json,
				sbom_json = excluded.sbom_json`,
			meta.Digest,
			meta.Name,
			meta.Version,
			string(meta.Kind),
			meta.SizeBytes,
			string(labelsJSON),
			string(sbomJSON),
			meta.CreatedAt.UTC().UnixNano(),
		)
		return err
	})
}

func (s *Store) queryImageReferencedDigests(ctx context.Context) (map[string]struct{}, error) {
	rows, err := s.db.DB().QueryContext(ctx, `SELECT base_digest, layers_json FROM images`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	refs := make(map[string]struct{})
	for rows.Next() {
		var baseDigest string
		var layersJSON string
		if err := rows.Scan(&baseDigest, &layersJSON); err != nil {
			return nil, err
		}
		if baseDigest != "" {
			refs[baseDigest] = struct{}{}
		}
		var list []string
		if err := json.Unmarshal([]byte(layersJSON), &list); err == nil {
			for _, d := range list {
				if d != "" {
					refs[d] = struct{}{}
				}
			}
		}
	}
	return refs, rows.Err()
}

func checkRootOwned(path string, fi os.FileInfo, require bool) error {
	if !require {
		return nil
	}
	meta, err := lstatMeta(path, fi)
	if err != nil {
		return err
	}
	if meta.uid != 0 || meta.gid != 0 {
		return fmt.Errorf("%w: %s owned by %d:%d, expected 0:0", ErrTampered, path, meta.uid, meta.gid)
	}
	return nil
}

func chownRootOnly(path string) error {
	if err := os.Lchown(path, 0, 0); err != nil {
		return err
	}
	return nil
}

func forceRemoveTree(root string) error {
	clean := filepath.Clean(root)
	info, err := os.Lstat(clean)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.IsDir() {
		_ = os.Chmod(clean, dirStagingMode) // #nosec G302 -- restoring directory write bit immediately before deletion
		if r, rErr := os.OpenRoot(clean); rErr == nil {
			_ = fs.WalkDir(r.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return nil
				}
				if d.IsDir() && rel != "." {
					_ = r.Chmod(rel, dirStagingMode) // #nosec G302 -- restoring write permission inside os.Root before deletion
				}
				return nil
			})
			_ = r.Close()
		}
	}
	return os.RemoveAll(clean)
}

func sanitizeStagePrefix(in string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(in) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "tmp"
	}
	return b.String()
}

func cloneMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func nonNilMap(in map[string]string) map[string]string {
	if in == nil {
		return map[string]string{}
	}
	return in
}
