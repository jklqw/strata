package overlay

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/store"
)

// Options configures a Manager for sandbox idmapped OverlayFS mounts.
type Options struct {
	Registry *images.Registry
	DB       *store.Store
	Ops      MountOps
}

// Manager prepares verified image layers, creates per-sandbox idmapped bind mounts,
// mounts OverlayFS rootfs trees, tracks mount state in SQLite, and performs idempotent unmount/reconcile.
type Manager struct {
	registry *images.Registry
	db       *store.Store
	ops      MountOps
}

// NewManager constructs a Manager using opts.Ops (or the native OS implementation when nil).
func NewManager(opts Options) (*Manager, error) {
	if opts.Registry == nil {
		return nil, errors.New("overlay manager requires non-nil image registry")
	}
	ops := opts.Ops
	if ops == nil {
		ops = defaultMountOps()
	}
	return &Manager{
		registry: opts.Registry,
		db:       opts.DB,
		ops:      ops,
	}, nil
}

// BuildOverlayOptions validates paths and constructs the Linux OverlayFS mount(2) option string,
// enforcing MaxLowerLayers (10) and MaxMountOptionsBytes (4095).
func BuildOverlayOptions(lowerDirs []string, upperDir, workDir string) (string, error) {
	if len(lowerDirs) == 0 {
		return "", fmt.Errorf("%w: at least one lowerdir is required", ErrInvalidSpec)
	}
	if len(lowerDirs) > MaxLowerLayers {
		return "", fmt.Errorf("%w: %d lowerdirs exceeds limit %d", ErrTooManyLowerLayers, len(lowerDirs), MaxLowerLayers)
	}
	for i, d := range lowerDirs {
		if err := validateMountOptPath(d, fmt.Sprintf("lowerdir[%d]", i)); err != nil {
			return "", err
		}
	}
	if err := validateMountOptPath(upperDir, "upperdir"); err != nil {
		return "", err
	}
	if err := validateMountOptPath(workDir, "workdir"); err != nil {
		return "", err
	}

	opts := fmt.Sprintf(
		"lowerdir=%s,upperdir=%s,workdir=%s,redirect_dir=off,metacopy=off,index=off,xino=off",
		strings.Join(lowerDirs, ":"),
		upperDir,
		workDir,
	)
	if len(opts) > MaxMountOptionsBytes {
		return "", fmt.Errorf("%w: %d bytes > %d", ErrMountOptionsTooLong, len(opts), MaxMountOptionsBytes)
	}
	return opts, nil
}

func validateMountOptPath(p, field string) error {
	clean := filepath.Clean(p)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("%w: %s must be an absolute path (%q)", ErrInvalidSpec, field, p)
	}
	if strings.ContainsAny(clean, ",:\x00\n\r") {
		return fmt.Errorf("%w: %s contains illegal overlay option delimiter (%q)", ErrInvalidSpec, field, p)
	}
	return nil
}

// ValidateSandboxID validates that a sandbox identifier cannot escape path hierarchies.
func ValidateSandboxID(id string) error {
	if id == "" || len(id) > 64 {
		return fmt.Errorf("%w: invalid sandbox id length", ErrInvalidSpec)
	}
	if strings.ContainsAny(id, "/\\\x00") || id == "." || id == ".." || strings.Contains(id, "..") {
		return fmt.Errorf("%w: unsafe sandbox id %q", ErrInvalidSpec, id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return fmt.Errorf("%w: invalid character in sandbox id %q", ErrInvalidSpec, id)
	}
	return nil
}

// Mount verifies image/toolchain layers via PrepareMount, mounts idmapped lowerdir bind mounts
// for UIDBase, mounts the OverlayFS rootfs, and records every mount point in SQLite before execution.
// On any error, all partially created mounts for the sandbox are rolled back before returning.
func (m *Manager) Mount(ctx context.Context, req MountRequest) (*MountedOverlay, error) {
	if err := ValidateSandboxID(req.SandboxID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.ImageRef) == "" {
		return nil, fmt.Errorf("%w: image ref must not be empty", ErrInvalidSpec)
	}
	if req.UIDBase == 0 {
		return nil, fmt.Errorf("%w: uid_base must be > 0 for idmapped userns overlay", ErrInvalidSpec)
	}
	cleanSandboxDir := filepath.Clean(req.SandboxDir)
	if !filepath.IsAbs(cleanSandboxDir) || strings.Contains(cleanSandboxDir, "\x00") {
		return nil, fmt.Errorf("%w: sandbox_dir must be an absolute path (%q)", ErrInvalidSpec, req.SandboxDir)
	}

	layout, err := m.ops.EnsureLayout(cleanSandboxDir)
	if err != nil {
		return nil, fmt.Errorf("prepare sandbox overlay layout: %w", err)
	}

	// Ensure clean idempotent slate if a prior crash left partial mounts behind.
	if err := m.UnmountSandbox(ctx, req.SandboxID, cleanSandboxDir); err != nil {
		return nil, fmt.Errorf("clean stale mounts before mount: %w", err)
	}

	verifiedLayers, err := m.registry.PrepareMount(ctx, req.ImageRef, req.Toolchains...)
	if err != nil {
		return nil, err
	}
	if len(verifiedLayers) == 0 {
		return nil, fmt.Errorf("%w: image %s resolved to zero layers", ErrInvalidSpec, req.ImageRef)
	}
	if len(verifiedLayers) > MaxLowerLayers {
		return nil, fmt.Errorf("%w: %d layers exceeds max %d", ErrTooManyLowerLayers, len(verifiedLayers), MaxLowerLayers)
	}

	idmapDirs := make([]string, len(verifiedLayers))
	for i, l := range verifiedLayers {
		rel := filepath.Join("idmap", fmt.Sprintf("%02d", i))
		target, err := m.ops.EnsureDirBeneath(cleanSandboxDir, rel, 0o755)
		if err != nil {
			_ = m.UnmountSandbox(context.WithoutCancel(ctx), req.SandboxID, cleanSandboxDir)
			return nil, fmt.Errorf("create idmap mountpoint %s: %w", rel, err)
		}
		idmapDirs[i] = target

		if err := m.recordMountIntent(ctx, DBMountRecord{
			SandboxID:   req.SandboxID,
			MountPoint:  target,
			MountKind:   KindIDMapLower,
			SourcePath:  l.DiffDir,
			LayerDigest: l.Digest,
			UIDBase:     req.UIDBase,
			Seq:         i,
			State:       StateMounting,
		}); err != nil {
			_ = m.UnmountSandbox(context.WithoutCancel(ctx), req.SandboxID, cleanSandboxDir)
			return nil, fmt.Errorf("record idmap mount intent: %w", err)
		}

		if err := m.ops.MountIDMapBind(ctx, l.DiffDir, target, req.UIDBase); err != nil {
			_ = m.UnmountSandbox(context.WithoutCancel(ctx), req.SandboxID, cleanSandboxDir)
			return nil, fmt.Errorf("idmap bind layer %d (%s): %w", i, l.Digest, err)
		}
		if err := m.updateMountState(ctx, target, StateMounted); err != nil {
			_ = m.UnmountSandbox(context.WithoutCancel(ctx), req.SandboxID, cleanSandboxDir)
			return nil, fmt.Errorf("mark idmap mount active: %w", err)
		}
	}

	// OverlayFS evaluates lowerdir left-to-right (topmost toolchain first, base last).
	lowerDirs := make([]string, 0, len(idmapDirs))
	for i := len(idmapDirs) - 1; i >= 0; i-- {
		lowerDirs = append(lowerDirs, idmapDirs[i])
	}

	optsStr, err := BuildOverlayOptions(lowerDirs, layout.UpperDir, layout.WorkDir)
	if err != nil {
		_ = m.UnmountSandbox(context.WithoutCancel(ctx), req.SandboxID, cleanSandboxDir)
		return nil, err
	}

	if err := m.recordMountIntent(ctx, DBMountRecord{
		SandboxID:   req.SandboxID,
		MountPoint:  layout.Rootfs,
		MountKind:   KindOverlay,
		SourcePath:  strings.Join(lowerDirs, ":"),
		LayerDigest: verifiedLayers[0].Digest,
		UIDBase:     req.UIDBase,
		Seq:         len(verifiedLayers),
		State:       StateMounting,
	}); err != nil {
		_ = m.UnmountSandbox(context.WithoutCancel(ctx), req.SandboxID, cleanSandboxDir)
		return nil, fmt.Errorf("record overlay mount intent: %w", err)
	}

	if err := m.ops.MountOverlay(layout.Rootfs, optsStr); err != nil {
		_ = m.UnmountSandbox(context.WithoutCancel(ctx), req.SandboxID, cleanSandboxDir)
		return nil, fmt.Errorf("mount overlay rootfs %s: %w", layout.Rootfs, err)
	}
	if err := m.updateMountState(ctx, layout.Rootfs, StateMounted); err != nil {
		_ = m.UnmountSandbox(context.WithoutCancel(ctx), req.SandboxID, cleanSandboxDir)
		return nil, fmt.Errorf("mark overlay mount active: %w", err)
	}

	return &MountedOverlay{
		SandboxID:   req.SandboxID,
		MergedDir:   layout.Rootfs,
		LowerDirs:   lowerDirs,
		IDMapDirs:   idmapDirs,
		Layers:      verifiedLayers,
		OptionsUsed: optsStr,
	}, nil
}

// UnmountSandbox idempotently unmounts all OverlayFS and idmapped lower bind mounts belonging to sandboxID
// (overlay first, idmapped lowers in reverse order) and clears sandbox_mounts rows.
// sandboxDir is optional when DB rows already list the mounts; providing it also cleans untracked live mounts under sandboxDir.
func (m *Manager) UnmountSandbox(ctx context.Context, sandboxID, sandboxDir string) error {
	if err := ValidateSandboxID(sandboxID); err != nil {
		return err
	}

	records, err := m.listDBMounts(ctx, sandboxID)
	if err != nil {
		return err
	}
	infoEntries, err := m.ops.ReadMountInfo()
	if err != nil {
		return fmt.Errorf("read mountinfo: %w", err)
	}
	mountedSet := make(map[string]bool, len(infoEntries))
	for _, e := range infoEntries {
		mountedSet[e.MountPoint] = true
	}

	type target struct {
		mountPoint string
		kind       MountKind
	}
	var ordered []target
	seen := make(map[string]struct{})
	// DB rows are sorted seq DESC (overlay highest seq first, idmap layers descending).
	for _, r := range records {
		if _, ok := seen[r.MountPoint]; !ok {
			seen[r.MountPoint] = struct{}{}
			ordered = append(ordered, target{mountPoint: r.MountPoint, kind: r.MountKind})
		}
	}

	var cleanSandboxDir string
	if strings.TrimSpace(sandboxDir) != "" {
		cleanSandboxDir = filepath.Clean(sandboxDir)
		rootfsTarget := filepath.Join(cleanSandboxDir, "rootfs")
		if mountedSet[rootfsTarget] {
			if _, ok := seen[rootfsTarget]; !ok {
				seen[rootfsTarget] = struct{}{}
				ordered = append([]target{{mountPoint: rootfsTarget, kind: KindOverlay}}, ordered...)
			}
		}
		idmapPrefix := filepath.Join(cleanSandboxDir, "idmap") + string(filepath.Separator)
		var extraIDMaps []string
		for _, e := range infoEntries {
			if strings.HasPrefix(e.MountPoint, idmapPrefix) {
				if _, ok := seen[e.MountPoint]; !ok {
					seen[e.MountPoint] = struct{}{}
					extraIDMaps = append(extraIDMaps, e.MountPoint)
				}
			}
		}
		slices.Sort(extraIDMaps)
		for i := len(extraIDMaps) - 1; i >= 0; i-- {
			ordered = append(ordered, target{mountPoint: extraIDMaps[i], kind: KindIDMapLower})
		}
	}

	if len(ordered) == 0 {
		return nil
	}

	if err := m.markSandboxUnmounting(ctx, sandboxID); err != nil {
		return err
	}

	var errs []error
	for _, t := range ordered {
		if mountedSet[t.mountPoint] {
			if err := m.ops.Unmount(t.mountPoint, true); err != nil {
				errs = append(errs, fmt.Errorf("unmount %s (%s): %w", t.mountPoint, t.kind, err))
				continue
			}
		}
		if t.kind == KindIDMapLower && cleanSandboxDir != "" {
			if rel, relErr := filepath.Rel(cleanSandboxDir, t.mountPoint); relErr == nil && !strings.HasPrefix(rel, "..") {
				_ = m.ops.RemoveDirBeneath(cleanSandboxDir, rel)
			}
		}
		if err := m.deleteMountRecord(ctx, t.mountPoint); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Reconcile unmounts all leftover mounts tracked in sandbox_mounts or live under sandboxesDir
// whose sandbox is not in activeSandboxIDs (crash-safe daemon startup recovery, R10).
func (m *Manager) Reconcile(ctx context.Context, sandboxesDir string, activeSandboxIDs map[string]bool) error {
	return m.ReconcileWithGuard(ctx, sandboxesDir, activeSandboxIDs, nil)
}

// ReconcileWithGuard performs overlay reconciliation while acquiring each candidate sandbox
// through acquireSweep (e.g., per-sandbox TryLock + state check) immediately before unmounting,
// skipping sandboxes whose lock or active lifecycle transition is owned concurrently.
func (m *Manager) ReconcileWithGuard(
	ctx context.Context,
	sandboxesDir string,
	activeSandboxIDs map[string]bool,
	acquireSweep func(sandboxID string) (unlock func(), ok bool),
) error {
	allRecords, err := m.listAllDBMounts(ctx)
	if err != nil {
		return err
	}
	bySandbox := make(map[string][]DBMountRecord)
	for _, r := range allRecords {
		if activeSandboxIDs != nil && activeSandboxIDs[r.SandboxID] {
			continue
		}
		bySandbox[r.SandboxID] = append(bySandbox[r.SandboxID], r)
	}

	var errs []error
	for sbID := range bySandbox {
		var unlock func()
		if acquireSweep != nil {
			var ok bool
			unlock, ok = acquireSweep(sbID)
			if !ok {
				continue
			}
		}
		var sbDir string
		if sandboxesDir != "" {
			sbDir = filepath.Join(filepath.Clean(sandboxesDir), sbID)
		}
		if err := m.UnmountSandbox(ctx, sbID, sbDir); err != nil {
			errs = append(errs, fmt.Errorf("reconcile sandbox %s: %w", sbID, err))
		}
		if unlock != nil {
			unlock()
		}
	}

	// Also sweep any live untracked mounts beneath sandboxesDir (e.g., crash before DB insert committed).
	if strings.TrimSpace(sandboxesDir) != "" {
		cleanRoot := filepath.Clean(sandboxesDir)
		infoEntries, err := m.ops.ReadMountInfo()
		if err != nil {
			errs = append(errs, fmt.Errorf("read mountinfo during reconcile: %w", err))
			return errors.Join(errs...)
		}
		prefix := cleanRoot + string(filepath.Separator)
		orphanSandboxes := make(map[string]struct{})
		for _, e := range infoEntries {
			if !strings.HasPrefix(e.MountPoint, prefix) {
				continue
			}
			rest := strings.TrimPrefix(e.MountPoint, prefix)
			parts := strings.Split(rest, string(filepath.Separator))
			if len(parts) < 2 {
				continue
			}
			sbID := parts[0]
			if activeSandboxIDs != nil && activeSandboxIDs[sbID] {
				continue
			}
			orphanSandboxes[sbID] = struct{}{}
		}
		for sbID := range orphanSandboxes {
			if ValidateSandboxID(sbID) != nil {
				continue
			}
			var unlock func()
			if acquireSweep != nil {
				var ok bool
				unlock, ok = acquireSweep(sbID)
				if !ok {
					continue
				}
			}
			if err := m.UnmountSandbox(ctx, sbID, filepath.Join(cleanRoot, sbID)); err != nil {
				errs = append(errs, fmt.Errorf("sweep untracked mounts for %s: %w", sbID, err))
			}
			if unlock != nil {
				unlock()
			}
		}
	}

	return errors.Join(errs...)
}

// ListSandboxMounts returns recorded SQLite mount entries for sandboxID ordered overlay-first.
func (m *Manager) ListSandboxMounts(ctx context.Context, sandboxID string) ([]DBMountRecord, error) {
	return m.listDBMounts(ctx, sandboxID)
}

func (m *Manager) recordMountIntent(ctx context.Context, rec DBMountRecord) error {
	if m.db == nil {
		return nil
	}
	now := time.Now().UTC().UnixNano()
	return m.db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO sandbox_mounts (
				sandbox_id, mount_point, mount_kind, source_path, layer_digest, uid_base, seq, state, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(mount_point) DO UPDATE SET
				sandbox_id = excluded.sandbox_id,
				mount_kind = excluded.mount_kind,
				source_path = excluded.source_path,
				layer_digest = excluded.layer_digest,
				uid_base = excluded.uid_base,
				seq = excluded.seq,
				state = excluded.state`,
			rec.SandboxID,
			rec.MountPoint,
			string(rec.MountKind),
			rec.SourcePath,
			rec.LayerDigest,
			rec.UIDBase,
			rec.Seq,
			string(rec.State),
			now,
		)
		return err
	})
}

func (m *Manager) updateMountState(ctx context.Context, mountPoint string, state MountState) error {
	if m.db == nil {
		return nil
	}
	_, err := m.db.DB().ExecContext(ctx, `UPDATE sandbox_mounts SET state = ? WHERE mount_point = ?`, string(state), mountPoint)
	return err
}

func (m *Manager) markSandboxUnmounting(ctx context.Context, sandboxID string) error {
	if m.db == nil {
		return nil
	}
	_, err := m.db.DB().ExecContext(ctx, `UPDATE sandbox_mounts SET state = ? WHERE sandbox_id = ?`, string(StateUnmounting), sandboxID)
	return err
}

func (m *Manager) deleteMountRecord(ctx context.Context, mountPoint string) error {
	if m.db == nil {
		return nil
	}
	_, err := m.db.DB().ExecContext(ctx, `DELETE FROM sandbox_mounts WHERE mount_point = ?`, mountPoint)
	return err
}

func (m *Manager) listDBMounts(ctx context.Context, sandboxID string) ([]DBMountRecord, error) {
	if m.db == nil {
		return nil, nil
	}
	rows, err := m.db.DB().QueryContext(ctx, `
		SELECT id, sandbox_id, mount_point, mount_kind, source_path, layer_digest, uid_base, seq, state, created_at
		FROM sandbox_mounts
		WHERE sandbox_id = ?
		ORDER BY seq DESC, id DESC`, sandboxID)
	if err != nil {
		return nil, fmt.Errorf("query sandbox mounts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanMountRows(rows)
}

func (m *Manager) listAllDBMounts(ctx context.Context) ([]DBMountRecord, error) {
	if m.db == nil {
		return nil, nil
	}
	rows, err := m.db.DB().QueryContext(ctx, `
		SELECT id, sandbox_id, mount_point, mount_kind, source_path, layer_digest, uid_base, seq, state, created_at
		FROM sandbox_mounts
		ORDER BY sandbox_id ASC, seq DESC, id DESC`)
	if err != nil {
		return nil, fmt.Errorf("query all sandbox mounts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanMountRows(rows)
}

func scanMountRows(rows *sql.Rows) ([]DBMountRecord, error) {
	var out []DBMountRecord
	for rows.Next() {
		var r DBMountRecord
		var kindStr, stateStr string
		var uidBase int64
		var createdNS int64
		if err := rows.Scan(&r.ID, &r.SandboxID, &r.MountPoint, &kindStr, &r.SourcePath, &r.LayerDigest, &uidBase, &r.Seq, &stateStr, &createdNS); err != nil {
			return nil, fmt.Errorf("scan sandbox mount row: %w", err)
		}
		r.MountKind = MountKind(kindStr)
		r.State = MountState(stateStr)
		if uidBase > 0 {
			r.UIDBase = uint32(uidBase) // #nosec G115 -- validated positive uid range
		}
		r.CreatedAt = time.Unix(0, createdNS).UTC()
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sandbox mounts: %w", err)
	}
	return out, nil
}

// ParseMountInfo parses Linux /proc/self/mountinfo content into MountInfoEntry records.
func ParseMountInfo(raw string) []MountInfoEntry {
	var out []MountInfoEntry
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		sep := slices.Index(fields, "-")
		if sep < 6 || sep+3 > len(fields) {
			continue
		}
		mountOpts := strings.Split(fields[5], ",")
		var optFields []string
		if sep > 6 {
			optFields = fields[6:sep]
		}
		idmapped := slices.Contains(mountOpts, "idmapped")
		if !idmapped {
			for _, of := range optFields {
				if strings.HasPrefix(of, "idmapped") {
					idmapped = true
					break
				}
			}
		}
		out = append(out, MountInfoEntry{
			MountID:    fields[0],
			MountPoint: unescapeOctal(fields[4]),
			Options:    fields[5],
			FSType:     fields[sep+1],
			Source:     unescapeOctal(fields[sep+2]),
			IDMapped:   idmapped,
		})
	}
	return out
}

func unescapeOctal(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] >= '0' && s[i+1] <= '7' && s[i+2] >= '0' && s[i+2] <= '7' && s[i+3] >= '0' && s[i+3] <= '7' {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
