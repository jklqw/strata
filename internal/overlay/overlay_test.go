package overlay_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/store"
)

type fakeMountOps struct {
	mu           sync.Mutex
	mounted      map[string]overlay.MountInfoEntry
	mountOrder   []string
	unmountOrder []string
	failOnIDMap  int // 1-indexed failure trigger
	failOverlay  bool
	idmapCount   int
}

func newFakeMountOps() *fakeMountOps {
	return &fakeMountOps{
		mounted: make(map[string]overlay.MountInfoEntry),
	}
}

func (f *fakeMountOps) EnsureLayout(sandboxDir string) (overlay.LayoutPaths, error) {
	upper, err := f.EnsureDirBeneath(sandboxDir, "upper", 0o755)
	if err != nil {
		return overlay.LayoutPaths{}, err
	}
	work, err := f.EnsureDirBeneath(sandboxDir, "work", 0o755)
	if err != nil {
		return overlay.LayoutPaths{}, err
	}
	rootfs, err := f.EnsureDirBeneath(sandboxDir, "rootfs", 0o755)
	if err != nil {
		return overlay.LayoutPaths{}, err
	}
	idmapDir, err := f.EnsureDirBeneath(sandboxDir, "idmap", 0o755)
	if err != nil {
		return overlay.LayoutPaths{}, err
	}
	return overlay.LayoutPaths{
		UpperDir: upper,
		WorkDir:  work,
		Rootfs:   rootfs,
		IDMapDir: idmapDir,
	}, nil
}

func (f *fakeMountOps) EnsureDirBeneath(rootDir, rel string, mode uint32) (string, error) {
	if strings.Contains(rel, "..") || filepath.IsAbs(rel) {
		return "", overlay.ErrInvalidSpec
	}
	target := filepath.Join(rootDir, rel)
	if err := os.MkdirAll(target, os.FileMode(mode)); err != nil {
		return "", err
	}
	return target, nil
}

func (f *fakeMountOps) RemoveDirBeneath(rootDir, rel string) error {
	return os.Remove(filepath.Join(rootDir, rel))
}

func (f *fakeMountOps) MountIDMapBind(_ context.Context, sourceDir, targetDir string, uidBase uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.idmapCount++
	if f.failOnIDMap > 0 && f.idmapCount == f.failOnIDMap {
		return fmt.Errorf("injected idmap bind failure on %s", targetDir)
	}
	f.mounted[targetDir] = overlay.MountInfoEntry{
		MountPoint: targetDir,
		Source:     sourceDir,
		FSType:     "xfs",
		Options:    fmt.Sprintf("rw,uid_base=%d", uidBase),
		IDMapped:   true,
	}
	f.mountOrder = append(f.mountOrder, targetDir)
	return nil
}

func (f *fakeMountOps) MountOverlay(mergedDir, opts string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOverlay {
		return errors.New("injected overlay mount failure")
	}
	f.mounted[mergedDir] = overlay.MountInfoEntry{
		MountPoint: mergedDir,
		Source:     "overlay",
		FSType:     "overlay",
		Options:    opts,
	}
	f.mountOrder = append(f.mountOrder, mergedDir)
	return nil
}

func (f *fakeMountOps) Unmount(targetDir string, _ bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.mounted, targetDir)
	f.unmountOrder = append(f.unmountOrder, targetDir)
	return nil
}

func (f *fakeMountOps) ReadMountInfo() ([]overlay.MountInfoEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]overlay.MountInfoEntry, 0, len(f.mounted))
	for _, v := range f.mounted {
		out = append(out, v)
	}
	return out, nil
}

func setupTestRegistry(t *testing.T) (*layers.Store, *images.Registry, *layers.MountVerifier, *store.Store, string) {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	reqRoot := false

	st, err := store.Open(ctx, filepath.Join(root, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ls, err := layers.NewStore(layers.Options{
		LayersDir:        filepath.Join(root, "layers"),
		TmpDir:           filepath.Join(root, "tmp"),
		DB:               st,
		RequireRootOwner: &reqRoot,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})

	verifier := layers.NewMountVerifier(ls, nil)
	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(root, "images"),
		LayerStore: ls,
		DB:         st,
		Verifier:   verifier,
	})
	if err != nil {
		t.Fatal(err)
	}

	seal := func(name, version string, kind layers.Kind, rel, body string) layers.Meta {
		stg, err := ls.NewStage(name)
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(stg.DiffDir, rel)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		m, err := ls.Seal(ctx, stg, layers.SealInput{Name: name, Version: version, Kind: kind})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	base := seal("ubuntu-24.04", "1.0.0", layers.KindBase, "etc/os-release", "24.04\n")
	_ = seal("go", "1.27.4", layers.KindToolchain, "opt/strata/toolchains/go/bin/go", "go1.27.4\n")
	_ = seal("rust", "1.100.1", layers.KindToolchain, "opt/strata/toolchains/rust/bin/rustc", "rustc\n")

	if _, err := reg.Register(ctx, images.RegisterInput{
		Name:         "ubuntu-24.04",
		Version:      "1.0.0",
		LayerDigests: []string{base.Digest},
	}); err != nil {
		t.Fatal(err)
	}
	return ls, reg, verifier, st, root
}

func TestBuildOverlayOptionsValidationAndPageLimit(t *testing.T) {
	t.Parallel()

	opts, err := overlay.BuildOverlayOptions(
		[]string{"/var/lib/strata/sandboxes/sb1/idmap/01", "/var/lib/strata/sandboxes/sb1/idmap/00"},
		"/var/lib/strata/sandboxes/sb1/upper",
		"/var/lib/strata/sandboxes/sb1/work",
	)
	if err != nil {
		t.Fatalf("BuildOverlayOptions failed: %v", err)
	}
	wantSub := "lowerdir=/var/lib/strata/sandboxes/sb1/idmap/01:/var/lib/strata/sandboxes/sb1/idmap/00," +
		"upperdir=/var/lib/strata/sandboxes/sb1/upper,workdir=/var/lib/strata/sandboxes/sb1/work," +
		"redirect_dir=off,metacopy=off,index=off,xino=off"
	if opts != wantSub {
		t.Fatalf("opts = %q, want %q", opts, wantSub)
	}

	// Reject delimiter injection (',' or ':').
	if _, err := overlay.BuildOverlayOptions([]string{"/tmp/bad,dir"}, "/tmp/u", "/tmp/w"); !errors.Is(err, overlay.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for comma in lowerdir, got %v", err)
	}
	if _, err := overlay.BuildOverlayOptions([]string{"/tmp/bad:dir"}, "/tmp/u", "/tmp/w"); !errors.Is(err, overlay.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for colon in lowerdir, got %v", err)
	}

	// Reject > MaxLowerLayers.
	var eleven []string
	for i := 0; i < overlay.MaxLowerLayers+1; i++ {
		eleven = append(eleven, fmt.Sprintf("/var/lib/strata/l%02d", i))
	}
	if _, err := overlay.BuildOverlayOptions(eleven, "/tmp/u", "/tmp/w"); !errors.Is(err, overlay.ErrTooManyLowerLayers) {
		t.Fatalf("expected ErrTooManyLowerLayers for 11 layers, got %v", err)
	}

	// Reject exceeding MaxMountOptionsBytes (4095).
	longSeg := strings.Repeat("a", 500)
	longLowers := make([]string, 0, 9)
	for i := 0; i < 9; i++ {
		longLowers = append(longLowers, fmt.Sprintf("/%s/%d", longSeg, i))
	}
	if _, err := overlay.BuildOverlayOptions(longLowers, "/tmp/u", "/tmp/w"); !errors.Is(err, overlay.ErrMountOptionsTooLong) {
		t.Fatalf("expected ErrMountOptionsTooLong when > 4095 bytes, got %v", err)
	}
}

func TestMountPrecedenceDBTrackingRollbackAndReconcile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ls, reg, verifier, st, root := setupTestRegistry(t)
	ops := newFakeMountOps()

	mgr, err := overlay.NewManager(overlay.Options{
		Registry: reg,
		DB:       st,
		Ops:      ops,
	})
	if err != nil {
		t.Fatal(err)
	}

	sbDir := filepath.Join(root, "sandboxes", "sb_01")
	if err := os.MkdirAll(sbDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Invalid sandbox ID rejected before touching anything.
	if _, err := mgr.Mount(ctx, overlay.MountRequest{
		SandboxID:  "../escape",
		SandboxDir: sbDir,
		ImageRef:   "ubuntu-24.04@1.0.0",
		UIDBase:    200000,
	}); !errors.Is(err, overlay.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for traversal sandbox id, got %v", err)
	}

	// 2. Mount base + 2 toolchains: verify lowerdir order (toolchains topmost, base last).
	mounted, err := mgr.Mount(ctx, overlay.MountRequest{
		SandboxID:  "sb_01",
		SandboxDir: sbDir,
		ImageRef:   "ubuntu-24.04@1.0.0",
		Toolchains: []string{"go", "rust"},
		UIDBase:    200000,
	})
	if err != nil {
		t.Fatalf("Mount failed: %v", err)
	}
	wantLowers := []string{
		filepath.Join(sbDir, "idmap", "02"),
		filepath.Join(sbDir, "idmap", "01"),
		filepath.Join(sbDir, "idmap", "00"),
	}
	if !slices.Equal(mounted.LowerDirs, wantLowers) {
		t.Fatalf("LowerDirs = %v, want %v (topmost toolchain first, base last)", mounted.LowerDirs, wantLowers)
	}

	// Verify DB tracked all 4 mounts (3 idmap_lower + 1 overlay) in mounted state.
	dbRecs, err := mgr.ListSandboxMounts(ctx, "sb_01")
	if err != nil {
		t.Fatal(err)
	}
	if len(dbRecs) != 4 || dbRecs[0].MountKind != overlay.KindOverlay {
		t.Fatalf("unexpected DB mount records: %+v", dbRecs)
	}
	for _, r := range dbRecs {
		if r.State != overlay.StateMounted {
			t.Fatalf("expected state=mounted for %s, got %s", r.MountPoint, r.State)
		}
	}

	// 3. Unmount must detach overlay BEFORE idmapped lower mounts, then be idempotent on repeat call.
	ops.unmountOrder = nil
	if err := mgr.UnmountSandbox(ctx, "sb_01", sbDir); err != nil {
		t.Fatalf("UnmountSandbox failed: %v", err)
	}
	if len(ops.unmountOrder) != 4 || ops.unmountOrder[0] != filepath.Join(sbDir, "rootfs") {
		t.Fatalf("expected rootfs unmounted first, got order %v", ops.unmountOrder)
	}
	if err := mgr.UnmountSandbox(ctx, "sb_01", sbDir); err != nil {
		t.Fatalf("idempotent second UnmountSandbox failed: %v", err)
	}
	if dbRecs, _ := mgr.ListSandboxMounts(ctx, "sb_01"); len(dbRecs) != 0 {
		t.Fatalf("expected DB mount records deleted after unmount, got %+v", dbRecs)
	}

	// 4. Failure on layer #2 idmap bind must roll back layer #1 cleanly leaving zero mounts and zero DB rows.
	ops.idmapCount = 0
	ops.failOnIDMap = 2
	if _, err := mgr.Mount(ctx, overlay.MountRequest{
		SandboxID:  "sb_01",
		SandboxDir: sbDir,
		ImageRef:   "ubuntu-24.04@1.0.0",
		Toolchains: []string{"go", "rust"},
		UIDBase:    200000,
	}); err == nil {
		t.Fatal("expected error when 2nd idmap bind fails")
	}
	ops.failOnIDMap = 0
	if live, _ := ops.ReadMountInfo(); len(live) != 0 {
		t.Fatalf("expected 0 mounts after rollback, got %+v", live)
	}
	if dbRecs, _ := mgr.ListSandboxMounts(ctx, "sb_01"); len(dbRecs) != 0 {
		t.Fatalf("expected 0 DB mount rows after rollback, got %+v", dbRecs)
	}

	// 5. Reconcile cleans orphaned mounts while keeping active sandboxes intact.
	ops.failOverlay = false
	if _, err := mgr.Mount(ctx, overlay.MountRequest{
		SandboxID:  "sb_01",
		SandboxDir: sbDir,
		ImageRef:   "ubuntu-24.04@1.0.0",
		UIDBase:    200000,
	}); err != nil {
		t.Fatal(err)
	}
	sb2Dir := filepath.Join(root, "sandboxes", "sb_02")
	_ = os.MkdirAll(sb2Dir, 0o755)
	if _, err := mgr.Mount(ctx, overlay.MountRequest{
		SandboxID:  "sb_02",
		SandboxDir: sb2Dir,
		ImageRef:   "ubuntu-24.04@1.0.0",
		UIDBase:    265536,
	}); err != nil {
		t.Fatal(err)
	}

	if err := mgr.Reconcile(ctx, filepath.Join(root, "sandboxes"), map[string]bool{"sb_02": true}); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if recs, _ := mgr.ListSandboxMounts(ctx, "sb_01"); len(recs) != 0 {
		t.Fatalf("expected sb_01 reconciled away, got %+v", recs)
	}
	if recs, _ := mgr.ListSandboxMounts(ctx, "sb_02"); len(recs) != 2 {
		t.Fatalf("expected active sb_02 kept with 2 mounts, got %+v", recs)
	}
	_ = mgr.UnmountSandbox(ctx, "sb_02", sb2Dir)

	// 6. Tampered layer is refused before any mount occurs.
	rustTC, err := reg.ResolveToolchain(ctx, "rust")
	if err != nil {
		t.Fatal(err)
	}
	rustDiff, _ := ls.DiffDir(rustTC.Digest)
	rustBin := filepath.Join(rustDiff, "opt/strata/toolchains/rust/bin/rustc")
	_ = os.Chmod(rustBin, 0o755)
	if err := os.WriteFile(rustBin, []byte("evil\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	verifier.Reset()

	if _, err := mgr.Mount(ctx, overlay.MountRequest{
		SandboxID:  "sb_01",
		SandboxDir: sbDir,
		ImageRef:   "ubuntu-24.04@1.0.0",
		Toolchains: []string{"rust"},
		UIDBase:    200000,
	}); !errors.Is(err, layers.ErrTampered) {
		t.Fatalf("expected ErrTampered when mounting tampered layer, got %v", err)
	}
	if live, _ := ops.ReadMountInfo(); len(live) != 0 {
		t.Fatalf("expected 0 mounts on tamper refusal, got %+v", live)
	}
}
