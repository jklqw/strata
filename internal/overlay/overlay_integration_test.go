//go:build integration && linux

package overlay_test

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
)

func TestOverlayManagerRealXFSLiveVM(t *testing.T) {
	h := testharness.Require(t)
	ctx := context.Background()

	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-overlay-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(workRoot, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
		_ = os.RemoveAll(workRoot)
	})

	st, err := store.Open(ctx, filepath.Join(workRoot, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ls, err := layers.NewStore(layers.Options{
		LayersDir: filepath.Join(workRoot, "layers"),
		TmpDir:    filepath.Join(workRoot, "tmp"),
		DB:        st,
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier := layers.NewMountVerifier(ls, nil)
	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(workRoot, "images"),
		LayerStore: ls,
		DB:         st,
		Verifier:   verifier,
	})
	if err != nil {
		t.Fatal(err)
	}

	seal := func(name, version string, kind layers.Kind, files map[string]string) layers.Meta {
		stg, sErr := ls.NewStage(name)
		if sErr != nil {
			t.Fatal(sErr)
		}
		for rel, body := range files {
			p := filepath.Join(stg.DiffDir, rel)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		meta, sErr := ls.Seal(ctx, stg, layers.SealInput{Name: name, Version: version, Kind: kind})
		if sErr != nil {
			t.Fatal(sErr)
		}
		return meta
	}

	base := seal("ubuntu-24.04", "1.0.0", layers.KindBase, map[string]string{
		"etc/os-release": "Ubuntu 24.04\n",
		"etc/shared.txt": "from-base\n",
	})
	_ = seal("demo-tc", "1.0.0", layers.KindToolchain, map[string]string{
		"opt/strata/toolchains/demo-tc/bin/hello": "hello-tc\n",
		"etc/shared.txt": "from-toolchain\n",
	})
	if _, err := reg.Register(ctx, images.RegisterInput{
		Name:         "ubuntu-24.04",
		Version:      "1.0.0",
		LayerDigests: []string{base.Digest},
	}); err != nil {
		t.Fatal(err)
	}

	mgr, err := overlay.NewManager(overlay.Options{
		Registry: reg,
		DB:       st,
	})
	if err != nil {
		t.Fatal(err)
	}

	sbDir := filepath.Join(workRoot, "sandboxes", "sb_live_01")
	if err := os.MkdirAll(sbDir, 0o711); err != nil {
		t.Fatal(err)
	}
	const uidBase = uint32(200000)
	// Pre-chown upper and work to uidBase per ADR-0003 / S007 findings.
	for _, d := range []string{"upper", "work", "rootfs", "idmap"} {
		p := filepath.Join(sbDir, d)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if d == "upper" || d == "work" {
			if err := os.Chown(p, int(uidBase), int(uidBase)); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Cleanup(func() {
		_ = mgr.UnmountSandbox(context.Background(), "sb_live_01", sbDir)
	})

	mounted, err := mgr.Mount(ctx, overlay.MountRequest{
		SandboxID:  "sb_live_01",
		SandboxDir: sbDir,
		ImageRef:   "ubuntu-24.04@1.0.0",
		Toolchains: []string{"demo-tc"},
		UIDBase:    uidBase,
	})
	if err != nil {
		t.Fatalf("Mount failed: %v", err)
	}

	// Verify idmapping shifted base file UID/GID to 200000 without mutating stored layer.
	info, err := os.Stat(filepath.Join(mounted.MergedDir, "etc/os-release"))
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	if stat.Uid != uidBase || stat.Gid != uidBase {
		t.Fatalf("merged etc/os-release uid:gid = %d:%d, want %d:%d", stat.Uid, stat.Gid, uidBase, uidBase)
	}

	// Verify toolchain layer takes precedence over base layer.
	sharedRaw, err := os.ReadFile(filepath.Join(mounted.MergedDir, "etc/shared.txt"))
	if err != nil || string(sharedRaw) != "from-toolchain\n" {
		t.Fatalf("merged etc/shared.txt = %q (err=%v), want from-toolchain", string(sharedRaw), err)
	}

	// Write a file into merged rootfs and confirm it lands in upper/, not lower.
	if err := os.WriteFile(filepath.Join(mounted.MergedDir, "etc/new.txt"), []byte("upper-write\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(sbDir, "upper/etc/new.txt")); err != nil {
		t.Fatalf("expected write to appear in upper/etc/new.txt: %v", err)
	}

	// Lazy-safe unmount test: hold an open file inside mergedDir while unmounting.
	busyFile, err := os.Open(filepath.Join(mounted.MergedDir, "etc/os-release"))
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.UnmountSandbox(ctx, "sb_live_01", sbDir); err != nil {
		_ = busyFile.Close()
		t.Fatalf("lazy-safe UnmountSandbox failed while file open: %v", err)
	}
	_ = busyFile.Close()

	// Idempotent second unmount must succeed cleanly.
	if err := mgr.UnmountSandbox(ctx, "sb_live_01", sbDir); err != nil {
		t.Fatalf("second idempotent UnmountSandbox failed: %v", err)
	}

	// Remount and prove crash Reconcile tears everything down when sandbox is absent from active set.
	if _, err := mgr.Mount(ctx, overlay.MountRequest{
		SandboxID:  "sb_live_01",
		SandboxDir: sbDir,
		ImageRef:   "ubuntu-24.04@1.0.0",
		Toolchains: []string{"demo-tc"},
		UIDBase:    uidBase,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Reconcile(ctx, filepath.Join(workRoot, "sandboxes"), nil); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}

	h.AssertClean(t)
}
