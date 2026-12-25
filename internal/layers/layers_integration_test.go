//go:build integration

package layers_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/testharness"
)

func TestLayerStoreRootOwnershipIDMapOverlayAndTamperLiveVM(t *testing.T) {
	_ = testharness.Require(t)

	dataRoot := os.Getenv("STRATA_DATA_DIR")
	if dataRoot == "" {
		dataRoot = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(dataRoot, "strata-s021-itest-*")
	if err != nil {
		t.Fatalf("mkdtemp under %s: %v", dataRoot, err)
	}
	defer func() {
		_ = exec.CommandContext(context.Background(), "chmod", "-R", "u+rwX", workRoot).Run()
		_ = os.RemoveAll(workRoot)
	}()

	ls, err := layers.NewStore(layers.Options{
		LayersDir: filepath.Join(workRoot, "layers"),
		TmpDir:    filepath.Join(workRoot, "tmp"),
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	ctx := context.Background()
	st, err := ls.NewStage("vm-base")
	if err != nil {
		t.Fatalf("NewStage: %v", err)
	}
	etcDir := filepath.Join(st.DiffDir, "etc")
	binDir := filepath.Join(st.DiffDir, "usr", "bin")
	for _, d := range []string{etcDir, binDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	shadow := filepath.Join(etcDir, "shadow")
	if err := os.WriteFile(shadow, []byte("root:*:19000:0:99999:7:::\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(shadow, 0, 42); err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(binDir, "probe")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lsetxattr(tool, "user.strata.layer", []byte("s021"), 0); err != nil {
		t.Fatalf("Lsetxattr on XFS: %v", err)
	}

	meta, err := ls.Seal(ctx, st, layers.SealInput{
		Name:    "vm-probe",
		Version: "1.0.0",
		Kind:    layers.KindBase,
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	diffDir, err := ls.DiffDir(meta.Digest)
	if err != nil {
		t.Fatal(err)
	}
	dinfo, err := os.Lstat(diffDir)
	if err != nil {
		t.Fatal(err)
	}
	dst := dinfo.Sys().(*syscall.Stat_t)
	if dst.Uid != 0 || dst.Gid != 0 || dinfo.Mode().Perm() != 0o555 {
		t.Fatalf("expected 0:0 mode 0555 diffDir, got %d:%d %v", dst.Uid, dst.Gid, dinfo.Mode().Perm())
	}

	if _, err := ls.VerifyFast(ctx, meta.Digest); err != nil {
		t.Fatalf("VerifyFast: %v", err)
	}
	if _, err := ls.VerifyFull(ctx, meta.Digest); err != nil {
		t.Fatalf("VerifyFull: %v", err)
	}

	// Verify real kernel idmapped bind mount + OverlayFS over the sealed immutable diff/.
	lowerIDMap := filepath.Join(workRoot, "lower-idmap")
	upper := filepath.Join(workRoot, "upper")
	work := filepath.Join(workRoot, "work")
	merged := filepath.Join(workRoot, "rootfs")
	for _, d := range []string{lowerIDMap, upper, work, merged} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(upper, 200000, 200000); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(work, 200000, 200000); err != nil {
		t.Fatal(err)
	}

	if out, err := exec.CommandContext(ctx, "mount", "--bind", "-o", "X-mount.idmap=0:200000:65536", diffDir, lowerIDMap).CombinedOutput(); err != nil {
		t.Fatalf("mount idmapped lower: %v (%s)", err, string(out))
	}
	defer func() {
		_, _ = exec.CommandContext(context.Background(), "umount", lowerIDMap).CombinedOutput()
	}()

	ovlOpts := "lowerdir=" + lowerIDMap + ",upperdir=" + upper + ",workdir=" + work + ",redirect_dir=off,metacopy=off,index=off,xino=off"
	if out, err := exec.CommandContext(ctx, "mount", "-t", "overlay", "overlay", "-o", ovlOpts, merged).CombinedOutput(); err != nil {
		t.Fatalf("mount overlay: %v (%s)", err, string(out))
	}
	defer func() {
		_, _ = exec.CommandContext(context.Background(), "umount", merged).CombinedOutput()
	}()

	mappedShadow, err := os.Lstat(filepath.Join(merged, "etc/shadow"))
	if err != nil {
		t.Fatalf("stat idmapped overlay etc/shadow: %v", err)
	}
	mst := mappedShadow.Sys().(*syscall.Stat_t)
	if mst.Uid != 200000 || mst.Gid != 200042 {
		t.Fatalf("expected mapped uid=200000 gid=200042, got %d:%d", mst.Uid, mst.Gid)
	}
	mergedRootInfo, err := os.Lstat(merged)
	if err != nil {
		t.Fatal(err)
	}
	if mergedRootInfo.Mode().Perm() != 0o755 {
		t.Logf("merged overlay rootfs mode=%v", mergedRootInfo.Mode().Perm())
	}

	// Unmount before tamper negative verification.
	if out, err := exec.CommandContext(ctx, "umount", merged).CombinedOutput(); err != nil {
		t.Fatalf("umount merged: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.CommandContext(ctx, "umount", lowerIDMap).CombinedOutput(); err != nil {
		t.Fatalf("umount lower-idmap: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// Simulate post-seal byte tamper + verify refusal.
	time.Sleep(5 * time.Millisecond)
	sealedShadow := filepath.Join(diffDir, "etc/shadow")
	if err := os.Chmod(sealedShadow, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sealedShadow, []byte("root:x:19000:0:99999:7:::\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ls.VerifyFast(ctx, meta.Digest); !errors.Is(err, layers.ErrTampered) {
		t.Fatalf("expected VerifyFast ErrTampered on tampered XFS layer, got %v (uid=%s)", err, strconv.FormatUint(uint64(os.Geteuid()), 10))
	}
	if _, err := ls.VerifyFull(ctx, meta.Digest); !errors.Is(err, layers.ErrTampered) {
		t.Fatalf("expected VerifyFull ErrTampered on tampered XFS layer, got %v", err)
	}
}
