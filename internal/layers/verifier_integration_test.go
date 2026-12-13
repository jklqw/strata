//go:build integration && linux

package layers_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
)

func TestPreMountLayerVerificationAndTamperRefusalLiveVM(t *testing.T) {
	h := testharness.Require(t)
	ctx := context.Background()

	dataRoot := os.Getenv("STRATA_DATA_DIR")
	if dataRoot == "" {
		dataRoot = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(dataRoot, "strata-s027-itest-*")
	if err != nil {
		t.Fatalf("mkdtemp under %s: %v", dataRoot, err)
	}
	defer func() {
		_ = exec.CommandContext(context.Background(), "chmod", "-R", "u+rwX", workRoot).Run()
		_ = os.RemoveAll(workRoot)
	}()

	db, err := store.Open(ctx, filepath.Join(workRoot, "strata.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	bus := events.NewBus(db, 100)
	ls, err := layers.NewStore(layers.Options{
		LayersDir: filepath.Join(workRoot, "layers"),
		TmpDir:    filepath.Join(workRoot, "tmp"),
		DB:        db,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	makeVerifier := func() *layers.MountVerifier {
		return layers.NewMountVerifier(ls, func(cbCtx context.Context, digest string, verifyErr error) {
			payload, _ := json.Marshal(map[string]string{
				"layer_digest": digest,
				"error":        verifyErr.Error(),
			})
			_, _ = bus.Publish(cbCtx, events.Event{
				Type:    events.EventLayerTampered,
				Payload: payload,
			})
		})
	}

	// Build and seal real 0:0 0555 base + toolchain layers on XFS.
	stBase, err := ls.NewStage("base")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(stBase.DiffDir, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(stBase.DiffDir, "etc", "strata-base"), []byte("ubuntu-24.04\n"), 0o644)
	baseMeta, err := ls.Seal(ctx, stBase, layers.SealInput{Name: "base", Version: "1.0.0", Kind: layers.KindBase})
	if err != nil {
		t.Fatal(err)
	}

	stTC, err := ls.NewStage("probe-tc")
	if err != nil {
		t.Fatal(err)
	}
	tcBinRel := filepath.Join("opt", "strata", "toolchains", "probe", "bin", "probe")
	_ = os.MkdirAll(filepath.Dir(filepath.Join(stTC.DiffDir, tcBinRel)), 0o755)
	_ = os.WriteFile(filepath.Join(stTC.DiffDir, tcBinRel), []byte("healthy-v1\n"), 0o755)
	tcMeta, err := ls.Seal(ctx, stTC, layers.SealInput{Name: "probe", Version: "1.0.0", Kind: layers.KindToolchain})
	if err != nil {
		t.Fatal(err)
	}

	// First mount after daemon start succeeds, mounts OverlayFS cleanly, and caches subsequent mounts.
	v1 := makeVerifier()
	stack, err := v1.VerifyStackBeforeMount(ctx, []string{baseMeta.Digest, tcMeta.Digest})
	if err != nil {
		t.Fatalf("VerifyStackBeforeMount healthy: %v", err)
	}
	if _, err := v1.VerifyStackBeforeMount(ctx, []string{baseMeta.Digest, tcMeta.Digest}); err != nil {
		t.Fatalf("VerifyStackBeforeMount cached: %v", err)
	}
	if v1.VerifyCalls() != 2 || v1.CacheHits() != 2 {
		t.Fatalf("unexpected verify/cache counts: %d/%d", v1.VerifyCalls(), v1.CacheHits())
	}

	upper := filepath.Join(workRoot, "upper")
	work := filepath.Join(workRoot, "work")
	merged := filepath.Join(workRoot, "merged")
	for _, d := range []string{upper, work, merged} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ovlOpts := "lowerdir=" + strings.Join(layers.LowerDirs(stack), ":") + ",upperdir=" + upper + ",workdir=" + work + ",redirect_dir=off,metacopy=off,index=off,xino=off"
	if out, err := exec.CommandContext(ctx, "mount", "-t", "overlay", "overlay", "-o", ovlOpts, merged).CombinedOutput(); err != nil {
		t.Fatalf("mount verified overlay stack: %v: %s", err, string(out))
	}
	gotBody, err := os.ReadFile(filepath.Join(merged, tcBinRel))
	if err != nil || string(gotBody) != "healthy-v1\n" {
		t.Fatalf("unexpected overlay file read: err=%v body=%q", err, string(gotBody))
	}
	if out, err := exec.CommandContext(ctx, "umount", merged).CombinedOutput(); err != nil {
		t.Fatalf("umount overlay: %v: %s", err, string(out))
	}

	// Benign ctime-only change on XFS (hardlink+unlink by backup/defrag tool) must fall back to
	// VerifyFull, refresh .sealed, emit a warning, and NOT fail or publish EventLayerTampered.
	tcDiff, _ := ls.DiffDir(tcMeta.Digest)
	time.Sleep(5 * time.Millisecond)
	xfsLink := filepath.Join(workRoot, "tmp", "ctime-hardlink")
	if err := os.Link(filepath.Join(tcDiff, tcBinRel), xfsLink); err != nil {
		t.Fatalf("hardlink XFS layer file: %v", err)
	}
	if err := os.Remove(xfsLink); err != nil {
		t.Fatalf("remove XFS hardlink: %v", err)
	}

	var warnCount int
	vCtime := makeVerifier().SetWarnCallback(func(_ context.Context, digest, _ string) {
		if digest == tcMeta.Digest {
			warnCount++
		}
	})
	if _, err := vCtime.VerifyStackBeforeMount(ctx, []string{baseMeta.Digest, tcMeta.Digest}); err != nil {
		t.Fatalf("expected ctime-only XFS change to pass VerifyFull fallback, got: %v", err)
	}
	if vCtime.FullVerifyFallbacks() != 1 || warnCount != 1 {
		t.Fatalf("expected 1 fallback & warning on XFS ctime change, got fallbacks=%d warns=%d", vCtime.FullVerifyFallbacks(), warnCount)
	}
	vAfterRefresh := makeVerifier()
	if _, err := vAfterRefresh.VerifyStackBeforeMount(ctx, []string{baseMeta.Digest, tcMeta.Digest}); err != nil {
		t.Fatalf("post-refresh mount verification failed: %v", err)
	}
	if vAfterRefresh.FullVerifyFallbacks() != 0 {
		t.Fatalf("expected refreshed .sealed marker to pass VerifyFast with 0 fallbacks, got %d", vAfterRefresh.FullVerifyFallbacks())
	}

	// Simulate post-restart disk tampering inside the sealed 0555 toolchain layer on XFS.
	tcBinDir := filepath.Dir(filepath.Join(tcDiff, tcBinRel))
	time.Sleep(5 * time.Millisecond)
	_ = os.Chmod(tcBinDir, 0o755)
	_ = os.Chmod(filepath.Join(tcDiff, tcBinRel), 0o755)
	if err := os.WriteFile(filepath.Join(tcDiff, tcBinRel), []byte("tampered!\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(tcBinDir, 0o555)

	vRestarted := makeVerifier()
	if _, err := vRestarted.VerifyStackBeforeMount(ctx, []string{baseMeta.Digest, tcMeta.Digest}); !errors.Is(err, layers.ErrTampered) {
		t.Fatalf("expected ErrTampered on tampered XFS layer mount after daemon restart, got %v", err)
	}

	evs, err := bus.ListSince(ctx, 0, events.Filter{TypePrefix: events.EventLayerTampered})
	if err != nil {
		t.Fatalf("ListSince events: %v", err)
	}
	if len(evs) != 1 || !strings.Contains(string(evs[0].Payload), tcMeta.Digest) {
		t.Fatalf("expected 1 persisted %s event for %s, got %+v", events.EventLayerTampered, tcMeta.Digest, evs)
	}

	h.AssertClean(t)
}
