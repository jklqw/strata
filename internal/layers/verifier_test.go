package layers_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/layers"
)

func TestMountVerifierFirstMountCacheConcurrencyAndRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ls, _ := openTestLayerStore(t, false)

	st, err := ls.NewStage("base")
	if err != nil {
		t.Fatal(err)
	}
	populateSampleTree(t, st.DiffDir, false)
	meta, err := ls.Seal(ctx, st, layers.SealInput{
		Name:    "ubuntu-24.04",
		Version: "1.0.0",
		Kind:    layers.KindBase,
	})
	if err != nil {
		t.Fatal(err)
	}

	var alerts atomic.Int32
	v := layers.NewMountVerifier(ls, func(_ context.Context, _ string, _ error) {
		alerts.Add(1)
	})

	// First mount after daemon start performs VerifyFast once.
	got1, err := v.VerifyBeforeMount(ctx, meta.Digest)
	if err != nil {
		t.Fatalf("first VerifyBeforeMount: %v", err)
	}
	if got1.Digest != meta.Digest || got1.DiffDir == "" {
		t.Fatalf("unexpected verified mount layer: %+v", got1)
	}
	if v.VerifyCalls() != 1 || v.CacheHits() != 0 {
		t.Fatalf("after first mount: verifyCalls=%d cacheHits=%d, want 1/0", v.VerifyCalls(), v.CacheHits())
	}

	// Subsequent mounts reuse cached verification without re-walking or re-hashing.
	for i := 0; i < 3; i++ {
		if _, err := v.VerifyBeforeMount(ctx, meta.Digest); err != nil {
			t.Fatalf("cached VerifyBeforeMount #%d: %v", i, err)
		}
	}
	if v.VerifyCalls() != 1 || v.CacheHits() != 3 {
		t.Fatalf("after cached mounts: verifyCalls=%d cacheHits=%d, want 1/3", v.VerifyCalls(), v.CacheHits())
	}

	// Simulate daemon restart (Reset) + concurrent mount stampede: only 1 VerifyFast executes.
	v.Reset()
	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, vErr := v.VerifyBeforeMount(ctx, meta.Digest)
			if vErr != nil {
				errs <- vErr
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent VerifyBeforeMount failed: %v", e)
	}
	if v.VerifyCalls() != 2 {
		t.Fatalf("expected exactly 1 VerifyFast during concurrent post-restart stampede (total=2), got %d", v.VerifyCalls())
	}
	if alerts.Load() != 0 {
		t.Fatalf("expected 0 tamper alerts on healthy layer, got %d", alerts.Load())
	}
}

func TestMountVerifierRefusesTamperedAndUnsealedLayers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("refuse_tampered_file_after_restart_and_emit_alert", func(t *testing.T) {
		ls, _ := openTestLayerStore(t, false)
		st, err := ls.NewStage("tamper-file")
		if err != nil {
			t.Fatal(err)
		}
		populateSampleTree(t, st.DiffDir, false)
		meta, err := ls.Seal(ctx, st, layers.SealInput{Name: "base", Version: "1.0.0", Kind: layers.KindBase})
		if err != nil {
			t.Fatal(err)
		}

		var alertedDigest string
		var alerts atomic.Int32
		v := layers.NewMountVerifier(ls, func(_ context.Context, digest string, _ error) {
			alertedDigest = digest
			alerts.Add(1)
		})

		if _, err := v.VerifyBeforeMount(ctx, meta.Digest); err != nil {
			t.Fatal(err)
		}

		// Tamper file on disk while daemon is "down" (simulate restart via fresh verifier).
		diffDir, _ := ls.DiffDir(meta.Digest)
		target := filepath.Join(diffDir, "etc", "os-release")
		time.Sleep(5 * time.Millisecond)
		if err := os.Chmod(target, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("ID=tampered\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		var warns atomic.Int32
		restarted := layers.NewMountVerifier(ls, func(_ context.Context, digest string, _ error) {
			alertedDigest = digest
			alerts.Add(1)
		}).SetWarnCallback(func(_ context.Context, _ string, _ string) {
			warns.Add(1)
		})
		if _, err := restarted.VerifyBeforeMount(ctx, meta.Digest); !errors.Is(err, layers.ErrTampered) {
			t.Fatalf("expected ErrTampered on tampered layer mount, got %v", err)
		}
		if restarted.FullVerifyFallbacks() != 1 {
			t.Fatalf("expected VerifyFull fallback on modified content, got %d", restarted.FullVerifyFallbacks())
		}
		if warns.Load() != 0 {
			t.Fatalf("expected 0 refresh warnings when VerifyFull fails, got %d", warns.Load())
		}
		if alerts.Load() != 1 || alertedDigest != meta.Digest {
			t.Fatalf("expected 1 tamper callback for %s, got count=%d digest=%q", meta.Digest, alerts.Load(), alertedDigest)
		}
		// Failed verification must never populate cache.
		if _, err := restarted.VerifyBeforeMount(ctx, meta.Digest); !errors.Is(err, layers.ErrTampered) {
			t.Fatalf("expected second mount attempt after tamper to also refuse, got %v", err)
		}
	})

	t.Run("accept_ctime_only_change_refreshes_marker_and_logs_warning", func(t *testing.T) {
		ls, _ := openTestLayerStore(t, false)
		st, err := ls.NewStage("ctime-only")
		if err != nil {
			t.Fatal(err)
		}
		populateSampleTree(t, st.DiffDir, false)
		meta, err := ls.Seal(ctx, st, layers.SealInput{Name: "base", Version: "1.0.0", Kind: layers.KindBase})
		if err != nil {
			t.Fatal(err)
		}

		diffDir, err := ls.DiffDir(meta.Digest)
		if err != nil {
			t.Fatal(err)
		}
		// Creating and removing a hardlink on the same filesystem updates inode ctime without
		// touching file content, permissions, owner, or mtime.
		time.Sleep(5 * time.Millisecond)
		linkPath := filepath.Join(filepath.Dir(ls.LayersDir()), "tmp-hardlink-ctime")
		if err := os.Link(filepath.Join(diffDir, "etc", "os-release"), linkPath); err != nil {
			t.Fatalf("hardlink sealed file for ctime test: %v", err)
		}
		if err := os.Remove(linkPath); err != nil {
			t.Fatalf("remove temp hardlink: %v", err)
		}

		var alerts, warns atomic.Int32
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

		v1 := layers.NewMountVerifier(ls, func(_ context.Context, _ string, _ error) {
			alerts.Add(1)
		}).SetLogger(logger).SetWarnCallback(func(_ context.Context, digest, detail string) {
			warns.Add(1)
			if digest != meta.Digest || detail == "" {
				t.Errorf("unexpected warn callback args: digest=%q detail=%q", digest, detail)
			}
		})

		got, err := v1.VerifyBeforeMount(ctx, meta.Digest)
		if err != nil {
			t.Fatalf("expected ctime-only change to pass via VerifyFull fallback, got: %v", err)
		}
		if got.Digest != meta.Digest {
			t.Fatalf("digest mismatch: got %q want %q", got.Digest, meta.Digest)
		}
		if v1.FullVerifyFallbacks() != 1 {
			t.Fatalf("expected 1 VerifyFull fallback, got %d", v1.FullVerifyFallbacks())
		}
		if alerts.Load() != 0 {
			t.Fatalf("expected 0 tamper alerts on ctime-only change, got %d", alerts.Load())
		}
		if warns.Load() != 1 || !strings.Contains(logBuf.String(), "stat marker mismatch resolved via full tree verification") {
			t.Fatalf("expected warning callback & log entry, got warns=%d log=%q", warns.Load(), logBuf.String())
		}

		// After marker refresh, a restarted verifier should pass VerifyFast directly without fallback.
		v2 := layers.NewMountVerifier(ls, func(_ context.Context, _ string, _ error) {
			alerts.Add(1)
		})
		if _, err := v2.VerifyBeforeMount(ctx, meta.Digest); err != nil {
			t.Fatalf("post-refresh VerifyBeforeMount failed: %v", err)
		}
		if v2.FullVerifyFallbacks() != 0 {
			t.Fatalf("expected 0 VerifyFull fallbacks after .sealed marker refresh, got %d", v2.FullVerifyFallbacks())
		}
		if alerts.Load() != 0 {
			t.Fatalf("expected 0 tamper alerts after marker refresh, got %d", alerts.Load())
		}
	})

	t.Run("refuse_unsealed_layer_and_stack_duplicates", func(t *testing.T) {
		ls, _ := openTestLayerStore(t, false)
		stBase, _ := ls.NewStage("base")
		populateSampleTree(t, stBase.DiffDir, false)
		baseMeta, err := ls.Seal(ctx, stBase, layers.SealInput{Name: "base", Version: "1.0.0", Kind: layers.KindBase})
		if err != nil {
			t.Fatal(err)
		}

		stTC, _ := ls.NewStage("tc")
		_ = os.MkdirAll(filepath.Join(stTC.DiffDir, "opt/strata/toolchains/go/bin"), 0o755)
		_ = os.WriteFile(filepath.Join(stTC.DiffDir, "opt/strata/toolchains/go/bin/go"), []byte("go"), 0o755)
		tcMeta, err := ls.Seal(ctx, stTC, layers.SealInput{Name: "go", Version: "1.27.4", Kind: layers.KindToolchain})
		if err != nil {
			t.Fatal(err)
		}

		var alerts atomic.Int32
		v := layers.NewMountVerifier(ls, func(_ context.Context, _ string, _ error) {
			alerts.Add(1)
		})

		stack, err := v.VerifyStackBeforeMount(ctx, []string{baseMeta.Digest, tcMeta.Digest})
		if err != nil {
			t.Fatalf("healthy VerifyStackBeforeMount: %v", err)
		}
		lower := layers.LowerDirs(stack)
		if len(lower) != 2 || lower[0] != stack[1].DiffDir || lower[1] != stack[0].DiffDir {
			t.Fatalf("unexpected LowerDirs order: %v", lower)
		}

		// Duplicate digest in stack rejected.
		if _, err := v.VerifyStackBeforeMount(ctx, []string{baseMeta.Digest, baseMeta.Digest}); err == nil {
			t.Fatal("expected duplicate layer digest rejection")
		}

		// Delete .sealed from toolchain and reset daemon verifier.
		tcRoot := filepath.Join(ls.LayersDir(), tcMeta.Digest)
		_ = os.Chmod(tcRoot, 0o755)
		if err := os.Remove(filepath.Join(tcRoot, ".sealed")); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(tcRoot, 0o555)

		v.Reset()
		if _, err := v.VerifyStackBeforeMount(ctx, []string{baseMeta.Digest, tcMeta.Digest}); !errors.Is(err, layers.ErrUnsealed) {
			t.Fatalf("expected ErrUnsealed when toolchain .sealed removed, got %v", err)
		}
		if alerts.Load() != 1 {
			t.Fatalf("expected 1 unsealed alert callback, got %d", alerts.Load())
		}
	})
}
