//go:build linux && integration

package snapshot_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/cgroup"
	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/manifest"
	stratanet "github.com/jklqw/strata/internal/net"
	"github.com/jklqw/strata/internal/nft"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/snapshot"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

func TestSnapshotRootWhiteoutXattrAndConsistentFreezeCrashVM(t *testing.T) {
	_ = testharness.Require(t)
	if os.Geteuid() != 0 {
		t.Skip("requires root inside strata-dev VM")
	}
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}

	ctx := context.Background()
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	_ = os.MkdirAll(filepath.Join(dataDir, "tmp"), 0o755)
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-snap-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	st, err := store.Open(ctx, filepath.Join(workRoot, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	bus := events.NewBus(st, 1000)
	ls, err := layers.NewStore(layers.Options{
		LayersDir: filepath.Join(cachedUbuntuDataDir, "layers"),
		TmpDir:    filepath.Join(workRoot, "tmp"),
		DB:        st,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(cachedUbuntuDataDir, "images"),
		LayerStore: ls,
		DB:         st,
		Verifier:   layers.NewMountVerifier(ls, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	ovMgr, err := overlay.NewManager(overlay.Options{DB: st, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.DataDir = workRoot
	cfg.Runtime.Root = filepath.Join(workRoot, "rt")
	cfg.Userns.Pool = config.UsernsPoolConfig{Base: 200000, Size: 65536, Count: 64}
	cfg.Quota.Mode = "soft-du"

	pool, err := userns.NewPool(userns.PoolOptions{
		DB:           st,
		Pool:         cfg.Userns.Pool,
		SandboxesDir: cfg.SandboxesDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	cgMgr, err := cgroup.NewManager(cgroup.Options{
		Slice:       "strata-itest-snap.slice",
		DaemonSlice: "strata-itest-daemon.slice",
		DataDir:     workRoot,
		Bus:         bus,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cgMgr.Close() })

	nftMgr, err := nft.NewManager(nft.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	netMgr, err := stratanet.NewManager(stratanet.Options{
		Config:       cfg,
		DB:           st,
		SandboxesDir: cfg.SandboxesDir(),
		Policy:       nftMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := netMgr.InitHost(ctx); err != nil {
		t.Fatalf("InitHost: %v", err)
	}
	t.Cleanup(func() { _ = netMgr.Close() })

	sbMgr, err := sandbox.NewManager(sandbox.Options{
		Config:        cfg,
		DB:            st,
		Registry:      reg,
		Bus:           bus,
		Userns:        pool,
		IPAM:          netMgr.IPAM(),
		LimitsApplier: cgMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  runtime.DriverCrun,
		RootDir: cfg.Runtime.Root,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:           st,
		Sandboxes:    sbMgr,
		Overlays:     ovMgr,
		Cgroups:      cgMgr,
		Net:          netMgr,
		Driver:       drv,
		Bus:          bus,
		SandboxesDir: cfg.SandboxesDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	sb, err := sbMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_snap_it",
		Name:     "snapbox",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = ctrl.Stop(context.Background(), sb.ID)
		_, _ = sbMgr.Delete(context.Background(), sb.ID, true)
	})

	if _, err := ctrl.Start(ctx, sb.ID); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Create whiteout (0/0), hostile char device (1/3), opaque dir, and fcap inside upper/.
	sbDir, err := sbMgr.SandboxDir(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	upperDir := filepath.Join(sbDir, "upper")
	etcDir := filepath.Join(upperDir, "etc")
	_ = os.MkdirAll(etcDir, 0o755)
	_ = os.Chown(etcDir, int(sb.UsernsUIDBase), int(sb.UsernsUIDBase))

	// Host 0:0 whiteout node.
	if err := unix.Mknod(filepath.Join(etcDir, "whiteout.conf"), unix.S_IFCHR|0o644, 0); err != nil {
		t.Fatalf("mknod 0/0: %v", err)
	}
	// Hostile non-whiteout char device 1:3 (/dev/null) -> must be skipped & flagged.
	if err := unix.Mknod(filepath.Join(etcDir, "baddev"), unix.S_IFCHR|0o644, int(unix.Mkdev(1, 3))); err != nil {
		t.Fatalf("mknod 1/3: %v", err)
	}
	opaqueDir := filepath.Join(etcDir, "opaque-d")
	_ = os.Mkdir(opaqueDir, 0o755)
	_ = os.Chown(opaqueDir, int(sb.UsernsUIDBase), int(sb.UsernsUIDBase))
	if err := unix.Setxattr(opaqueDir, "trusted.overlay.opaque", []byte("y"), 0); err != nil {
		t.Fatalf("setxattr opaque: %v", err)
	}
	capFile := filepath.Join(etcDir, "withcap")
	_ = os.WriteFile(capFile, []byte("bin"), 0o755)
	_ = os.Chown(capFile, int(sb.UsernsUIDBase), int(sb.UsernsUIDBase))
	_ = unix.Setxattr(capFile, "security.capability", []byte{1, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 0)

	masterPath := filepath.Join(workRoot, "master.key")
	_ = os.WriteFile(masterPath, bytes.Repeat([]byte{0x77}, keys.KeySize), 0o600)
	lp, _ := keys.NewLocalProvider(masterPath)
	defer func() { _ = lp.Close() }()
	encKey, _ := lp.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeEnc, 1)
	idKey, _ := lp.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeID, 1)
	ch, _ := chunker.New(chunker.DefaultConfig())
	comp, _ := chunker.NewCompressor(3, chunker.MaxAllowedChunkSize)
	defer func() { _ = comp.Close() }()
	sealer, _ := crypto.NewSealer()

	var sawWhiteout, sawOpaque, sawBadDev bool
	stats, err := snapshot.Scan(ctx, &snapshot.ScanRequest{
		SandboxID:              sb.ID,
		OwnerID:                sb.OwnerID,
		Kind:                   manifest.ScopeSystem,
		SandboxDir:             sbDir,
		UIDBase:                sb.UsernsUIDBase,
		Mode:                   snapshot.ModeConsistent,
		Freezer:                cgMgr,
		FreezeTimeout:          5 * time.Second,
		DisableDefaultExcludes: true,
		Chunker:                ch,
		Compressor:             comp,
		Sealer:                 sealer,
		EncKey:                 encKey,
		IDKey:                  idKey,
		OnDataChunk:            func(_ context.Context, _ string, _ []byte, _ chunker.CompressionCodec, _ int) error { return nil },
		OnAnomaly: func(_ context.Context, kind string, relPath []byte, _ string) {
			if kind == "unsafe_device_node" && string(relPath) == "etc/baddev" {
				sawBadDev = true
			}
		},
		OnEntry: func(_ context.Context, e manifest.Entry) error {
			switch string(e.Path) {
			case "etc/whiteout.conf":
				if e.Kind == manifest.KindWhiteout && e.UID == 0 && e.GID == 0 {
					sawWhiteout = true
				}
			case "etc/opaque-d":
				if e.Kind == manifest.KindDir && e.Opaque {
					sawOpaque = true
				}
			case "etc/withcap":
				for _, xa := range e.Xattrs {
					if strings.HasPrefix(xa.Name, "security.") {
						t.Errorf("security xattr leaked into manifest: %s", xa.Name)
					}
				}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("consistent Scan VM: %v", err)
	}
	if !sawWhiteout || !sawOpaque || !sawBadDev || stats.Anomalies == 0 {
		t.Fatalf("missing expected VM scan results: whiteout=%v opaque=%v badDev=%v anomalies=%d", sawWhiteout, sawOpaque, sawBadDev, stats.Anomalies)
	}

	// Verify sandbox was thawed cleanly after consistent scan.
	if frozen, fErr := cgMgr.IsFrozen(ctx, sb.ID); fErr != nil || frozen {
		t.Fatalf("expected sandbox thawed after consistent scan: frozen=%v err=%v", frozen, fErr)
	}

	// Simulate daemon crash while frozen: freeze cgroup directly, run Reconcile -> must thaw!
	if err := cgMgr.Freeze(ctx, sb.ID); err != nil {
		t.Fatalf("Freeze for crash test: %v", err)
	}
	if err := ctrl.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile after simulated freeze crash: %v", err)
	}
	if frozen, fErr := cgMgr.IsFrozen(ctx, sb.ID); fErr != nil || frozen {
		t.Fatalf("Reconcile did not thaw sandbox left frozen on crash: frozen=%v err=%v", frozen, fErr)
	}
	execCtx, execCancel := context.WithTimeout(ctx, 5*time.Second)
	defer execCancel()
	var stdout bytes.Buffer
	res, err := ctrl.Exec(execCtx, sb.ID, runtime.ExecOptions{
		Args:   []string{"/bin/echo", "thawed-ok"},
		Stdout: &stdout,
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(stdout.String(), "thawed-ok") {
		t.Fatalf("exec after crash-thaw failed: res=%+v stdout=%q err=%v", res, stdout.String(), err)
	}
}
