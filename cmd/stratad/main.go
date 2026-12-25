package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jklqw/strata/internal/abuse"
	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/cache"
	"github.com/jklqw/strata/internal/cgroup"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/clone"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/diff"
	"github.com/jklqw/strata/internal/events"
	strataexec "github.com/jklqw/strata/internal/exec"
	"github.com/jklqw/strata/internal/gc"
	stratahome "github.com/jklqw/strata/internal/home"
	"github.com/jklqw/strata/internal/hooks"
	"github.com/jklqw/strata/internal/host"
	"github.com/jklqw/strata/internal/idle"
	"github.com/jklqw/strata/internal/imagebuild"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/log"
	stratalogs "github.com/jklqw/strata/internal/logs"
	"github.com/jklqw/strata/internal/metrics"
	stratanet "github.com/jklqw/strata/internal/net"
	"github.com/jklqw/strata/internal/nft"
	"github.com/jklqw/strata/internal/overlay"
	strataports "github.com/jklqw/strata/internal/ports"
	stratapty "github.com/jklqw/strata/internal/pty"
	"github.com/jklqw/strata/internal/quota"
	"github.com/jklqw/strata/internal/rebase"
	"github.com/jklqw/strata/internal/restore"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/sched"
	"github.com/jklqw/strata/internal/stats"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/usage"
	"github.com/jklqw/strata/internal/userns"
)

var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "stratad: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("stratad", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to YAML configuration file")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Printf("stratad %s\n", version)
		return nil
	}

	resolvedCfgPath := *cfgPath
	if resolvedCfgPath == "" {
		if _, err := os.Stat(config.DefaultPath); err == nil {
			resolvedCfgPath = config.DefaultPath
		}
	}

	cfg, err := config.Load(resolvedCfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	logger, err := log.New(cfg.Log.Level, cfg.Log.Format, os.Stderr)
	if err != nil {
		return fmt.Errorf("init logger: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := os.MkdirAll(cfg.DataDir, 0o711); err != nil { // #nosec G301 -- 0711 allows mapped userns UID traversal to rootfs without directory listing
		return fmt.Errorf("create data dir: %w", err)
	}

	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return fmt.Errorf("open sqlite store: %w", err)
	}
	defer func() { _ = st.Close() }()

	bus := events.NewBus(st, cfg.Events.Ring)

	layerStore, err := layers.NewStore(layers.Options{
		LayersDir: cfg.LayersDir(),
		TmpDir:    cfg.TmpDir(),
		DB:        st,
	})
	if err != nil {
		return fmt.Errorf("init layer store: %w", err)
	}

	mountVerifier := layers.NewMountVerifier(layerStore, func(cbCtx context.Context, digest string, verifyErr error) {
		logger.Error("SECURITY: refusing mount of tampered or unsealed layer",
			slog.String("layer_digest", digest),
			slog.String("error", verifyErr.Error()),
		)
		payload, _ := json.Marshal(map[string]string{
			"layer_digest": digest,
			"error":        verifyErr.Error(),
		})
		_, _ = bus.Publish(cbCtx, events.Event{
			Type:    events.EventLayerTampered,
			Payload: payload,
		})
	}).SetLogger(logger)

	imageReg, err := images.NewRegistry(images.Options{
		ImagesDir:  cfg.ImagesDir(),
		LayerStore: layerStore,
		DB:         st,
		Verifier:   mountVerifier,
	})
	if err != nil {
		return fmt.Errorf("init image registry: %w", err)
	}

	builder, err := imagebuild.NewBuilder(imagebuild.BuilderOptions{
		LayerStore:       layerStore,
		Registry:         imageReg,
		TmpDir:           cfg.TmpDir(),
		StrataInitBinary: resolveStrataInitBinary(),
	})
	if err != nil {
		return fmt.Errorf("init image builder: %w", err)
	}

	overlayMgr, err := overlay.NewManager(overlay.Options{
		DB:       st,
		Registry: imageReg,
	})
	if err != nil {
		return fmt.Errorf("init overlay manager: %w", err)
	}

	cgMgr, err := cgroup.NewManager(cgroup.Options{
		DataDir: cfg.DataDir,
		Bus:     bus,
		Logger:  logger,
	})
	if err != nil {
		return fmt.Errorf("init cgroup manager: %w", err)
	}
	defer func() { _ = cgMgr.Close() }()
	if pErr := cgMgr.ProtectDaemon(64 * 1024 * 1024); pErr != nil {
		logger.Warn("unable to place stratad into protected cgroup slice", slog.String("error", pErr.Error()))
	}

	usernsPool, err := userns.NewPool(userns.PoolOptions{
		DB:           st,
		Pool:         cfg.Userns.Pool,
		SandboxesDir: cfg.SandboxesDir(),
	})
	if err != nil {
		return fmt.Errorf("init userns pool: %w", err)
	}

	nftMgr, err := nft.NewManager(nft.Options{
		Config: cfg,
		Logger: logger,
	})
	if err != nil {
		return fmt.Errorf("init nftables/tc policy manager: %w", err)
	}

	netMgr, err := stratanet.NewManager(stratanet.Options{
		Config:       cfg,
		DB:           st,
		Logger:       logger,
		SandboxesDir: cfg.SandboxesDir(),
		Policy:       nftMgr,
	})
	if err != nil {
		return fmt.Errorf("init network manager: %w", err)
	}
	if err := netMgr.InitHost(ctx); err != nil {
		logger.Warn("host network initialization reported an error", slog.String("error", err.Error()))
	}
	defer func() { _ = netMgr.Close() }()

	quotaMgr, err := quota.NewManager(quota.Options{
		Mode:         cfg.Quota.Mode,
		DataDir:      cfg.DataDir,
		SandboxesDir: cfg.SandboxesDir(),
		ProjIDBase:   cfg.Quota.ProjIDBase,
		DB:           st,
		Bus:          bus,
		Logger:       logger,
	})
	if err != nil {
		return fmt.Errorf("init quota manager: %w", err)
	}
	defer func() { _ = quotaMgr.Close() }()

	sbxMgr, err := sandbox.NewManager(sandbox.Options{
		Config:            cfg,
		DB:                st,
		Registry:          imageReg,
		Bus:               bus,
		Userns:            usernsPool,
		IPAM:              netMgr.IPAM(),
		Quota:             quotaMgr,
		LimitsApplier:     compositeLimitsApplier{cg: cgMgr, net: netMgr},
		DiskLimitsApplier: quotaMgr,
	})
	if err != nil {
		return fmt.Errorf("init sandbox manager: %w", err)
	}
	quotaMgr.SetSandboxes(sbxMgr)

	blobStore, closeBlobs, err := initBlobStore(cfg)
	if err != nil {
		return fmt.Errorf("init blob store: %w", err)
	}
	var chunkCache *cache.ChunkCache
	if cfg.Cache.MaxGB > 0 {
		maxBytes := int64(cfg.Cache.MaxGB) * 1024 * 1024 * 1024
		if cc, cErr := cache.NewChunkCache(cfg.CacheChunksDir(), maxBytes, blobStore); cErr != nil {
			logger.Warn("chunk cache disabled due to init error", slog.String("err", cErr.Error()))
		} else {
			chunkCache = cc
			blobStore = cc
		}
	}
	defer func() { _ = closeBlobs() }()

	keyHolder := newLazyKeyProvider(cfg)
	defer func() { _ = keyHolder.Close() }()

	cipherID, err := crypto.ParseCipherName(cfg.Crypto.Cipher)
	if err != nil {
		return fmt.Errorf("parse crypto cipher: %w", err)
	}

	runner, err := jobs.NewRunner(jobs.RunnerOptions{
		Store:   st,
		Bus:     bus,
		Logger:  logger,
		Workers: cfg.Checkpoint.Parallelism,
	})
	if err != nil {
		return fmt.Errorf("init job runner: %w", err)
	}
	imagebuild.RegisterJobHandlers(runner, builder)

	ownerLocks := gc.NewOwnerLocks()

	ckptSvc, err := checkpoint.NewService(checkpoint.Options{
		DB:              st,
		BlobStore:       blobStore,
		KeyProviderFunc: keyHolder.Get,
		Sandboxes:       sbxMgr,
		Images:          imageReg,
		Freezer:         cgMgr,
		OwnerLocker:     ownerLocks,
		Bus:             bus,
		Runner:          runner,
		Cipher:          cipherID,
		ChunkConfig: chunker.Config{
			MinSize: cfg.Chunk.Min,
			AvgSize: cfg.Chunk.Avg,
			MaxSize: cfg.Chunk.Max,
		},
		ZstdLevel:   cfg.Checkpoint.ZstdLevel,
		Parallelism: cfg.Checkpoint.Parallelism,
		UsernsSize:  cfg.Userns.Pool.Size,
		Logger:      logger,
	})
	if err != nil {
		return fmt.Errorf("init checkpoint service: %w", err)
	}
	defer func() { _ = ckptSvc.Close() }()
	if recErr := ckptSvc.Reconcile(ctx); recErr != nil {
		logger.Warn("startup checkpoint reconcile reported errors", slog.String("error", recErr.Error()))
	}
	ckptSvc.RegisterJobHandlers(runner)

	restoreSvc, err := restore.NewService(restore.Options{
		DB:              st,
		BlobStore:       blobStore,
		KeyProviderFunc: keyHolder.Get,
		Sandboxes:       sbxMgr,
		Quota:           quotaMgr,
		OwnerLocker:     ownerLocks,
		Bus:             bus,
		Runner:          runner,
		Cipher:          cipherID,
		Parallelism:     cfg.Checkpoint.Parallelism,
		UsernsSize:      cfg.Userns.Pool.Size,
		Logger:          logger,
	})
	if err != nil {
		return fmt.Errorf("init restore service: %w", err)
	}
	if recErr := restoreSvc.Reconcile(ctx); recErr != nil {
		logger.Warn("startup restore reconcile reported errors", slog.String("error", recErr.Error()))
	}
	restoreSvc.RegisterJobHandlers(runner)

	cloneSvc, err := clone.NewService(clone.Options{
		DB:              st,
		Config:          cfg,
		BlobStore:       blobStore,
		KeyProviderFunc: keyHolder.Get,
		Sandboxes:       sbxMgr,
		OwnerLocker:     ownerLocks,
		Bus:             bus,
		Runner:          runner,
		Cipher:          cipherID,
		ZstdLevel:       cfg.Checkpoint.ZstdLevel,
		Logger:          logger,
	})
	if err != nil {
		return fmt.Errorf("init clone service: %w", err)
	}
	if recErr := cloneSvc.Reconcile(ctx); recErr != nil {
		logger.Warn("startup clone reconcile reported errors", slog.String("error", recErr.Error()))
	}
	cloneSvc.RegisterJobHandlers(runner)

	rebaseExec := &lateRebaseExecutor{}
	rebaseSvc, err := rebase.NewService(rebase.Options{
		DB:              st,
		Config:          cfg,
		BlobStore:       blobStore,
		KeyProviderFunc: keyHolder.Get,
		Sandboxes:       sbxMgr,
		Images:          imageReg,
		Executor:        rebaseExec,
		OwnerLocker:     ownerLocks,
		Bus:             bus,
		Runner:          runner,
		Cipher:          cipherID,
		ZstdLevel:       cfg.Checkpoint.ZstdLevel,
		Logger:          logger,
	})
	if err != nil {
		return fmt.Errorf("init rebase service: %w", err)
	}
	defer func() { _ = rebaseSvc.Close() }()
	if recErr := rebaseSvc.Reconcile(ctx); recErr != nil {
		logger.Warn("startup rebase reconcile reported errors", slog.String("error", recErr.Error()))
	}
	rebaseSvc.RegisterJobHandlers(runner)

	rtRoot := cfg.Runtime.Root
	if rtRoot == "" {
		rtRoot = filepath.Join(cfg.DataDir, "runtime", cfg.Runtime.Driver)
	}
	rtDriver, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  cfg.Runtime.Driver,
		Binary:  cfg.Runtime.Binary,
		RootDir: rtRoot,
	})
	if err != nil {
		return fmt.Errorf("init runtime driver: %w", err)
	}
	hooksSvc, err := hooks.NewService(hooks.Options{
		DB:         st,
		Sandboxes:  sbxMgr,
		Config:     cfg.Hooks,
		BridgeCIDR: cfg.Net.CIDR,
		Bus:        bus,
		Logger:     logger,
	})
	if err != nil {
		return fmt.Errorf("init hooks service: %w", err)
	}
	sbxMgr.SetHookValidator(hooksSvc.ValidateSandboxHooks)
	hooksSvc.Start(ctx)
	defer hooksSvc.Close()

	memTotalMB, _, _ := host.ProbeResources(cfg)
	schedSvc := sched.NewScheduler(sched.Options{
		DB:                   st,
		HostMemoryMB:         memTotalMB,
		HostCPUMillis:        int64(goruntime.NumCPU()) * 1000,
		ReserveMemoryMB:      cfg.Host.ReserveMemMB,
		ReserveCPUMillis:     cfg.Host.ReserveCPUMillis,
		ReserveDiskMB:        cfg.Host.ReserveDiskMB,
		MemCommitRatio:       cfg.Sched.MemCommitRatio,
		CPUOvercommit:        cfg.Sched.CPUOvercommit,
		DiskFreeWatermarkPct: cfg.Sched.DiskFreeWatermarkPct,
		MaxSandboxes:         cfg.Sched.MaxSandboxes,
		DiskStats: func() (int64, int64) {
			_, totalMB, freeMB := host.ProbeResources(cfg)
			return totalMB, freeMB
		},
	})

	rtCtrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:                st,
		Sandboxes:         sbxMgr,
		Overlays:          overlayMgr,
		Cgroups:           cgMgr,
		Net:               netMgr,
		Quota:             quotaMgr,
		Scheduler:         schedSvc,
		Driver:            rtDriver,
		Bus:               bus,
		Logger:            logger,
		SandboxesDir:      cfg.SandboxesDir(),
		Hooks:             hooksSvc,
		Checkpoints:       ckptSvc,
		Restorer:          restoreSvc,
		CloneHandler:      cloneSvc.HandleAction,
		RebaseHandler:     rebaseSvc.HandleAction,
		EvictTrashMinutes: cfg.Checkpoint.EvictTrashMinutes,
	})
	if err != nil {
		return fmt.Errorf("init runtime controller: %w", err)
	}
	defer func() { _ = rtCtrl.Close() }()
	sbxMgr.SetLiveLimitsApplier(rtCtrl.ApplyLiveLimits)
	rebaseExec.ctrl = rtCtrl

	if recErr := rtCtrl.Reconcile(ctx); recErr != nil {
		logger.Warn("startup runtime reconcile reported errors", slog.String("error", recErr.Error()))
	}
	rtCtrl.RunReconcileLoop(ctx, 30*time.Second)
	quotaMgr.StartLoop(ctx)

	if err := runner.Start(ctx); err != nil {
		return fmt.Errorf("start job runner: %w", err)
	}
	defer runner.Close()

	gcSvc, err := gc.NewService(gc.Options{
		DB:                    st,
		BlobStore:             blobStore,
		OwnerLocks:            ownerLocks,
		Bus:                   bus,
		Grace:                 cfg.GC.Grace.Std(),
		MinReferencedFraction: cfg.GC.MinReferencedFraction,
		BatchSize:             cfg.GC.BatchSize,
		MaxDeletesPerSec:      cfg.GC.MaxDeletesPerSec,
		Logger:                logger,
	})
	if err != nil {
		return fmt.Errorf("init gc service: %w", err)
	}

	usageSvc, err := usage.NewService(usage.Options{
		DB:        st,
		BlobStore: blobStore,
		Sandboxes: sbxMgr,
		Quota:     quotaMgr,
		Bus:       bus,
	})
	if err != nil {
		return fmt.Errorf("init usage service: %w", err)
	}

	diffSvc, err := diff.NewService(diff.Options{
		DB:              st,
		BlobStore:       blobStore,
		KeyProviderFunc: keyHolder.Get,
		Sandboxes:       sbxMgr,
		Images:          imageReg,
		OwnerLocker:     ownerLocks,
		Cipher:          cipherID,
		ChunkConfig: chunker.Config{
			MinSize: cfg.Chunk.Min,
			AvgSize: cfg.Chunk.Avg,
			MaxSize: cfg.Chunk.Max,
		},
		UsernsSize: cfg.Userns.Pool.Size,
		Logger:     logger,
	})
	if err != nil {
		return fmt.Errorf("init diff service: %w", err)
	}

	if hostRep, hostErr := host.CheckHost(ctx, cfg); hostErr == nil {
		for _, chk := range hostRep.Checks {
			switch chk.Status {
			case host.StatusWarn:
				logger.Warn("host capability warning", slog.String("check", chk.Name), slog.String("detail", chk.Message))
			case host.StatusFail:
				logger.Error("host capability check failed", slog.String("check", chk.Name), slog.String("detail", chk.Message))
			}
		}
	}

	auditStore, err := stratalogs.NewAuditStore(st)
	if err != nil {
		return fmt.Errorf("init exec audit store: %w", err)
	}

	execSvc, err := strataexec.NewService(strataexec.Options{
		Sandboxes: sbxMgr,
		Runner:    rtCtrl,
		Audit:     auditStore,
		Logger:    logger,
	})
	if err != nil {
		return fmt.Errorf("init exec service: %w", err)
	}

	ptySvc, err := stratapty.NewService(stratapty.Options{
		Sandboxes: sbxMgr,
		Runner:    rtCtrl,
		Audit:     auditStore,
		Logger:    logger,
	})
	if err != nil {
		return fmt.Errorf("init pty service: %w", err)
	}
	rtCtrl.RegisterStopHook(ptySvc.CloseSandbox)
	defer func() { _ = ptySvc.Close(context.Background()) }()

	logsSvc, err := stratalogs.NewService(stratalogs.Options{
		SandboxesDir: cfg.SandboxesDir(),
		Sandboxes:    sbxMgr,
		Audit:        auditStore,
		Logger:       logger,
	})
	if err != nil {
		return fmt.Errorf("init logs service: %w", err)
	}
	rtCtrl.RegisterStopHook(logsSvc.OnSandboxStop)
	execSvc.SetAutoThaw(func(tCtx context.Context, sandboxID string) error {
		_, tErr := rtCtrl.EnsureRunning(tCtx, sandboxID)
		return tErr
	})
	ptySvc.SetAutoThaw(func(tCtx context.Context, sandboxID string) error {
		_, tErr := rtCtrl.EnsureRunning(tCtx, sandboxID)
		return tErr
	})
	logsSvc.StartLoop(ctx)
	defer func() { _ = logsSvc.Close() }()

	portsSvc, err := strataports.NewService(strataports.Options{
		Sandboxes: sbxMgr,
		PIDFinder: rtCtrl,
		Logger:    logger,
	})
	if err != nil {
		return fmt.Errorf("init ports service: %w", err)
	}
	rtCtrl.RegisterStopHook(portsSvc.CloseSandbox)
	portsSvc.SetAutoThaw(func(tCtx context.Context, sandboxID string) error {
		_, tErr := rtCtrl.EnsureRunning(tCtx, sandboxID)
		return tErr
	})
	defer func() { _ = portsSvc.Close() }()

	homeSvc, err := stratahome.NewService(stratahome.Options{
		SandboxesDir: cfg.SandboxesDir(),
		Sandboxes:    sbxMgr,
		Quota:        quotaMgr,
		Logger:       logger,
	})
	if err != nil {
		return fmt.Errorf("init home service: %w", err)
	}
	homeSvc.SetAutoThaw(func(tCtx context.Context, sandboxID string) error {
		_, tErr := rtCtrl.EnsureRunning(tCtx, sandboxID)
		return tErr
	})
	if removed, cleanErr := homeSvc.CleanupAllTempFiles(ctx); cleanErr != nil {
		logger.Warn("home staging file cleanup completed with warnings", slog.String("err", cleanErr.Error()))
	} else if removed > 0 {
		logger.Info("cleaned stale home staging temp files", slog.Int("count", removed))
	}

	srv, err := api.NewServer(api.ServerOptions{
		Config:      cfg,
		Logger:      logger,
		ReadyCheck:  st.Ping,
		AuditLogger: &sqliteAPIAuditLogger{st: st},
	})
	if err != nil {
		return fmt.Errorf("init api server: %w", err)
	}
	statsCol := stats.NewCollector(stats.Options{
		Sandboxes: sbxMgr,
		Cgroups:   stats.NewRootedCgroupReader("", ""),
		Disk:      quotaMgr,
	})
	rtCtrl.RegisterStopHook(statsCol.Remove)
	statsCol.Start(ctx)
	defer statsCol.Close()

	oomHist := cgroup.NewOOMHistoryStore(st, cgroup.MaxOOMHistoryPerSandbox)
	cgMgr.SetOOMHistory(oomHist)

	metricsReg := metrics.NewRegistry(version, statsCol, cfg.Metrics.MaxSandboxSeries)
	if chunkCache != nil {
		metricsReg.SetCacheStatsFunc(func() (int64, int64, int64, int64) {
			st := chunkCache.Stats()
			return st.Hits, st.Misses, st.Evictions, st.Bytes
		})
	}
	abuseDet := abuse.NewDetector(abuse.Options{
		Config: abuse.Config{
			CPUPct:          cfg.Abuse.CPUPct,
			Window:          time.Duration(cfg.Abuse.Window),
			Cooldown:        time.Duration(cfg.Abuse.Cooldown),
			ConnRatePerS:    float64(cfg.Abuse.ConnRatePerS),
			ScanPorts:       cfg.Abuse.ScanPorts,
			BlockedPortHits: cfg.Abuse.BlockedPortHits,
			BWSatRatio:      cfg.Abuse.BWPct / 100.0,
			AutoThrottle:    cfg.Abuse.AutoThrottle,
		},
		Bus: bus,
		OnSuspect: func(_, ownerID, signal string) {
			metricsReg.IncAbuseSuspect(signal, ownerID)
		},
		Throttle: func(tCtx context.Context, sandboxID, _ string) error {
			if !cfg.Abuse.AutoThrottle || cfg.Abuse.ThrottleCPUMillis <= 0 {
				return nil
			}
			sb, gErr := sbxMgr.Get(tCtx, sandboxID)
			if gErr != nil {
				return gErr
			}
			lim := sb.Limits
			lim.CPUMillis = min(lim.CPUMillis, cfg.Abuse.ThrottleCPUMillis)
			return cgMgr.ApplyLimits(tCtx, sandboxID, lim)
		},
	})
	rtCtrl.RegisterStopHook(abuseDet.Remove)
	abuseLoop := abuse.NewLoop(abuseDet, statsCol, nil, 10*time.Second)
	abuseLoop.Start(ctx)
	defer abuseLoop.Close()
	if strings.TrimSpace(cfg.Metrics.Listen) != "" {
		mh, mErr := metricsReg.Handler(cfg.Metrics.BearerTokenFile)
		if mErr != nil {
			return fmt.Errorf("init metrics handler: %w", mErr)
		}
		mSrv := &http.Server{
			Addr:              cfg.Metrics.Listen,
			Handler:           mh,
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if sErr := mSrv.ListenAndServe(); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
				logger.Error("metrics listener error", slog.String("err", sErr.Error()))
			}
		}()
		defer func() {
			shCtx, shCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer shCancel()
			_ = mSrv.Shutdown(shCtx)
		}()
	}

	idleDet := idle.NewDetector(idle.Options{
		Deps: &daemonIdleDeps{
			sandboxes:   sbxMgr,
			ctrl:        rtCtrl,
			checkpoints: ckptSvc,
		},
		Stats:      statsCol,
		Bus:        bus,
		IdleCPUPct: cfg.Idle.Defaults.CPUPct,
	})
	idleDet.Start(ctx)
	defer idleDet.Close()

	registerDaemonRoutes(srv, routeDeps{
		Config:     cfg,
		Bus:        bus,
		Runner:     runner,
		LayerStore: layerStore,
		Registry:   imageReg,
		Builder:    builder,
		RecipesDir: resolveRecipesDir(),
		Sandboxes:  sbxMgr,
		Lifecycle:  rtCtrl.HandleLifecycle,
		Exec:       execSvc,
		PTY:        ptySvc,
		Logs:       logsSvc,
		Ports:      portsSvc,
		Home:       homeSvc,
		Quota:      quotaMgr,
		Checkpoint: ckptSvc,
		Restore:    restoreSvc,
		Diff:       diffSvc,
		GC:         gcSvc,
		Usage:      usageSvc,
		Stats:      statsCol,
		OOMHistory: oomHist,
	})
	if err := srv.Start(); err != nil {
		return fmt.Errorf("start api server: %w", err)
	}

	logger.Info("stratad started",
		slog.String("version", version),
		slog.String("data_dir", cfg.DataDir),
		slog.Any("listeners", srv.ListenAddrs()),
	)

	<-ctx.Done()
	logger.Info("stratad shutting down")

	ptyCloseCtx, ptyCloseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = ptySvc.Close(ptyCloseCtx)
	ptyCloseCancel()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

func resolveStrataInitBinary() string {
	var candidates []string
	if env := cleanAbsEnvPath("STRATA_INIT_BIN"); env != "" {
		candidates = append(candidates, env)
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "strata-init"))
	}
	candidates = append(candidates, "/usr/local/bin/strata-init", "bin/strata-init")
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() { // #nosec G703 -- candidates are constants, executable sibling, or validated clean paths
			return c
		}
	}
	return ""
}

func resolveRecipesDir() string {
	if env := cleanAbsEnvPath("STRATA_RECIPES_DIR"); env != "" {
		if st, err := os.Stat(env); err == nil && st.IsDir() { // #nosec G703 -- validated clean path from daemon environment
			return env
		}
	}
	for _, c := range []string{"/etc/strata/images", "images"} {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return ""
}

func cleanAbsEnvPath(key string) string {
	raw := os.Getenv(key)
	if raw == "" {
		return ""
	}
	clean := filepath.Clean(raw)
	abs, err := filepath.Abs(clean)
	if err != nil {
		return ""
	}
	return abs
}

type compositeLimitsApplier struct {
	cg  sandbox.LiveLimitsApplier
	net sandbox.LiveLimitsApplier
}

func (c compositeLimitsApplier) ApplyLimits(ctx context.Context, sandboxID string, limits sandbox.Limits) error {
	var errs []error
	if c.cg != nil {
		if err := c.cg.ApplyLimits(ctx, sandboxID, limits); err != nil {
			errs = append(errs, err)
		}
	}
	if c.net != nil {
		if err := c.net.ApplyLimits(ctx, sandboxID, limits); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type lateRebaseExecutor struct {
	ctrl *runtime.Controller
}

func (l *lateRebaseExecutor) Start(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	return l.ctrl.Start(ctx, sandboxID)
}

func (l *lateRebaseExecutor) Stop(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	return l.ctrl.Stop(ctx, sandboxID)
}

func (l *lateRebaseExecutor) Exec(ctx context.Context, sandboxID string, req rebase.ExecArgs) (rebase.ExecOutput, error) {
	runCtx := ctx
	if req.TimeoutS > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutS)*time.Second)
		defer cancel()
	}
	w := &cappedBuffer{max: rebase.MaxCapturedOutputBytes}
	res, err := l.ctrl.Exec(runCtx, sandboxID, runtime.ExecOptions{
		ContainerID: sandboxID,
		Args:        req.Args,
		Env:         req.Env,
		User:        req.User,
		Stdout:      w,
		Stderr:      w,
	})
	return rebase.ExecOutput{
		ExitCode:  res.ExitCode,
		Output:    w.buf.String(),
		Truncated: w.truncated,
	}, err
}

type cappedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.max - c.buf.Len()
	if rem > 0 {
		take := min(len(p), rem)
		_, _ = c.buf.Write(p[:take])
		if take < len(p) {
			c.truncated = true
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

type sqliteAPIAuditLogger struct {
	st *store.Store
}

func (l *sqliteAPIAuditLogger) RecordAPI(ctx context.Context, entry api.AuditEntry) error {
	if l == nil || l.st == nil {
		return nil
	}
	outcome := "ok"
	if entry.StatusCode >= 400 {
		outcome = "error"
	}
	details, _ := json.Marshal(map[string]any{
		"method":      entry.Method,
		"path":        entry.Path,
		"status_code": entry.StatusCode,
		"request_id":  entry.RequestID,
	})
	_, err := l.st.DB().ExecContext(ctx, `
		INSERT INTO audit (actor, owner_id, sandbox_id, action, resource, outcome, details_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.Actor, entry.OwnerID, entry.SandboxID, entry.Action, entry.Path, outcome, string(details), entry.Timestamp.UnixNano(),
	)
	return err
}

func initBlobStore(cfg *config.Config) (blobstore.BlobStore, func() error, error) {
	switch cfg.BlobStore.Type {
	case "", "localfs":
		dir := cfg.BlobStore.LocalFS.Path
		if dir == "" {
			dir = filepath.Join(cfg.DataDir, "blobs")
		}
		ls, err := blobstore.NewLocalFS(dir)
		if err != nil {
			return nil, nil, err
		}
		return ls, ls.Close, nil
	case "http":
		hc, err := blobstore.NewHTTP(blobstore.HTTPConfig{
			URL:       cfg.BlobStore.HTTP.URL,
			TokenFile: cfg.BlobStore.HTTP.TokenFile,
			CA:        cfg.BlobStore.HTTP.CA,
		})
		if err != nil {
			return nil, nil, err
		}
		return hc, hc.Close, nil
	default:
		return nil, nil, fmt.Errorf("unsupported blobstore type %q", cfg.BlobStore.Type)
	}
}

type lazyKeyProvider struct {
	mu       sync.Mutex
	cfg      *config.Config
	provider keys.KeyProvider
}

func newLazyKeyProvider(cfg *config.Config) *lazyKeyProvider {
	return &lazyKeyProvider{cfg: cfg}
}

func (l *lazyKeyProvider) Get() (keys.KeyProvider, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.provider != nil {
		return l.provider, nil
	}
	switch l.cfg.Keys.Type {
	case "", "local":
		lp, err := keys.NewLocalProvider(l.cfg.Keys.Local.MasterKeyFile)
		if err != nil {
			return nil, err
		}
		l.provider = lp
		return lp, nil
	case "http":
		hp, err := keys.NewHTTPProvider(keys.HTTPConfig{
			URL:       l.cfg.Keys.HTTP.URL,
			TokenFile: l.cfg.Keys.HTTP.TokenFile,
			CA:        l.cfg.Keys.HTTP.CA,
		})
		if err != nil {
			return nil, err
		}
		l.provider = hp
		return hp, nil
	default:
		return nil, fmt.Errorf("unsupported keys provider type %q", l.cfg.Keys.Type)
	}
}

func (l *lazyKeyProvider) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.provider == nil {
		return nil
	}
	err := l.provider.Close()
	l.provider = nil
	return err
}
