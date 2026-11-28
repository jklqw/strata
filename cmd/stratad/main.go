package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/host"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/log"
	"github.com/jklqw/strata/internal/store"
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

	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return fmt.Errorf("open sqlite store: %w", err)
	}
	defer func() { _ = st.Close() }()

	bus := events.NewBus(st, cfg.Events.Ring)

	runner, err := jobs.NewRunner(jobs.RunnerOptions{
		Store:   st,
		Bus:     bus,
		Logger:  logger,
		Workers: cfg.Checkpoint.Parallelism,
	})
	if err != nil {
		return fmt.Errorf("init job runner: %w", err)
	}
	if err := runner.Start(ctx); err != nil {
		return fmt.Errorf("start job runner: %w", err)
	}
	defer runner.Close()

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

	srv, err := api.NewServer(api.ServerOptions{
		Config:     cfg,
		Logger:     logger,
		ReadyCheck: st.Ping,
	})
	if err != nil {
		return fmt.Errorf("init api server: %w", err)
	}
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		mux.Handle("GET /v1/events", events.NewSSEHandler(bus))
		mux.Handle("GET /v1/host", host.NewHandler(cfg, nil))
		jobs.RegisterRoutes(mux, runner)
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

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}
