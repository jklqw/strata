package main

import (
	"net/http"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/cgroup"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/diff"
	"github.com/jklqw/strata/internal/events"
	strataexec "github.com/jklqw/strata/internal/exec"
	"github.com/jklqw/strata/internal/gc"
	stratahome "github.com/jklqw/strata/internal/home"
	"github.com/jklqw/strata/internal/host"
	"github.com/jklqw/strata/internal/imagebuild"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/layers"
	stratalogs "github.com/jklqw/strata/internal/logs"
	strataports "github.com/jklqw/strata/internal/ports"
	stratapty "github.com/jklqw/strata/internal/pty"
	"github.com/jklqw/strata/internal/quota"
	"github.com/jklqw/strata/internal/restore"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/stats"
	"github.com/jklqw/strata/internal/usage"
)

type routeDeps struct {
	Config     *config.Config
	Bus        *events.Bus
	Runner     *jobs.Runner
	LayerStore *layers.Store
	Registry   *images.Registry
	Builder    *imagebuild.Builder
	RecipesDir string
	Sandboxes  *sandbox.Manager
	Lifecycle  sandbox.LifecycleHandler
	Exec       *strataexec.Service
	PTY        *stratapty.Service
	Logs       *stratalogs.Service
	Ports      *strataports.Service
	Home       *stratahome.Service
	Quota      *quota.Manager
	Checkpoint *checkpoint.Service
	Restore    *restore.Service
	Diff       *diff.Service
	GC         *gc.Service
	Usage      *usage.Service
	Stats      *stats.Collector
	OOMHistory *cgroup.OOMHistoryStore
}

func registerDaemonRoutes(srv *api.Server, deps routeDeps) {
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		mux.Handle("GET /v1/events", events.NewSSEHandler(deps.Bus))
		mux.Handle("GET /v1/host", host.NewHandler(deps.Config, nil))
		jobs.RegisterRoutes(mux, deps.Runner)
		imagebuild.RegisterRoutes(mux, imagebuild.HandlerOptions{
			LayerStore: deps.LayerStore,
			Registry:   deps.Registry,
			Builder:    deps.Builder,
			Runner:     deps.Runner,
			RecipesDir: deps.RecipesDir,
		})
		sandbox.RegisterRoutes(mux, sandbox.HandlerOptions{
			Manager:          deps.Sandboxes,
			LifecycleHandler: deps.Lifecycle,
		})
		strataexec.RegisterRoutes(mux, deps.Exec)
		stratapty.RegisterRoutes(mux, deps.PTY)
		stratalogs.RegisterRoutes(mux, deps.Logs)
		strataports.RegisterRoutes(mux, deps.Ports)
		stratahome.RegisterRoutes(mux, deps.Home)
		quota.RegisterRoutes(mux, deps.Quota)
		var restoreHandler checkpoint.RestoreActionHandler
		if deps.Restore != nil {
			restoreHandler = deps.Restore.HandleAction
		}
		checkpoint.RegisterRoutes(mux, checkpoint.HandlerOptions{
			Service:        deps.Checkpoint,
			RestoreHandler: restoreHandler,
		})
		diff.RegisterRoutes(mux, deps.Diff)
		gc.RegisterRoutes(mux, gc.HandlerOptions{Service: deps.GC})
		usage.RegisterRoutes(mux, usage.HandlerOptions{Service: deps.Usage})
		col := deps.Stats
		if col == nil {
			col = stats.NewCollector(stats.Options{})
		}
		stats.NewHandler(col).Register(mux)
		cgroup.RegisterOOMRoutes(mux, deps.OOMHistory)
	})
}
