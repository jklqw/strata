package metrics

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jklqw/strata/internal/stats"
)

// DefaultMaxSandboxSeries caps per-sandbox metric series emitted to Prometheus.
const DefaultMaxSandboxSeries = 500

// Registry tracks daemon-level operational counters and exposes bounded-cardinality
// Prometheus text format (v0.0.4) without external dependencies.
type Registry struct {
	version          string
	maxSandboxSeries int
	statsCollector   *stats.Collector

	mu                 sync.Mutex
	gcRunsTotal        atomic.Int64
	gcErrorsTotal      atomic.Int64
	blobErrorsTotal    atomic.Int64
	hookSuccessTotal   atomic.Int64
	hookFailureTotal   atomic.Int64
	abuseSuspectTotal  atomic.Int64
	reconcileDriftLast atomic.Int64
	jobQueueDepth      atomic.Int64
	blobOpCount        atomic.Int64
	blobOpDurationMS   atomic.Int64
	healthy            atomic.Int64
	abuseByKey         map[string]int64
	cacheStatsFn       func() (hits, misses, evictions, bytes int64)
}

// NewRegistry constructs a Prometheus metrics Registry.
func NewRegistry(version string, collector *stats.Collector, maxSandboxSeries int) *Registry {
	if maxSandboxSeries <= 0 {
		maxSandboxSeries = DefaultMaxSandboxSeries
	}
	if strings.TrimSpace(version) == "" {
		version = "dev"
	}
	r := &Registry{
		version:          version,
		maxSandboxSeries: maxSandboxSeries,
		statsCollector:   collector,
		abuseByKey:       make(map[string]int64),
	}
	r.healthy.Store(1)
	return r
}

// SetHealthy sets the daemon health gauge (1=healthy, 0=unhealthy).
func (r *Registry) SetHealthy(ok bool) {
	if ok {
		r.healthy.Store(1)
	} else {
		r.healthy.Store(0)
	}
}

// IncGCRun increments GC run/error counters.
func (r *Registry) IncGCRun(failed bool) {
	r.gcRunsTotal.Add(1)
	if failed {
		r.gcErrorsTotal.Add(1)
	}
}

// ObserveBlobOp records a blobstore operation duration and optional error.
func (r *Registry) ObserveBlobOp(d time.Duration, failed bool) {
	r.blobOpCount.Add(1)
	r.blobOpDurationMS.Add(d.Milliseconds())
	if failed {
		r.blobErrorsTotal.Add(1)
	}
}

// IncHookResult records a hook delivery outcome.
func (r *Registry) IncHookResult(ok bool) {
	if ok {
		r.hookSuccessTotal.Add(1)
	} else {
		r.hookFailureTotal.Add(1)
	}
}

// IncAbuseSuspect increments bounded-cardinality abuse suspect counters (signal + hashed owner).
func (r *Registry) IncAbuseSuspect(signal, ownerID string) {
	r.abuseSuspectTotal.Add(1)
	key := promEscape(signal) + "|" + hashOwner(ownerID)
	r.mu.Lock()
	if len(r.abuseByKey) < r.maxSandboxSeries {
		r.abuseByKey[key]++
	} else if _, ok := r.abuseByKey[key]; ok {
		r.abuseByKey[key]++
	}
	r.mu.Unlock()
}

// SetCacheStatsFunc registers a callback exporting chunk cache Prometheus counters/gauges.
func (r *Registry) SetCacheStatsFunc(fn func() (hits, misses, evictions, bytes int64)) {
	r.mu.Lock()
	r.cacheStatsFn = fn
	r.mu.Unlock()
}

// SetJobQueueDepth sets the current queued/running job count.
func (r *Registry) SetJobQueueDepth(n int64) { r.jobQueueDepth.Store(n) }

// SetReconcileDrift sets the latest reconcile drift item count.
func (r *Registry) SetReconcileDrift(n int64) { r.reconcileDriftLast.Store(n) }

func hashOwner(ownerID string) string {
	sum := sha256.Sum256([]byte(ownerID))
	return hex.EncodeToString(sum[:6]) // 12 hex chars (bounded opaque label)
}

func promEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

// WritePrometheus writes Prometheus text exposition v0.0.4 metrics to w.
func (r *Registry) WritePrometheus(w io.Writer) {
	r.mu.Lock()
	defer r.mu.Unlock()

	writeGauge(w, "strata_build_info", "Build metadata for stratad.", fmt.Sprintf(`{version="%s"} 1`, promEscape(r.version)))
	writeGauge(w, "strata_daemon_healthy", "1 if stratad is healthy, 0 otherwise.", fmt.Sprintf(" %d", r.healthy.Load()))
	writeGauge(w, "strata_job_queue_depth", "Current queued and running background jobs.", fmt.Sprintf(" %d", r.jobQueueDepth.Load()))
	writeGauge(w, "strata_reconcile_drift_items", "Drift items detected on last reconcile.", fmt.Sprintf(" %d", r.reconcileDriftLast.Load()))
	writeCounter(w, "strata_gc_runs_total", "Total GC sweeps executed.", fmt.Sprintf(" %d", r.gcRunsTotal.Load()))
	writeCounter(w, "strata_gc_errors_total", "Total failed GC sweeps.", fmt.Sprintf(" %d", r.gcErrorsTotal.Load()))
	writeCounter(w, "strata_blobstore_ops_total", "Total blobstore operations.", fmt.Sprintf(" %d", r.blobOpCount.Load()))
	writeCounter(w, "strata_blobstore_duration_ms_sum", "Cumulative blobstore operation latency in ms.", fmt.Sprintf(" %d", r.blobOpDurationMS.Load()))
	writeCounter(w, "strata_blobstore_errors_total", "Total blobstore operation errors.", fmt.Sprintf(" %d", r.blobErrorsTotal.Load()))
	writeCounter(w, "strata_hook_deliveries_total", "Total webhook deliveries by outcome.", fmt.Sprintf(`{outcome="ok"} %d`, r.hookSuccessTotal.Load()))
	_, _ = fmt.Fprintf(w, "strata_hook_deliveries_total{outcome=\"error\"} %d\n", r.hookFailureTotal.Load())
	writeCounter(w, "strata_abuse_suspect_total", "Total abuse.suspect events emitted.", fmt.Sprintf(" %d", r.abuseSuspectTotal.Load()))
	if r.cacheStatsFn != nil {
		hits, misses, evictions, cbytes := r.cacheStatsFn()
		writeCounter(w, "strata_cache_hits_total", "Total local chunk cache hits.", fmt.Sprintf(" %d", hits))
		writeCounter(w, "strata_cache_misses_total", "Total local chunk cache misses.", fmt.Sprintf(" %d", misses))
		writeCounter(w, "strata_cache_evictions_total", "Total local chunk cache LRU evictions.", fmt.Sprintf(" %d", evictions))
		writeGauge(w, "strata_cache_bytes", "Current bytes stored in local chunk cache.", fmt.Sprintf(" %d", cbytes))
	}

	if r.statsCollector == nil {
		return
	}
	samples := r.statsCollector.LatestByOwner("")
	sort.Slice(samples, func(i, j int) bool { return samples[i].SandboxID < samples[j].SandboxID })

	omitted := 0
	if len(samples) > r.maxSandboxSeries {
		omitted = len(samples) - r.maxSandboxSeries
		samples = samples[:r.maxSandboxSeries]
	}
	writeGauge(w, "strata_metrics_sandboxes_omitted", "Number of sandboxes omitted due to cardinality cap.", fmt.Sprintf(" %d", omitted))

	if len(samples) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w, "# HELP strata_sandbox_memory_bytes Current sandbox memory usage in bytes.")
	_, _ = fmt.Fprintln(w, "# TYPE strata_sandbox_memory_bytes gauge")
	_, _ = fmt.Fprintln(w, "# HELP strata_sandbox_cpu_percent Normalized sandbox CPU usage percentage.")
	_, _ = fmt.Fprintln(w, "# TYPE strata_sandbox_cpu_percent gauge")
	_, _ = fmt.Fprintln(w, "# HELP strata_sandbox_pids_current Current number of PIDs in sandbox.")
	_, _ = fmt.Fprintln(w, "# TYPE strata_sandbox_pids_current gauge")
	_, _ = fmt.Fprintln(w, "# HELP strata_sandbox_disk_home_bytes Sandbox home directory bytes.")
	_, _ = fmt.Fprintln(w, "# TYPE strata_sandbox_disk_home_bytes gauge")
	_, _ = fmt.Fprintln(w, "# HELP strata_sandbox_disk_system_bytes Sandbox system diff bytes.")
	_, _ = fmt.Fprintln(w, "# TYPE strata_sandbox_disk_system_bytes gauge")

	for _, s := range samples {
		lbl := fmt.Sprintf(`{sandbox_id="%s",owner_hash="%s"}`, promEscape(s.SandboxID), hashOwner(s.OwnerID))
		_, _ = fmt.Fprintf(w, "strata_sandbox_memory_bytes%s %d\n", lbl, s.MemCurrentBytes)
		_, _ = fmt.Fprintf(w, "strata_sandbox_cpu_percent%s %.2f\n", lbl, s.CPUPercent)
		_, _ = fmt.Fprintf(w, "strata_sandbox_pids_current%s %d\n", lbl, s.PIDsCurrent)
		_, _ = fmt.Fprintf(w, "strata_sandbox_disk_home_bytes%s %d\n", lbl, s.DiskHomeBytes)
		_, _ = fmt.Fprintf(w, "strata_sandbox_disk_system_bytes%s %d\n", lbl, s.DiskSystemBytes)
	}
}

func writeGauge(w io.Writer, name, help, suffix string) {
	_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s%s\n", name, help, name, name, suffix)
}

func writeCounter(w io.Writer, name, help, suffix string) {
	_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s%s\n", name, help, name, name, suffix)
}

// Handler returns an http.Handler serving /metrics, optionally protected by a bearer token file.
func (r *Registry) Handler(bearerTokenFile string) (http.Handler, error) {
	var token []byte
	if strings.TrimSpace(bearerTokenFile) != "" {
		raw, err := os.ReadFile(filepath.Clean(bearerTokenFile))
		if err != nil {
			return nil, fmt.Errorf("read metrics bearer token file: %w", err)
		}
		t := strings.TrimSpace(string(raw))
		if t == "" {
			return nil, fmt.Errorf("metrics bearer token file %q is empty", bearerTokenFile)
		}
		token = []byte(t)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/metrics" {
			http.NotFound(w, req)
			return
		}
		if len(token) > 0 {
			auth := req.Header.Get("Authorization")
			cand, ok := strings.CutPrefix(auth, "Bearer ")
			if !ok || len(cand) != len(token) || subtle.ConstantTimeCompare([]byte(cand), token) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		r.WritePrometheus(w)
	}), nil
}
