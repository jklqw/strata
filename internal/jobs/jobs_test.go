package jobs_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/store"
)

func waitForJob(t *testing.T, r *jobs.Runner, id string, pred func(jobs.Job) bool) jobs.Job {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		j, err := r.Get(t.Context(), id)
		if err == nil && pred(j) {
			return j
		}
		time.Sleep(15 * time.Millisecond)
	}
	j, err := r.Get(t.Context(), id)
	t.Fatalf("timed out waiting for job %s predicate (last=%+v err=%v)", id, j, err)
	return jobs.Job{}
}

func TestJobProgressAndHTTPRoutes(t *testing.T) {
	st, err := store.Open(t.Context(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	bus := events.NewBus(st, 100)
	runner, err := jobs.NewRunner(jobs.RunnerOptions{
		Store:   st,
		Bus:     bus,
		Workers: 2,
	})
	if err != nil {
		t.Fatalf("new runner: %v", err)
	}

	runner.Register("echo", func(ctx context.Context, rep jobs.Reporter) (json.RawMessage, error) {
		if err := rep.Progress(ctx, 25, "quarter"); err != nil {
			return nil, err
		}
		if err := rep.Progress(ctx, 75, "three-quarters"); err != nil {
			return nil, err
		}
		return json.RawMessage(`{"ok":true}`), nil
	})
	if err := runner.Start(t.Context()); err != nil {
		t.Fatalf("start runner: %v", err)
	}
	defer runner.Close()

	j, err := runner.Submit(t.Context(), jobs.SubmitRequest{
		Kind:      "echo",
		OwnerID:   "u_1",
		SandboxID: "sbx_1",
		Payload:   json.RawMessage(`{"step":"init"}`),
	})
	if err != nil {
		t.Fatalf("submit job: %v", err)
	}

	done := waitForJob(t, runner, j.ID, func(cur jobs.Job) bool {
		return cur.Status == jobs.StatusCompleted
	})
	if done.ProgressPct != 100 || string(done.Result) != `{"ok":true}` {
		t.Fatalf("unexpected completed job: %+v", done)
	}

	mux := http.NewServeMux()
	jobs.RegisterRoutes(mux, runner)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/jobs/"+j.ID, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/jobs/%s status=%d body=%s", j.ID, rec.Code, rec.Body.String())
	}

	cancelReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/jobs/"+j.ID+":cancel", nil)
	cancelRec := httptest.NewRecorder()
	mux.ServeHTTP(cancelRec, cancelReq)
	if cancelRec.Code != http.StatusConflict {
		t.Fatalf("cancel completed job status=%d, want 409", cancelRec.Code)
	}

	evs, err := bus.ListSince(t.Context(), 0, events.Filter{OwnerID: "u_1"})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(evs) < 5 {
		t.Fatalf("expected queued+started+2*progress+completed events, got %d", len(evs))
	}
}

func TestJobCancelRunningAndQueued(t *testing.T) {
	st, err := store.Open(t.Context(), ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	bus := events.NewBus(st, 100)
	runner, err := jobs.NewRunner(jobs.RunnerOptions{
		Store:   st,
		Bus:     bus,
		Workers: 1,
	})
	if err != nil {
		t.Fatalf("new runner: %v", err)
	}

	startedCh := make(chan struct{})
	runner.Register("long", func(ctx context.Context, rep jobs.Reporter) (json.RawMessage, error) {
		close(startedCh)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err := runner.Start(t.Context()); err != nil {
		t.Fatalf("start runner: %v", err)
	}
	defer runner.Close()

	first, err := runner.Submit(t.Context(), jobs.SubmitRequest{Kind: "long", OwnerID: "u_cancel"})
	if err != nil {
		t.Fatalf("submit first: %v", err)
	}
	<-startedCh

	// Single worker is busy on first, so second stays queued and can be canceled immediately.
	second, err := runner.Submit(t.Context(), jobs.SubmitRequest{Kind: "long", OwnerID: "u_cancel"})
	if err != nil {
		t.Fatalf("submit second: %v", err)
	}

	mux := http.NewServeMux()
	jobs.RegisterRoutes(mux, runner)

	reqQueued := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/jobs/"+second.ID+":cancel", nil)
	recQueued := httptest.NewRecorder()
	mux.ServeHTTP(recQueued, reqQueued)
	if recQueued.Code != http.StatusOK {
		t.Fatalf("cancel queued job status=%d body=%s", recQueued.Code, recQueued.Body.String())
	}

	reqRunning := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/jobs/"+first.ID+":cancel", nil)
	recRunning := httptest.NewRecorder()
	mux.ServeHTTP(recRunning, reqRunning)
	if recRunning.Code != http.StatusOK {
		t.Fatalf("cancel running job status=%d body=%s", recRunning.Code, recRunning.Body.String())
	}

	j1 := waitForJob(t, runner, first.ID, func(cur jobs.Job) bool { return cur.Status == jobs.StatusCanceled })
	j2 := waitForJob(t, runner, second.ID, func(cur jobs.Job) bool { return cur.Status == jobs.StatusCanceled })
	if !j1.CancelRequested || !j2.CancelRequested {
		t.Fatalf("expected CancelRequested=true on both canceled jobs")
	}
}

func TestJobCrashResumeAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "jobs.db")

	st1, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("open st1: %v", err)
	}
	bus1 := events.NewBus(st1, 100)
	r1, err := jobs.NewRunner(jobs.RunnerOptions{
		Store:   st1,
		Bus:     bus1,
		Workers: 1,
	})
	if err != nil {
		t.Fatalf("new r1: %v", err)
	}

	at40Ch := make(chan struct{})
	r1.Register("checkpoint", func(ctx context.Context, rep jobs.Reporter) (json.RawMessage, error) {
		if err := rep.Progress(ctx, 40, "chunks uploaded"); err != nil {
			return nil, err
		}
		close(at40Ch)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err := r1.Start(t.Context()); err != nil {
		t.Fatalf("start r1: %v", err)
	}

	submitted, err := r1.Submit(t.Context(), jobs.SubmitRequest{
		Kind:      "checkpoint",
		OwnerID:   "u_resume",
		SandboxID: "sbx_resume",
	})
	if err != nil {
		t.Fatalf("submit job: %v", err)
	}
	<-at40Ch

	// Simulate daemon shutdown / crash mid-flight without canceling the job.
	r1.Close()
	_ = st1.Close()

	// Also insert a synthetic crashed job that had cancel_requested=1 to verify recovery honors it.
	st2, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("reopen st2: %v", err)
	}
	defer func() { _ = st2.Close() }()

	if err := st2.Tx(t.Context(), func(tx *sql.Tx) error {
		now := time.Now().UTC().UnixNano()
		_, err := tx.ExecContext(
			t.Context(),
			`INSERT INTO jobs (id, kind, owner_id, sandbox_id, status, progress_pct, cancel_requested, created_at, updated_at)
			 VALUES ('job_crashed_cancel', 'checkpoint', 'u_resume', 'sbx_resume', 'running', 10, 1, ?, ?)`,
			now, now,
		)
		return err
	}); err != nil {
		t.Fatalf("insert synthetic canceled-running job: %v", err)
	}

	bus2 := events.NewBus(st2, 100)
	r2, err := jobs.NewRunner(jobs.RunnerOptions{
		Store:   st2,
		Bus:     bus2,
		Workers: 2,
	})
	if err != nil {
		t.Fatalf("new r2: %v", err)
	}

	var mu sync.Mutex
	resumedFromPct := -1
	r2.Register("checkpoint", func(ctx context.Context, rep jobs.Reporter) (json.RawMessage, error) {
		mu.Lock()
		resumedFromPct = rep.Job().ProgressPct
		mu.Unlock()
		if err := rep.Progress(ctx, 100, "manifest sealed"); err != nil {
			return nil, err
		}
		return json.RawMessage(`{"resumed":true}`), nil
	})
	if err := r2.Start(t.Context()); err != nil {
		t.Fatalf("start r2: %v", err)
	}
	defer r2.Close()

	completed := waitForJob(t, r2, submitted.ID, func(cur jobs.Job) bool {
		return cur.Status == jobs.StatusCompleted
	})
	mu.Lock()
	gotPct := resumedFromPct
	mu.Unlock()
	if gotPct != 40 {
		t.Fatalf("resumed handler saw ProgressPct=%d, want 40", gotPct)
	}
	if string(completed.Result) != `{"resumed":true}` {
		t.Fatalf("unexpected resumed result: %s", completed.Result)
	}

	canceledRecovered, err := r2.Get(t.Context(), "job_crashed_cancel")
	if err != nil {
		t.Fatalf("get recovered cancel job: %v", err)
	}
	if canceledRecovered.Status != jobs.StatusCanceled {
		t.Fatalf("expected crashed cancel_requested job to become canceled, got %s", canceledRecovered.Status)
	}

	if _, err := r2.Submit(t.Context(), jobs.SubmitRequest{Kind: "missing"}); !errors.Is(err, jobs.ErrUnknownKind) {
		t.Fatalf("expected ErrUnknownKind, got %v", err)
	}
}
