package jobs

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/store"
)

// Status represents a persistent asynchronous job lifecycle state.
type Status string

const (
	// StatusQueued indicates the job is persisted and waiting for a worker.
	StatusQueued Status = "queued"
	// StatusRunning indicates a worker is actively executing the job handler.
	StatusRunning Status = "running"
	// StatusCompleted indicates the job finished successfully.
	StatusCompleted Status = "completed"
	// StatusFailed indicates the job exited with an error.
	StatusFailed Status = "failed"
	// StatusCanceled indicates the job was canceled before completion.
	StatusCanceled Status = "canceled"
)

// IsTerminal reports whether s represents a final job state.
func (s Status) IsTerminal() bool {
	return s == StatusCompleted || s == StatusFailed || s == StatusCanceled
}

var (
	// ErrNotFound is returned when a requested job ID does not exist.
	ErrNotFound = errors.New("job not found")
	// ErrUnknownKind is returned when submitting a job kind without a registered handler.
	ErrUnknownKind = errors.New("unknown job kind")
	// ErrAlreadyFinished is returned when attempting to cancel a completed or failed job.
	ErrAlreadyFinished = errors.New("job already finished")
)

// Job represents an asynchronous long-running control-plane operation persisted in SQLite.
type Job struct {
	ID              string          `json:"id"`
	Kind            string          `json:"kind"`
	OwnerID         string          `json:"owner_id,omitempty"`
	SandboxID       string          `json:"sandbox_id,omitempty"`
	Status          Status          `json:"status"`
	ProgressPct     int             `json:"progress_pct"`
	ProgressMsg     string          `json:"progress_msg,omitempty"`
	Payload         json.RawMessage `json:"payload,omitempty"`
	Result          json.RawMessage `json:"result,omitempty"`
	ErrorMsg        string          `json:"error,omitempty"`
	CancelRequested bool            `json:"cancel_requested"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
	StartedAt       *time.Time      `json:"started_at,omitempty"`
	FinishedAt      *time.Time      `json:"finished_at,omitempty"`
}

// SubmitRequest defines parameters for queuing a persistent job.
type SubmitRequest struct {
	Kind      string
	OwnerID   string
	SandboxID string
	Payload   json.RawMessage
}

// Reporter allows running job handlers to inspect the current job state and persist progress.
type Reporter interface {
	Job() Job
	Progress(ctx context.Context, pct int, msg string) error
}

// Handler executes a job of a registered kind. Returning a non-nil result persists result_json.
type Handler func(ctx context.Context, rep Reporter) (json.RawMessage, error)

// Runner persists jobs in SQLite, executes them with bounded concurrency, publishes events,
// supports cooperative cancellation, and recovers interrupted jobs across daemon restarts.
type Runner struct {
	store   *store.Store
	bus     *events.Bus
	logger  *slog.Logger
	workers int

	mu         sync.Mutex
	handlers   map[string]Handler
	started    bool
	stopped    bool
	queue      []string
	wakeCh     chan struct{}
	active     map[string]context.CancelFunc
	workerCtx  context.Context
	workerStop context.CancelFunc
	wg         sync.WaitGroup
}

// RunnerOptions configures a persistent job Runner.
type RunnerOptions struct {
	Store   *store.Store
	Bus     *events.Bus
	Logger  *slog.Logger
	Workers int
}

// NewRunner constructs a Runner backed by Store and publishing events to Bus.
func NewRunner(opts RunnerOptions) (*Runner, error) {
	if opts.Store == nil {
		return nil, errors.New("job runner requires non-nil store")
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = 4
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Runner{
		store:    opts.Store,
		bus:      opts.Bus,
		logger:   logger,
		workers:  workers,
		handlers: make(map[string]Handler),
		wakeCh:   make(chan struct{}, 1),
		active:   make(map[string]context.CancelFunc),
	}, nil
}

// Register binds a handler function to a job kind before Start is called.
func (r *Runner) Register(kind string, fn Handler) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handlers[strings.TrimSpace(kind)] = fn
}

// Start recovers any persisted queued or interrupted running jobs and launches worker goroutines.
func (r *Runner) Start(ctx context.Context) error {
	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return nil
	}
	r.stopped = false
	r.started = true
	wCtx, wCancel := context.WithCancel(context.Background())
	r.workerCtx = wCtx
	r.workerStop = wCancel
	r.mu.Unlock()

	if err := r.recover(ctx); err != nil {
		wCancel()
		r.mu.Lock()
		r.started = false
		r.mu.Unlock()
		return err
	}

	for i := 0; i < r.workers; i++ {
		r.wg.Add(1)
		go r.workerLoop()
	}
	r.notify()
	return nil
}

// Close halts workers cleanly without marking mid-flight jobs as failed or canceled so they
// can resume on the next daemon start.
func (r *Runner) Close() {
	r.mu.Lock()
	if !r.started || r.stopped {
		r.mu.Unlock()
		return
	}
	r.stopped = true
	cancel := r.workerStop
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	r.wg.Wait()
}

func (r *Runner) recover(ctx context.Context) error {
	rows, err := r.store.DB().QueryContext(
		ctx,
		`SELECT id, kind, owner_id, sandbox_id, status, cancel_requested
		 FROM jobs
		 WHERE status IN (?, ?)
		 ORDER BY created_at ASC`,
		string(StatusQueued), string(StatusRunning),
	)
	if err != nil {
		return fmt.Errorf("query recoverable jobs: %w", err)
	}
	type rowItem struct {
		id              string
		kind            string
		ownerID         string
		sandboxID       string
		status          Status
		cancelRequested bool
	}
	var items []rowItem
	for rows.Next() {
		var it rowItem
		var st string
		var cancelReq int
		if err := rows.Scan(&it.id, &it.kind, &it.ownerID, &it.sandboxID, &st, &cancelReq); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan recoverable job: %w", err)
		}
		it.status = Status(st)
		it.cancelRequested = cancelReq != 0
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	now := time.Now().UTC()
	var toEnqueue []string
	var pendingEvents []events.Event

	err = r.store.Tx(ctx, func(tx *sql.Tx) error {
		for _, it := range items {
			r.mu.Lock()
			_, hasHandler := r.handlers[it.kind]
			r.mu.Unlock()

			if it.cancelRequested {
				if _, err := tx.ExecContext(
					ctx,
					`UPDATE jobs SET status = ?, error_msg = ?, updated_at = ?, finished_at = ? WHERE id = ?`,
					string(StatusCanceled), "canceled before completion", now.UnixNano(), now.UnixNano(), it.id,
				); err != nil {
					return err
				}
				pendingEvents = append(pendingEvents, events.Event{
					Type:      events.EventJobCanceled,
					OwnerID:   it.ownerID,
					SandboxID: it.sandboxID,
					JobID:     it.id,
				})
				continue
			}

			if !hasHandler {
				if _, err := tx.ExecContext(
					ctx,
					`UPDATE jobs SET status = ?, error_msg = ?, updated_at = ?, finished_at = ? WHERE id = ?`,
					string(StatusFailed), fmt.Sprintf("no handler registered for job kind %q", it.kind), now.UnixNano(), now.UnixNano(), it.id,
				); err != nil {
					return err
				}
				pendingEvents = append(pendingEvents, events.Event{
					Type:      events.EventJobFailed,
					OwnerID:   it.ownerID,
					SandboxID: it.sandboxID,
					JobID:     it.id,
				})
				continue
			}

			if it.status == StatusRunning {
				if _, err := tx.ExecContext(
					ctx,
					`UPDATE jobs SET status = ?, updated_at = ? WHERE id = ?`,
					string(StatusQueued), now.UnixNano(), it.id,
				); err != nil {
					return err
				}
			}
			toEnqueue = append(toEnqueue, it.id)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("recover jobs: %w", err)
	}

	for _, ev := range pendingEvents {
		r.publish(ctx, ev)
	}

	if len(toEnqueue) > 0 {
		r.mu.Lock()
		r.queue = append(r.queue, toEnqueue...)
		r.mu.Unlock()
	}
	return nil
}

// Submit persists a new queued job, publishes job.queued, and schedules it for execution.
func (r *Runner) Submit(ctx context.Context, req SubmitRequest) (Job, error) {
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		return Job{}, errors.New("job kind must not be empty")
	}
	r.mu.Lock()
	_, ok := r.handlers[kind]
	r.mu.Unlock()
	if !ok {
		return Job{}, fmt.Errorf("%w: %s", ErrUnknownKind, kind)
	}

	payload := "{}"
	if len(req.Payload) > 0 {
		if !json.Valid(req.Payload) {
			return Job{}, errors.New("job payload must be valid JSON")
		}
		payload = string(req.Payload)
	}

	id, err := newJobID()
	if err != nil {
		return Job{}, err
	}
	now := time.Now().UTC()
	job := Job{
		ID:        id,
		Kind:      kind,
		OwnerID:   req.OwnerID,
		SandboxID: req.SandboxID,
		Status:    StatusQueued,
		Payload:   json.RawMessage(payload),
		Result:    json.RawMessage("{}"),
		CreatedAt: now,
		UpdatedAt: now,
	}

	err = r.store.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(
			ctx,
			`INSERT INTO jobs (
				id, kind, owner_id, sandbox_id, status,
				progress_pct, progress_msg, payload_json, result_json,
				error_msg, cancel_requested, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, 0, '', ?, '{}', '', 0, ?, ?)`,
			job.ID, job.Kind, job.OwnerID, job.SandboxID, string(job.Status),
			payload, now.UnixNano(), now.UnixNano(),
		)
		return err
	})
	if err != nil {
		return Job{}, fmt.Errorf("persist queued job: %w", err)
	}

	evPayload, _ := json.Marshal(map[string]any{"kind": job.Kind})
	r.publish(ctx, events.Event{
		Type:      events.EventJobQueued,
		OwnerID:   job.OwnerID,
		SandboxID: job.SandboxID,
		JobID:     job.ID,
		Payload:   evPayload,
	})

	r.mu.Lock()
	r.queue = append(r.queue, job.ID)
	r.mu.Unlock()
	r.notify()

	return job, nil
}

// Get fetches the latest persisted state of job id.
func (r *Runner) Get(ctx context.Context, id string) (Job, error) {
	row := r.store.DB().QueryRowContext(
		ctx,
		`SELECT id, kind, owner_id, sandbox_id, status, progress_pct, progress_msg,
		        payload_json, result_json, error_msg, cancel_requested,
		        created_at, updated_at, started_at, finished_at
		 FROM jobs WHERE id = ?`,
		id,
	)
	return scanJob(row)
}

// Cancel marks a queued job canceled immediately or signals an active worker context to abort.
func (r *Runner) Cancel(ctx context.Context, id string) (Job, error) {
	now := time.Now().UTC()
	var job Job
	var cancelImmediately bool
	var alreadyCanceled bool
	var alreadyFinished bool

	err := r.store.Tx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(
			ctx,
			`SELECT id, kind, owner_id, sandbox_id, status, progress_pct, progress_msg,
			        payload_json, result_json, error_msg, cancel_requested,
			        created_at, updated_at, started_at, finished_at
			 FROM jobs WHERE id = ?`,
			id,
		)
		var scanErr error
		job, scanErr = scanJob(row)
		if scanErr != nil {
			return scanErr
		}
		if job.Status == StatusCanceled {
			alreadyCanceled = true
			return nil
		}
		if job.Status.IsTerminal() {
			alreadyFinished = true
			return nil
		}

		job.CancelRequested = true
		job.UpdatedAt = now
		if job.Status == StatusQueued {
			cancelImmediately = true
			job.Status = StatusCanceled
			job.ErrorMsg = "canceled while queued"
			fin := now
			job.FinishedAt = &fin
			_, err := tx.ExecContext(
				ctx,
				`UPDATE jobs SET status = ?, cancel_requested = 1, error_msg = ?, updated_at = ?, finished_at = ? WHERE id = ?`,
				string(StatusCanceled), job.ErrorMsg, now.UnixNano(), fin.UnixNano(), id,
			)
			return err
		}

		_, err := tx.ExecContext(
			ctx,
			`UPDATE jobs SET cancel_requested = 1, updated_at = ? WHERE id = ?`,
			now.UnixNano(), id,
		)
		return err
	})
	if err != nil {
		return Job{}, err
	}
	if alreadyCanceled {
		return job, nil
	}
	if alreadyFinished {
		return job, ErrAlreadyFinished
	}

	if cancelImmediately {
		r.publish(ctx, events.Event{
			Type:      events.EventJobCanceled,
			OwnerID:   job.OwnerID,
			SandboxID: job.SandboxID,
			JobID:     job.ID,
		})
		return job, nil
	}

	r.mu.Lock()
	cancelFn := r.active[id]
	r.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	return job, nil
}

func (r *Runner) notify() {
	select {
	case r.wakeCh <- struct{}{}:
	default:
	}
}

func (r *Runner) popNext() (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.queue) > 0 {
		id := r.queue[0]
		r.queue = r.queue[1:]
		if id != "" {
			return id, true
		}
	}
	return "", false
}

func (r *Runner) workerLoop() {
	defer r.wg.Done()
	for {
		if r.workerCtx.Err() != nil {
			return
		}
		id, ok := r.popNext()
		if !ok {
			select {
			case <-r.workerCtx.Done():
				return
			case <-r.wakeCh:
				continue
			}
		}
		r.runJob(id)
	}
}

func (r *Runner) runJob(id string) {
	var job Job
	var skip bool
	now := time.Now().UTC()

	err := r.store.Tx(r.workerCtx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(
			r.workerCtx,
			`SELECT id, kind, owner_id, sandbox_id, status, progress_pct, progress_msg,
			        payload_json, result_json, error_msg, cancel_requested,
			        created_at, updated_at, started_at, finished_at
			 FROM jobs WHERE id = ?`,
			id,
		)
		var scanErr error
		job, scanErr = scanJob(row)
		if scanErr != nil {
			return scanErr
		}
		if job.Status != StatusQueued {
			skip = true
			return nil
		}
		if job.CancelRequested {
			skip = true
			job.Status = StatusCanceled
			job.ErrorMsg = "canceled before start"
			job.UpdatedAt = now
			fin := now
			job.FinishedAt = &fin
			_, err := tx.ExecContext(
				r.workerCtx,
				`UPDATE jobs SET status = ?, error_msg = ?, updated_at = ?, finished_at = ? WHERE id = ?`,
				string(StatusCanceled), job.ErrorMsg, now.UnixNano(), fin.UnixNano(), id,
			)
			return err
		}
		job.Status = StatusRunning
		job.UpdatedAt = now
		if job.StartedAt == nil {
			started := now
			job.StartedAt = &started
			_, err := tx.ExecContext(
				r.workerCtx,
				`UPDATE jobs SET status = ?, updated_at = ?, started_at = ? WHERE id = ?`,
				string(StatusRunning), now.UnixNano(), started.UnixNano(), id,
			)
			return err
		}
		_, err := tx.ExecContext(
			r.workerCtx,
			`UPDATE jobs SET status = ?, updated_at = ? WHERE id = ?`,
			string(StatusRunning), now.UnixNano(), id,
		)
		return err
	})
	if err != nil {
		if r.workerCtx.Err() == nil {
			r.logger.Error("claim job failed", slog.String("job_id", id), slog.String("error", err.Error()))
		}
		return
	}
	if skip {
		if job.Status == StatusCanceled {
			r.publish(context.Background(), events.Event{
				Type:      events.EventJobCanceled,
				OwnerID:   job.OwnerID,
				SandboxID: job.SandboxID,
				JobID:     job.ID,
			})
		}
		return
	}

	r.mu.Lock()
	handler := r.handlers[job.Kind]
	r.mu.Unlock()
	if handler == nil {
		r.finishJob(job, StatusFailed, nil, fmt.Sprintf("unknown job kind %q", job.Kind))
		return
	}

	evPayload, _ := json.Marshal(map[string]any{"kind": job.Kind})
	r.publish(r.workerCtx, events.Event{
		Type:      events.EventJobStarted,
		OwnerID:   job.OwnerID,
		SandboxID: job.SandboxID,
		JobID:     job.ID,
		Payload:   evPayload,
	})

	jobCtx, jobCancel := context.WithCancel(r.workerCtx)
	r.mu.Lock()
	r.active[job.ID] = jobCancel
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.active, job.ID)
		r.mu.Unlock()
		jobCancel()
	}()

	rep := &jobReporter{
		runner: r,
		job:    job,
		cancel: jobCancel,
	}
	resJSON, runErr := handler(jobCtx, rep)

	// If daemon is shutting down without an explicit job cancel request, leave status as
	// running in SQLite so the next Runner.Start() resumes it seamlessly.
	if r.workerCtx.Err() != nil {
		latest, getErr := r.Get(context.Background(), job.ID)
		if getErr == nil && !latest.CancelRequested {
			return
		}
	}

	if runErr != nil {
		latest, getErr := r.Get(context.Background(), job.ID)
		if errors.Is(runErr, context.Canceled) || (getErr == nil && latest.CancelRequested) {
			r.finishJob(job, StatusCanceled, nil, "canceled")
			return
		}
		r.finishJob(job, StatusFailed, nil, runErr.Error())
		return
	}

	r.finishJob(job, StatusCompleted, resJSON, "")
}

func (r *Runner) finishJob(job Job, status Status, resJSON json.RawMessage, errMsg string) {
	resultStr := "{}"
	if len(resJSON) > 0 && json.Valid(resJSON) {
		resultStr = string(resJSON)
	}
	now := time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := r.store.Tx(ctx, func(tx *sql.Tx) error {
		if status == StatusCompleted {
			_, err := tx.ExecContext(
				ctx,
				`UPDATE jobs SET status = ?, progress_pct = 100, result_json = ?, error_msg = '', updated_at = ?, finished_at = ? WHERE id = ?`,
				string(status), resultStr, now.UnixNano(), now.UnixNano(), job.ID,
			)
			return err
		}
		_, err := tx.ExecContext(
			ctx,
			`UPDATE jobs SET status = ?, result_json = ?, error_msg = ?, updated_at = ?, finished_at = ? WHERE id = ?`,
			string(status), resultStr, errMsg, now.UnixNano(), now.UnixNano(), job.ID,
		)
		return err
	})
	if err != nil {
		r.logger.Error("persist final job status failed", slog.String("job_id", job.ID), slog.String("error", err.Error()))
		return
	}

	evType := events.EventJobCompleted
	switch status {
	case StatusFailed:
		evType = events.EventJobFailed
	case StatusCanceled:
		evType = events.EventJobCanceled
	}
	payload, _ := json.Marshal(map[string]any{
		"kind":   job.Kind,
		"status": status,
		"error":  errMsg,
	})
	r.publish(ctx, events.Event{
		Type:      evType,
		OwnerID:   job.OwnerID,
		SandboxID: job.SandboxID,
		JobID:     job.ID,
		Payload:   payload,
	})
}

func (r *Runner) publish(ctx context.Context, ev events.Event) {
	if r.bus == nil {
		return
	}
	if ctx.Err() != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
	}
	if _, err := r.bus.Publish(ctx, ev); err != nil {
		r.logger.Warn("publish job event failed", slog.String("job_id", ev.JobID), slog.String("type", ev.Type), slog.String("error", err.Error()))
	}
}

type jobReporter struct {
	runner *Runner
	mu     sync.Mutex
	job    Job
	cancel context.CancelFunc
}

func (jr *jobReporter) Job() Job {
	jr.mu.Lock()
	defer jr.mu.Unlock()
	return jr.job
}

func (jr *jobReporter) Progress(ctx context.Context, pct int, msg string) error {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	now := time.Now().UTC()
	var cancelReq int

	err := jr.runner.store.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE jobs SET progress_pct = ?, progress_msg = ?, updated_at = ? WHERE id = ?`,
			pct, msg, now.UnixNano(), jr.job.ID,
		); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT cancel_requested FROM jobs WHERE id = ?`, jr.job.ID).Scan(&cancelReq)
	})
	if err != nil {
		return err
	}

	jr.mu.Lock()
	jr.job.ProgressPct = pct
	jr.job.ProgressMsg = msg
	jr.job.UpdatedAt = now
	jr.job.CancelRequested = cancelReq != 0
	jr.mu.Unlock()

	payload, _ := json.Marshal(map[string]any{
		"kind":         jr.job.Kind,
		"progress_pct": pct,
		"progress_msg": msg,
	})
	jr.runner.publish(ctx, events.Event{
		Type:      events.EventJobProgress,
		OwnerID:   jr.job.OwnerID,
		SandboxID: jr.job.SandboxID,
		JobID:     jr.job.ID,
		Payload:   payload,
	})

	if cancelReq != 0 {
		jr.cancel()
		return context.Canceled
	}
	return nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanJob(row scanner) (Job, error) {
	var j Job
	var st string
	var payloadStr, resultStr string
	var cancelInt int
	var createdNS, updatedNS int64
	var startedNS, finishedNS sql.NullInt64

	err := row.Scan(
		&j.ID, &j.Kind, &j.OwnerID, &j.SandboxID, &st,
		&j.ProgressPct, &j.ProgressMsg,
		&payloadStr, &resultStr, &j.ErrorMsg, &cancelInt,
		&createdNS, &updatedNS, &startedNS, &finishedNS,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, ErrNotFound
		}
		return Job{}, fmt.Errorf("scan job: %w", err)
	}
	j.Status = Status(st)
	j.CancelRequested = cancelInt != 0
	if payloadStr != "" {
		j.Payload = json.RawMessage(payloadStr)
	}
	if resultStr != "" {
		j.Result = json.RawMessage(resultStr)
	}
	j.CreatedAt = time.Unix(0, createdNS).UTC()
	j.UpdatedAt = time.Unix(0, updatedNS).UTC()
	if startedNS.Valid {
		t := time.Unix(0, startedNS.Int64).UTC()
		j.StartedAt = &t
	}
	if finishedNS.Valid {
		t := time.Unix(0, finishedNS.Int64).UTC()
		j.FinishedAt = &t
	}
	return j, nil
}

func newJobID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate job id: %w", err)
	}
	return "job_" + hex.EncodeToString(b[:]), nil
}
