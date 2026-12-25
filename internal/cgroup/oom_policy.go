package cgroup

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/store"
)

const (
	// MaxOOMHistoryPerSandbox caps stored OOM diagnostic rows per sandbox.
	MaxOOMHistoryPerSandbox = 50
	// DefaultOOMMaxRestarts bounds restart-on-OOM retries to prevent infinite loops.
	DefaultOOMMaxRestarts = 3
	// DefaultOOMBackoffBase is the initial backoff between OOM-triggered restarts.
	DefaultOOMBackoffBase = 5 * time.Second
	// OOMPolicyNone stops the sandbox on OOM (default).
	OOMPolicyNone = "none"
	// OOMPolicyRestart restarts the sandbox with bounded retries and exponential backoff.
	OOMPolicyRestart = "restart"
)

// OOMDiagnostic captures resource state at the moment memory.events reported an OOM.
type OOMDiagnostic struct {
	ID               int64            `json:"id,omitempty"`
	SandboxID        string           `json:"sandbox_id"`
	OwnerID          string           `json:"owner_id"`
	OOMCount         int64            `json:"oom_count"`
	OOMKillCount     int64            `json:"oom_kill_count"`
	MemPeakBytes     int64            `json:"mem_peak_bytes"`
	MemLimitBytes    int64            `json:"mem_limit_bytes"`
	PIDsCurrent      int64            `json:"pids_current"`
	CPUThrottledUsec int64            `json:"cpu_throttled_usec"`
	ScopeKilled      bool             `json:"scope_killed"`
	MemoryStat       map[string]int64 `json:"memory_stat,omitempty"`
	ActionTaken      string           `json:"action_taken"`
	OccurredAt       time.Time        `json:"occurred_at"`
}

// OOMHistoryStore persists bounded per-sandbox OOM diagnostic records in SQLite.
type OOMHistoryStore struct {
	db     *store.Store
	maxRow int
}

// NewOOMHistoryStore constructs an OOMHistoryStore.
func NewOOMHistoryStore(db *store.Store, maxPerSandbox int) *OOMHistoryStore {
	if maxPerSandbox <= 0 {
		maxPerSandbox = MaxOOMHistoryPerSandbox
	}
	return &OOMHistoryStore{db: db, maxRow: maxPerSandbox}
}

// Record appends one diagnostic entry and trims oldest rows beyond maxPerSandbox.
func (s *OOMHistoryStore) Record(ctx context.Context, d OOMDiagnostic) error {
	if s.db == nil {
		return nil
	}
	if d.OccurredAt.IsZero() {
		d.OccurredAt = time.Now().UTC()
	}
	if d.ActionTaken == "" {
		d.ActionTaken = OOMPolicyNone
	}
	statJSON := "{}"
	if len(d.MemoryStat) > 0 {
		if b, err := json.Marshal(d.MemoryStat); err == nil {
			statJSON = string(b)
		}
	}
	scopeKilled := 0
	if d.ScopeKilled {
		scopeKilled = 1
	}
	if _, err := s.db.DB().ExecContext(ctx,
		`INSERT INTO sandbox_oom_events
		 (sandbox_id, owner_id, oom_count, oom_kill_count, mem_peak_bytes, mem_limit_bytes, pids_current, cpu_throttled_usec, scope_killed, memory_stat_json, action_taken, occurred_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.SandboxID, d.OwnerID, d.OOMCount, d.OOMKillCount, d.MemPeakBytes, d.MemLimitBytes, d.PIDsCurrent, d.CPUThrottledUsec, scopeKilled, statJSON, d.ActionTaken, d.OccurredAt.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return err
	}
	// Keep only the newest maxRow rows per sandbox.
	_, _ = s.db.DB().ExecContext(ctx,
		`DELETE FROM sandbox_oom_events
		 WHERE sandbox_id = ? AND id NOT IN (
		   SELECT id FROM sandbox_oom_events WHERE sandbox_id = ? ORDER BY id DESC LIMIT ?
		 )`,
		d.SandboxID, d.SandboxID, s.maxRow,
	)
	return nil
}

// List returns recent OOM diagnostics for sandboxID (newest first).
func (s *OOMHistoryStore) List(ctx context.Context, sandboxID string, limit int) ([]OOMDiagnostic, error) {
	if s.db == nil {
		return nil, nil
	}
	if limit <= 0 || limit > s.maxRow {
		limit = s.maxRow
	}
	rows, err := s.db.DB().QueryContext(ctx,
		`SELECT id, sandbox_id, owner_id, oom_count, oom_kill_count, mem_peak_bytes, mem_limit_bytes, pids_current, cpu_throttled_usec, scope_killed, memory_stat_json, action_taken, occurred_at
		 FROM sandbox_oom_events WHERE sandbox_id = ? ORDER BY id DESC LIMIT ?`,
		sandboxID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []OOMDiagnostic
	for rows.Next() {
		var d OOMDiagnostic
		var scopeInt int
		var statJSON, tsStr string
		if err := rows.Scan(&d.ID, &d.SandboxID, &d.OwnerID, &d.OOMCount, &d.OOMKillCount, &d.MemPeakBytes, &d.MemLimitBytes, &d.PIDsCurrent, &d.CPUThrottledUsec, &scopeInt, &statJSON, &d.ActionTaken, &tsStr); err != nil {
			return nil, err
		}
		d.ScopeKilled = scopeInt != 0
		if ts, err := time.Parse(time.RFC3339Nano, tsStr); err == nil {
			d.OccurredAt = ts
		}
		if statJSON != "" && statJSON != "{}" {
			_ = json.Unmarshal([]byte(statJSON), &d.MemoryStat)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

type oomRetryState struct {
	attempts   int
	lastFailed time.Time
}

// OOMRestartTracker enforces bounded restart-on-OOM retries with exponential backoff.
type OOMRestartTracker struct {
	maxRestarts int
	baseBackoff time.Duration
	nowFn       func() time.Time

	mu     sync.Mutex
	states map[string]*oomRetryState
}

// NewOOMRestartTracker constructs a bounded OOM restart tracker.
func NewOOMRestartTracker(maxRestarts int, baseBackoff time.Duration, nowFn func() time.Time) *OOMRestartTracker {
	if maxRestarts <= 0 {
		maxRestarts = DefaultOOMMaxRestarts
	}
	if baseBackoff <= 0 {
		baseBackoff = DefaultOOMBackoffBase
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &OOMRestartTracker{
		maxRestarts: maxRestarts,
		baseBackoff: baseBackoff,
		nowFn:       nowFn,
		states:      make(map[string]*oomRetryState),
	}
}

// Decide evaluates whether to restart sandboxID under policy ("none" or "restart").
// Returns (shouldRestart, backoffDuration, reason).
func (t *OOMRestartTracker) Decide(sandboxID, policy string) (bool, time.Duration, string) {
	if policy != OOMPolicyRestart {
		return false, 0, "policy_none"
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.states[sandboxID]
	if st == nil {
		st = &oomRetryState{}
		t.states[sandboxID] = st
	}
	if st.attempts >= t.maxRestarts {
		return false, 0, "retry_cap_reached"
	}
	// Exponential backoff: base * 2^attempt.
	shift := st.attempts
	if shift > 6 {
		shift = 6
	}
	backoff := t.baseBackoff * time.Duration(1<<shift)
	st.attempts++
	st.lastFailed = t.nowFn()
	return true, backoff, "restart_scheduled"
}

// Reset clears the retry counter after a sandbox stays healthy.
func (t *OOMRestartTracker) Reset(sandboxID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.states, sandboxID)
}
