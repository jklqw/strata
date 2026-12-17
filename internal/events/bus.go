package events

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/store"
)

// Standard event type names (§12).
const (
	EventSandboxStateChanged    = "sandbox.state_changed"
	EventSandboxOOM             = "sandbox.oom"
	EventSandboxCrashed         = "sandbox.crashed"
	EventSandboxIdlePaused      = "sandbox.idle_paused"
	EventSandboxIdleStopped     = "sandbox.idle_stopped"
	EventSandboxEvicted         = "sandbox.evicted"
	EventSandboxEvictionAborted = "sandbox.eviction_aborted"
	EventSandboxHydrated        = "sandbox.hydrated"
	EventCheckpointStarted      = "checkpoint.started"
	EventCheckpointProgress     = "checkpoint.progress"
	EventCheckpointCompleted    = "checkpoint.completed"
	EventCheckpointFailed       = "checkpoint.failed"
	EventCheckpointCorrupt      = "checkpoint.corrupt"
	EventCheckpointAnomaly      = "checkpoint.anomaly"
	EventCheckpointDeleted      = "checkpoint.deleted"
	EventCheckpointPruneBlocked = "checkpoint.prune_blocked"
	EventGCStarted              = "gc.started"
	EventGCCompleted            = "gc.completed"
	EventGCAborted              = "gc.aborted"
	EventUsageDriftDetected     = "usage.drift_detected"
	EventLayerTampered          = "layer.tampered"
	EventHydrateProgress        = "hydrate.progress"
	EventQuotaDiskThreshold     = "quota.disk_threshold"
	EventAbuseSuspect           = "abuse.suspect"
	EventHostCapacityLow        = "host.capacity_low"
	EventHookStarted            = "hook.started"
	EventHookSucceeded          = "hook.succeeded"
	EventHookFailed             = "hook.failed"
	EventCloneStarted           = "clone.started"
	EventCloneProgress          = "clone.progress"
	EventCloneCompleted         = "clone.completed"
	EventCloneFailed            = "clone.failed"
	EventRebaseStarted          = "rebase.started"
	EventRebaseProgress         = "rebase.progress"
	EventRebaseCompleted        = "rebase.completed"
	EventRebaseFailed           = "rebase.failed"
	EventJobQueued              = "job.queued"
	EventJobStarted             = "job.started"
	EventJobProgress            = "job.progress"
	EventJobCompleted           = "job.completed"
	EventJobFailed              = "job.failed"
	EventJobCanceled            = "job.canceled"
)

// DefaultRingCapacity is the default number of persisted events retained in SQLite.
const DefaultRingCapacity = 10000

// Event represents a persisted control-plane event emitted over the event bus and SSE.
type Event struct {
	Seq       int64           `json:"seq"`
	Type      string          `json:"type"`
	OwnerID   string          `json:"owner_id,omitempty"`
	SandboxID string          `json:"sandbox_id,omitempty"`
	JobID     string          `json:"job_id,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

// Filter restricts events delivered to a subscriber or query.
type Filter struct {
	OwnerID    string
	SandboxID  string
	TypePrefix string
}

// Matches reports whether ev satisfies all non-empty constraints in f.
func (f Filter) Matches(ev Event) bool {
	if f.OwnerID != "" && ev.OwnerID != f.OwnerID {
		return false
	}
	if f.SandboxID != "" && ev.SandboxID != f.SandboxID {
		return false
	}
	if f.TypePrefix != "" && !strings.HasPrefix(ev.Type, f.TypePrefix) {
		return false
	}
	return true
}

type subscriber struct {
	id     uint64
	filter Filter
	ch     chan Event
}

// Bus provides an in-memory pub/sub fan-out backed by a SQLite persisted ring buffer.
type Bus struct {
	store        *store.Store
	ringCapacity int

	mu     sync.Mutex
	nextID uint64
	subs   map[uint64]*subscriber
	memSeq int64
	memBuf []Event
}

// NewBus constructs an Event Bus backed by store (or purely in-memory if st is nil).
func NewBus(st *store.Store, ringCapacity int) *Bus {
	if ringCapacity <= 0 {
		ringCapacity = DefaultRingCapacity
	}
	return &Bus{
		store:        st,
		ringCapacity: ringCapacity,
		subs:         make(map[uint64]*subscriber),
	}
}

// Publish persists an event to the ring buffer, prunes older entries beyond ringCapacity,
// and fans out the assigned Event to active subscribers.
func (b *Bus) Publish(ctx context.Context, ev Event) (Event, error) {
	if strings.TrimSpace(ev.Type) == "" {
		return Event{}, errors.New("event type must not be empty")
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	payloadStr := "{}"
	if len(ev.Payload) > 0 {
		if !json.Valid(ev.Payload) {
			return Event{}, errors.New("event payload must be valid JSON")
		}
		payloadStr = string(ev.Payload)
	} else {
		ev.Payload = json.RawMessage(payloadStr)
	}

	if b.store != nil {
		err := b.store.Tx(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(
				ctx,
				`INSERT INTO events (type, owner_id, sandbox_id, job_id, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
				ev.Type, ev.OwnerID, ev.SandboxID, ev.JobID, payloadStr, ev.CreatedAt.UnixNano(),
			)
			if err != nil {
				return fmt.Errorf("insert event: %w", err)
			}
			seq, err := res.LastInsertId()
			if err != nil {
				return fmt.Errorf("read event seq: %w", err)
			}
			ev.Seq = seq
			cutoff := seq - int64(b.ringCapacity)
			if cutoff > 0 {
				if _, err := tx.ExecContext(ctx, `DELETE FROM events WHERE seq <= ?`, cutoff); err != nil {
					return fmt.Errorf("prune event ring: %w", err)
				}
			}
			return nil
		})
		if err != nil {
			return Event{}, err
		}
	} else {
		b.mu.Lock()
		b.memSeq++
		ev.Seq = b.memSeq
		b.memBuf = append(b.memBuf, ev)
		if len(b.memBuf) > b.ringCapacity {
			b.memBuf = append([]Event(nil), b.memBuf[len(b.memBuf)-b.ringCapacity:]...)
		}
		b.mu.Unlock()
	}

	b.broadcast(ev)
	return ev, nil
}

func (b *Bus) broadcast(ev Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, sub := range b.subs {
		if !sub.filter.Matches(ev) {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Drop saturated slow subscriber so reconnect resumes via Last-Event-ID.
			close(sub.ch)
			delete(b.subs, id)
		}
	}
}

// ListSince returns persisted events strictly after afterSeq matching filter in ascending seq order.
func (b *Bus) ListSince(ctx context.Context, afterSeq int64, filter Filter) ([]Event, error) {
	if b.store == nil {
		b.mu.Lock()
		defer b.mu.Unlock()
		var out []Event
		for _, ev := range b.memBuf {
			if ev.Seq > afterSeq && filter.Matches(ev) {
				out = append(out, ev)
			}
		}
		return out, nil
	}

	var conditions []string
	var args []any
	conditions = append(conditions, "seq > ?")
	args = append(args, afterSeq)
	if filter.OwnerID != "" {
		conditions = append(conditions, "owner_id = ?")
		args = append(args, filter.OwnerID)
	}
	if filter.SandboxID != "" {
		conditions = append(conditions, "sandbox_id = ?")
		args = append(args, filter.SandboxID)
	}
	if filter.TypePrefix != "" {
		conditions = append(conditions, "type LIKE ? ESCAPE '\\'")
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(filter.TypePrefix)
		args = append(args, escaped+"%")
	}

	query := fmt.Sprintf(
		`SELECT seq, type, owner_id, sandbox_id, job_id, payload_json, created_at FROM events WHERE %s ORDER BY seq ASC`,
		strings.Join(conditions, " AND "),
	)
	rows, err := b.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query events since %d: %w", afterSeq, err)
	}
	defer func() { _ = rows.Close() }()

	var out []Event
	for rows.Next() {
		var ev Event
		var payloadStr string
		var createdNS int64
		if err := rows.Scan(&ev.Seq, &ev.Type, &ev.OwnerID, &ev.SandboxID, &ev.JobID, &payloadStr, &createdNS); err != nil {
			return nil, fmt.Errorf("scan event: %w", err)
		}
		ev.Payload = json.RawMessage(payloadStr)
		ev.CreatedAt = time.Unix(0, createdNS).UTC()
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate events: %w", err)
	}
	return out, nil
}

// Subscribe registers a live subscriber channel and returns a cancel function.
func (b *Bus) Subscribe(filter Filter) (<-chan Event, func()) {
	b.mu.Lock()
	b.nextID++
	id := b.nextID
	ch := make(chan Event, 256)
	b.subs[id] = &subscriber{
		id:     id,
		filter: filter,
		ch:     ch,
	}
	b.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			b.mu.Lock()
			if sub, ok := b.subs[id]; ok {
				delete(b.subs, id)
				close(sub.ch)
			}
			b.mu.Unlock()
		})
	}
	return ch, cancel
}
