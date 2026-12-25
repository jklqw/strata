-- Atomic scheduler capacity reservations (S071).
CREATE TABLE IF NOT EXISTS sched_reservations (
    sandbox_id TEXT PRIMARY KEY,
    owner_id   TEXT NOT NULL,
    memory_mb  INTEGER NOT NULL,
    cpu_millis INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sched_reservations_owner ON sched_reservations(owner_id);
