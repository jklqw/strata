-- Bounded per-sandbox OOM diagnostic history (S072).
CREATE TABLE IF NOT EXISTS sandbox_oom_events (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    sandbox_id         TEXT NOT NULL,
    owner_id           TEXT NOT NULL,
    oom_count          INTEGER NOT NULL DEFAULT 0,
    oom_kill_count     INTEGER NOT NULL DEFAULT 0,
    mem_peak_bytes     INTEGER NOT NULL DEFAULT 0,
    mem_limit_bytes    INTEGER NOT NULL DEFAULT 0,
    pids_current       INTEGER NOT NULL DEFAULT 0,
    cpu_throttled_usec INTEGER NOT NULL DEFAULT 0,
    scope_killed       INTEGER NOT NULL DEFAULT 0,
    memory_stat_json   TEXT NOT NULL DEFAULT '{}',
    action_taken       TEXT NOT NULL DEFAULT 'none',
    occurred_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sandbox_oom_events_sb ON sandbox_oom_events(sandbox_id, id DESC);
