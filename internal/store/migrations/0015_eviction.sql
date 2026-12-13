CREATE TABLE IF NOT EXISTS eviction_runs (
    id               TEXT PRIMARY KEY,
    sandbox_id       TEXT NOT NULL,
    owner_id         TEXT NOT NULL,
    phase            TEXT NOT NULL,
    system_ckpt_id   TEXT NOT NULL DEFAULT '',
    home_ckpt_id     TEXT NOT NULL DEFAULT '',
    trash_rel        TEXT NOT NULL DEFAULT '',
    trash_expires_at INTEGER NOT NULL DEFAULT 0,
    error_msg        TEXT NOT NULL DEFAULT '',
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_eviction_runs_sandbox_phase
    ON eviction_runs(sandbox_id, phase);

CREATE INDEX IF NOT EXISTS idx_eviction_runs_trash_expires
    ON eviction_runs(phase, trash_expires_at);
