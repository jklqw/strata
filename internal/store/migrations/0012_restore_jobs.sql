CREATE TABLE IF NOT EXISTS restore_idempotency (
    sandbox_id TEXT NOT NULL,
    key_hash   TEXT NOT NULL,
    job_id     TEXT NOT NULL,
    req_hash   TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(sandbox_id, key_hash)
);

CREATE TABLE IF NOT EXISTS restore_runs (
    job_id        TEXT PRIMARY KEY,
    sandbox_id    TEXT NOT NULL,
    owner_id      TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    scope         TEXT NOT NULL,
    phase         TEXT NOT NULL,
    stage_rel     TEXT NOT NULL,
    old_stage_rel TEXT NOT NULL DEFAULT '',
    force         INTEGER NOT NULL DEFAULT 0,
    error_msg     TEXT NOT NULL DEFAULT '',
    updated_at    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_restore_runs_phase
    ON restore_runs(sandbox_id, phase);
