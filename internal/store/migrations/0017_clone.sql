-- S061: crash-safe clone tracking and POST /v1/sandboxes/{id}:clone idempotency.

CREATE TABLE IF NOT EXISTS clone_runs (
    job_id              TEXT PRIMARY KEY,
    owner_id            TEXT NOT NULL,
    source_sandbox_id   TEXT NOT NULL,
    source_sys_ckpt_id  TEXT NOT NULL DEFAULT '',
    source_home_ckpt_id TEXT NOT NULL DEFAULT '',
    target_sandbox_id   TEXT NOT NULL DEFAULT '',
    target_name         TEXT NOT NULL,
    phase               TEXT NOT NULL CHECK (phase IN ('validating', 'allocated', 'sealing', 'committed', 'failed')),
    error_msg           TEXT NOT NULL DEFAULT '',
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_clone_runs_phase
    ON clone_runs(phase, updated_at);

CREATE TABLE IF NOT EXISTS clone_idempotency (
    source_sandbox_id TEXT NOT NULL,
    key_hash          TEXT NOT NULL,
    job_id            TEXT NOT NULL,
    req_hash          TEXT NOT NULL,
    created_at        INTEGER NOT NULL,
    PRIMARY KEY (source_sandbox_id, key_hash)
);
