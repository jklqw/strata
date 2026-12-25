-- S063: experimental rebase tracking, idempotency, and sandbox rebase_status flag.

ALTER TABLE sandboxes ADD COLUMN rebase_status TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS rebase_runs (
    job_id            TEXT PRIMARY KEY,
    owner_id          TEXT NOT NULL,
    source_sandbox_id TEXT NOT NULL,
    target_sandbox_id TEXT NOT NULL DEFAULT '',
    to_image          TEXT NOT NULL,
    dry_run           INTEGER NOT NULL DEFAULT 1,
    status            TEXT NOT NULL CHECK (status IN ('validating', 'allocated', 'sealing', 'applying', 'ready', 'rebase_failed', 'dry_run_ok', 'failed')),
    report_json       TEXT NOT NULL DEFAULT '{}',
    error_msg         TEXT NOT NULL DEFAULT '',
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rebase_runs_status
    ON rebase_runs(status, updated_at);

CREATE TABLE IF NOT EXISTS rebase_idempotency (
    source_sandbox_id TEXT NOT NULL,
    key_hash          TEXT NOT NULL,
    job_id            TEXT NOT NULL,
    req_hash          TEXT NOT NULL,
    created_at        INTEGER NOT NULL,
    PRIMARY KEY (source_sandbox_id, key_hash)
);
