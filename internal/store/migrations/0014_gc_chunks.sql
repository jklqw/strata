CREATE TABLE IF NOT EXISTS chunks (
    owner_id              TEXT NOT NULL,
    chunk_id              TEXT NOT NULL,
    size_bytes            INTEGER NOT NULL DEFAULT 0,
    first_seen_at         INTEGER NOT NULL,
    last_seen_at          INTEGER NOT NULL,
    first_unreferenced_at INTEGER,
    PRIMARY KEY(owner_id, chunk_id)
);

CREATE INDEX IF NOT EXISTS idx_chunks_owner_unref
    ON chunks(owner_id, first_unreferenced_at);

CREATE TABLE IF NOT EXISTS inflight_run_chunks (
    job_id     TEXT NOT NULL,
    owner_id   TEXT NOT NULL,
    chunk_id   TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(job_id, owner_id, chunk_id)
);

CREATE INDEX IF NOT EXISTS idx_inflight_owner_chunk
    ON inflight_run_chunks(owner_id, chunk_id);

CREATE TABLE IF NOT EXISTS owner_gc_state (
    owner_id   TEXT PRIMARY KEY,
    generation INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS gc_runs (
    id                 TEXT PRIMARY KEY,
    owner_id           TEXT NOT NULL DEFAULT '',
    dry_run            INTEGER NOT NULL DEFAULT 0,
    force              INTEGER NOT NULL DEFAULT 0,
    phase              TEXT NOT NULL,
    deleted_count      INTEGER NOT NULL DEFAULT 0,
    freed_bytes        INTEGER NOT NULL DEFAULT 0,
    pending_grace      INTEGER NOT NULL DEFAULT 0,
    error_msg          TEXT NOT NULL DEFAULT '',
    started_at         INTEGER NOT NULL,
    finished_at        INTEGER
);
