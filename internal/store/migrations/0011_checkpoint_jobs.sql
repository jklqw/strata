-- Rebuild checkpoints table so (sandbox_id, scope, seq) are independently monotonic
-- across system and home manifests, and add reserved retention/label metadata columns.
CREATE TABLE IF NOT EXISTS checkpoints_v2 (
    id                   TEXT PRIMARY KEY,
    sandbox_id           TEXT NOT NULL,
    owner_id             TEXT NOT NULL,
    seq                  INTEGER NOT NULL,
    scope                TEXT NOT NULL CHECK (scope IN ('system', 'home')),
    kind                 TEXT NOT NULL DEFAULT 'manual' CHECK (kind IN ('manual', 'auto')),
    label                TEXT NOT NULL DEFAULT '',
    pinned               INTEGER NOT NULL DEFAULT 0,
    expires_at           INTEGER,
    manifest_blob_id     TEXT NOT NULL,
    manifest_sha256      TEXT NOT NULL,
    parent_manifest_hash TEXT NOT NULL DEFAULT '',
    tree_summary_hash    TEXT NOT NULL DEFAULT '',
    base_image_digest    TEXT NOT NULL DEFAULT '',
    entry_count          INTEGER NOT NULL DEFAULT 0,
    bytes_raw            INTEGER NOT NULL DEFAULT 0,
    bytes_stored         INTEGER NOT NULL DEFAULT 0,
    status               TEXT NOT NULL,
    meta_json            TEXT NOT NULL DEFAULT '{}',
    created_at           INTEGER NOT NULL,
    completed_at         INTEGER,
    UNIQUE(sandbox_id, scope, seq)
);

INSERT INTO checkpoints_v2 (
    id, sandbox_id, owner_id, seq, scope, manifest_blob_id, manifest_sha256,
    bytes_raw, bytes_stored, status, meta_json, created_at, completed_at
)
SELECT id, sandbox_id, owner_id, seq, scope, manifest_blob_id, manifest_sha256,
       bytes_raw, bytes_stored, status, meta_json, created_at, completed_at
FROM checkpoints;

DROP TABLE checkpoints;
ALTER TABLE checkpoints_v2 RENAME TO checkpoints;

CREATE INDEX IF NOT EXISTS idx_checkpoints_owner_created
    ON checkpoints(owner_id, created_at);
CREATE INDEX IF NOT EXISTS idx_checkpoints_sandbox_scope
    ON checkpoints(sandbox_id, scope, seq);

CREATE TABLE IF NOT EXISTS checkpoint_idempotency (
    sandbox_id      TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash    TEXT NOT NULL,
    job_id          TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY(sandbox_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS checkpoint_runs (
    job_id               TEXT NOT NULL,
    scope                TEXT NOT NULL CHECK (scope IN ('system', 'home')),
    sandbox_id           TEXT NOT NULL,
    owner_id             TEXT NOT NULL,
    kind                 TEXT NOT NULL DEFAULT 'manual',
    label                TEXT NOT NULL DEFAULT '',
    mode                 TEXT NOT NULL DEFAULT 'live',
    phase                TEXT NOT NULL,
    checkpoint_id        TEXT NOT NULL,
    seq                  INTEGER NOT NULL DEFAULT 0,
    parent_manifest_hash TEXT NOT NULL DEFAULT '',
    manifest_blob_id     TEXT NOT NULL DEFAULT '',
    manifest_sha256      TEXT NOT NULL DEFAULT '',
    tree_summary_hash    TEXT NOT NULL DEFAULT '',
    bytes_raw            INTEGER NOT NULL DEFAULT 0,
    bytes_stored         INTEGER NOT NULL DEFAULT 0,
    chunks_uploaded      INTEGER NOT NULL DEFAULT 0,
    chunks_deduped       INTEGER NOT NULL DEFAULT 0,
    error_msg            TEXT NOT NULL DEFAULT '',
    updated_at           INTEGER NOT NULL,
    PRIMARY KEY(job_id, scope)
);
