CREATE TABLE IF NOT EXISTS owners (
    id          TEXT PRIMARY KEY,
    next_uid    INTEGER NOT NULL DEFAULT 10000,
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS layers (
    digest      TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    version     TEXT NOT NULL,
    kind        TEXT NOT NULL,
    size_bytes  INTEGER NOT NULL DEFAULT 0,
    labels_json TEXT NOT NULL DEFAULT '{}',
    sbom_json   TEXT NOT NULL DEFAULT '{}',
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS images (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    version     TEXT NOT NULL,
    base_digest TEXT NOT NULL,
    layers_json TEXT NOT NULL,
    labels_json TEXT NOT NULL DEFAULT '{}',
    created_at  INTEGER NOT NULL,
    UNIQUE(name, version)
);

CREATE TABLE IF NOT EXISTS sandboxes (
    id                 TEXT PRIMARY KEY,
    owner_id           TEXT NOT NULL,
    name               TEXT NOT NULL,
    username           TEXT NOT NULL,
    uid                INTEGER NOT NULL,
    image              TEXT NOT NULL,
    toolchains_json    TEXT NOT NULL DEFAULT '[]',
    limits_json        TEXT NOT NULL,
    idle_policy_json   TEXT NOT NULL,
    env_json           TEXT NOT NULL DEFAULT '{}',
    hooks_json         TEXT NOT NULL DEFAULT '{}',
    state              TEXT NOT NULL,
    userns_slot        INTEGER,
    userns_uid_base    INTEGER NOT NULL DEFAULT 0,
    proj_id_sys        INTEGER NOT NULL DEFAULT 0,
    proj_id_home       INTEGER NOT NULL DEFAULT 0,
    ip_addr            TEXT NOT NULL DEFAULT '',
    keep_alive         INTEGER NOT NULL DEFAULT 0,
    last_checkpoint_id TEXT NOT NULL DEFAULT '',
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    deleted_at         INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_sandboxes_owner_name_active
    ON sandboxes(owner_id, name) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_sandboxes_owner_state
    ON sandboxes(owner_id, state);

CREATE TABLE IF NOT EXISTS checkpoints (
    id               TEXT PRIMARY KEY,
    sandbox_id       TEXT NOT NULL,
    owner_id         TEXT NOT NULL,
    seq              INTEGER NOT NULL,
    scope            TEXT NOT NULL,
    manifest_blob_id TEXT NOT NULL,
    manifest_sha256  TEXT NOT NULL,
    bytes_raw        INTEGER NOT NULL DEFAULT 0,
    bytes_stored     INTEGER NOT NULL DEFAULT 0,
    status           TEXT NOT NULL,
    meta_json        TEXT NOT NULL DEFAULT '{}',
    created_at       INTEGER NOT NULL,
    completed_at     INTEGER,
    UNIQUE(sandbox_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_checkpoints_owner_created
    ON checkpoints(owner_id, created_at);

CREATE TABLE IF NOT EXISTS chunk_refs (
    owner_id      TEXT NOT NULL,
    chunk_id      TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    size_bytes    INTEGER NOT NULL,
    created_at    INTEGER NOT NULL,
    PRIMARY KEY(owner_id, chunk_id, checkpoint_id)
);

CREATE INDEX IF NOT EXISTS idx_chunk_refs_checkpoint
    ON chunk_refs(checkpoint_id);

CREATE TABLE IF NOT EXISTS jobs (
    id               TEXT PRIMARY KEY,
    kind             TEXT NOT NULL,
    owner_id         TEXT NOT NULL DEFAULT '',
    sandbox_id       TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL,
    progress_pct     INTEGER NOT NULL DEFAULT 0,
    progress_msg     TEXT NOT NULL DEFAULT '',
    payload_json     TEXT NOT NULL DEFAULT '{}',
    result_json      TEXT NOT NULL DEFAULT '{}',
    error_msg        TEXT NOT NULL DEFAULT '',
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    started_at       INTEGER,
    finished_at      INTEGER
);

CREATE INDEX IF NOT EXISTS idx_jobs_status
    ON jobs(status, created_at);

CREATE TABLE IF NOT EXISTS events (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    type         TEXT NOT NULL,
    owner_id     TEXT NOT NULL DEFAULT '',
    sandbox_id   TEXT NOT NULL DEFAULT '',
    job_id       TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_created
    ON events(created_at);

CREATE TABLE IF NOT EXISTS ipam (
    ip           TEXT PRIMARY KEY,
    sandbox_id   TEXT NOT NULL UNIQUE,
    allocated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    actor        TEXT NOT NULL,
    owner_id     TEXT NOT NULL DEFAULT '',
    sandbox_id   TEXT NOT NULL DEFAULT '',
    action       TEXT NOT NULL,
    resource     TEXT NOT NULL DEFAULT '',
    outcome      TEXT NOT NULL,
    request_id   TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created
    ON audit(created_at);
