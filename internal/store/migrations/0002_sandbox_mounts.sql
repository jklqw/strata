CREATE TABLE IF NOT EXISTS sandbox_mounts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    sandbox_id   TEXT NOT NULL,
    mount_point  TEXT NOT NULL UNIQUE,
    mount_kind   TEXT NOT NULL,
    source_path  TEXT NOT NULL,
    layer_digest TEXT NOT NULL DEFAULT '',
    uid_base     INTEGER NOT NULL DEFAULT 0,
    seq          INTEGER NOT NULL DEFAULT 0,
    state        TEXT NOT NULL,
    created_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sandbox_mounts_sandbox
    ON sandbox_mounts(sandbox_id, seq DESC);
