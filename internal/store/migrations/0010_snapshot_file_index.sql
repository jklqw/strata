CREATE TABLE IF NOT EXISTS snapshot_file_index (
    sandbox_id   TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('system', 'home')),
    path         BLOB NOT NULL,
    dev          INTEGER NOT NULL,
    ino          INTEGER NOT NULL,
    size         INTEGER NOT NULL,
    mtime_ns     INTEGER NOT NULL,
    ctime_ns     INTEGER NOT NULL,
    extents_json BLOB NOT NULL,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY(sandbox_id, kind, path)
);
