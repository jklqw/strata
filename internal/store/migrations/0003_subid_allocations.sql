CREATE TABLE IF NOT EXISTS subid_allocations (
    slot         INTEGER PRIMARY KEY,
    sandbox_id   TEXT NOT NULL UNIQUE,
    uid_base     INTEGER NOT NULL UNIQUE,
    size         INTEGER NOT NULL,
    allocated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_subid_allocations_uid_base
    ON subid_allocations(uid_base);
