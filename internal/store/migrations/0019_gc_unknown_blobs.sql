CREATE TABLE IF NOT EXISTS unknown_blobs (
    owner_id              TEXT NOT NULL,
    blob_id               TEXT NOT NULL,
    size_bytes            INTEGER NOT NULL DEFAULT 0,
    first_seen_unknown_at INTEGER NOT NULL,
    last_seen_at          INTEGER NOT NULL,
    PRIMARY KEY(owner_id, blob_id)
);

CREATE INDEX IF NOT EXISTS idx_unknown_blobs_owner_seen
    ON unknown_blobs(owner_id, first_seen_unknown_at);
