CREATE TABLE IF NOT EXISTS manifest_watermarks (
    sandbox_id    TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('system', 'home')),
    highest_seq   INTEGER NOT NULL,
    manifest_hash TEXT NOT NULL,
    updated_at    INTEGER NOT NULL,
    PRIMARY KEY(sandbox_id, kind)
);
