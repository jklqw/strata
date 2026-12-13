-- S060: signed pre_start and post_stop webhook delivery state and retry schedule.
-- Never stores secret material or request/response bodies.

CREATE TABLE IF NOT EXISTS hook_deliveries (
    delivery_id   TEXT PRIMARY KEY,
    sandbox_id    TEXT NOT NULL REFERENCES sandboxes(id) ON DELETE CASCADE,
    owner_id      TEXT NOT NULL,
    event         TEXT NOT NULL CHECK (event IN ('pre_start', 'post_stop')),
    hook_url      TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('pending', 'in_flight', 'succeeded', 'failed')),
    attempt       INTEGER NOT NULL DEFAULT 1,
    max_attempts  INTEGER NOT NULL DEFAULT 1,
    next_retry_at INTEGER,
    http_status   INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    completed_at  INTEGER
);

CREATE INDEX IF NOT EXISTS idx_hook_deliveries_sandbox
    ON hook_deliveries(sandbox_id, event, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_hook_deliveries_due
    ON hook_deliveries(status, next_retry_at)
    WHERE status IN ('pending', 'failed');
