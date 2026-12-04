CREATE TABLE IF NOT EXISTS exec_audit (
    id           TEXT PRIMARY KEY,
    kind         TEXT NOT NULL CHECK (kind IN ('exec', 'terminal')),
    sandbox_id   TEXT NOT NULL,
    owner_id     TEXT NOT NULL,
    who          TEXT NOT NULL,
    argv0        TEXT NOT NULL,
    argc         INTEGER NOT NULL,
    argv_sha256  TEXT NOT NULL,
    sandbox_user TEXT NOT NULL,
    duration_ms  INTEGER NOT NULL,
    exit_code    INTEGER NOT NULL,
    timed_out    INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_exec_audit_sandbox_time ON exec_audit(sandbox_id, created_at DESC);
