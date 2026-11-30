CREATE TABLE IF NOT EXISTS runtime_containers (
    sandbox_id TEXT PRIMARY KEY REFERENCES sandboxes(id) ON DELETE CASCADE,
    driver TEXT NOT NULL,
    runtime_root TEXT NOT NULL,
    bundle_dir TEXT NOT NULL,
    pid_file TEXT NOT NULL DEFAULT '',
    console_log_path TEXT NOT NULL DEFAULT '',
    pid INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('creating', 'created', 'running', 'stopping', 'stopped', 'error')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runtime_containers_status ON runtime_containers(status);
