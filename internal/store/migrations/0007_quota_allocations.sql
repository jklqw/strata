CREATE TABLE IF NOT EXISTS quota_allocations (
    sandbox_id     TEXT PRIMARY KEY,
    proj_id_sys    INTEGER NOT NULL UNIQUE,
    proj_id_home   INTEGER NOT NULL UNIQUE,
    last_threshold INTEGER NOT NULL DEFAULT 0,
    allocated_at   INTEGER NOT NULL,
    CHECK (proj_id_sys > 0 AND proj_id_home > 0 AND proj_id_sys <> proj_id_home)
);

CREATE INDEX IF NOT EXISTS idx_quota_allocations_sys ON quota_allocations(proj_id_sys);
CREATE INDEX IF NOT EXISTS idx_quota_allocations_home ON quota_allocations(proj_id_home);
