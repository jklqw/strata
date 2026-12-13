ALTER TABLE sandboxes ADD COLUMN checkpoint_policy_json TEXT NOT NULL DEFAULT '{}';

CREATE TABLE IF NOT EXISTS checkpoint_references (
    checkpoint_id TEXT NOT NULL,
    ref_kind      TEXT NOT NULL,
    ref_id        TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    PRIMARY KEY(checkpoint_id, ref_kind, ref_id)
);

CREATE INDEX IF NOT EXISTS idx_checkpoint_references_ref
    ON checkpoint_references(ref_kind, ref_id);

CREATE INDEX IF NOT EXISTS idx_checkpoints_sandbox_status
    ON checkpoints(sandbox_id, status);
