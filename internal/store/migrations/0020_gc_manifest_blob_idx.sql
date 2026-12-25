-- Speed up targeted per-batch GC re-checks on manifest root blobs by (owner_id, manifest_blob_id).
CREATE INDEX IF NOT EXISTS idx_checkpoints_owner_manifest_blob
    ON checkpoints(owner_id, manifest_blob_id);
