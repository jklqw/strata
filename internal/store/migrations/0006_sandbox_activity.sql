-- S039: Track last interactive or non-interactive activity timestamp per sandbox for idle detection.

ALTER TABLE sandboxes ADD COLUMN last_activity_at INTEGER;
CREATE INDEX IF NOT EXISTS idx_sandboxes_last_activity ON sandboxes(last_activity_at);
