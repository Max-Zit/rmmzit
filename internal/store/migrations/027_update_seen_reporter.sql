-- Update rings count from when a second device reported an item: one
-- (possibly hostile) agent cannot start the clock for all others. The
-- device that reported it first keeps its own time. Rows no device reported
-- for a long time are purged (last_seen).
ALTER TABLE update_first_seen ADD COLUMN reporter bigint;
ALTER TABLE update_first_seen ADD COLUMN confirmed_at timestamptz;
ALTER TABLE update_first_seen ADD COLUMN last_seen timestamptz NOT NULL DEFAULT now();
-- Existing items keep the time they had.
UPDATE update_first_seen SET confirmed_at = first_seen;
CREATE INDEX update_first_seen_last ON update_first_seen (last_seen);
