-- A locked device (padlock): it cannot be removed, moved, renamed or given
-- another device policy until someone unlocks it. NULL = not locked.
-- locked_by is the user name, like created_by elsewhere.
ALTER TABLE devices ADD COLUMN locked_at timestamptz NULL;
ALTER TABLE devices ADD COLUMN locked_by text NULL;
