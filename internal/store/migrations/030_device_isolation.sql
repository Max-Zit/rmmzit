-- Network isolation of a device (task kinds isolate and release): the agent
-- blocks all traffic except its channel to this server. Set from the task
-- results and the state the agent reports; isolated_at is when it began.
ALTER TABLE devices ADD COLUMN isolated boolean NOT NULL DEFAULT false;
ALTER TABLE devices ADD COLUMN isolated_at timestamptz NULL;
