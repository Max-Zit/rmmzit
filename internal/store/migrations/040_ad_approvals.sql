-- Domain controllers: domain_controller is what the agent reports (NULL: an
-- agent before 0.28), ad_enabled is the switch of an administrator.
ALTER TABLE devices ADD COLUMN domain_controller boolean;
ALTER TABLE devices ADD COLUMN ad_enabled boolean NOT NULL DEFAULT false;

-- Tasks that wait for an administrator (queued through the API), and what a
-- task found out for the API (data).
ALTER TABLE device_tasks DROP CONSTRAINT device_tasks_status_check;
ALTER TABLE device_tasks ADD CONSTRAINT device_tasks_status_check
    CHECK (status IN ('pending_approval', 'queued', 'running', 'done', 'failed', 'cancelled', 'expired', 'refused'));
ALTER TABLE device_tasks ADD COLUMN note text NOT NULL DEFAULT '';
ALTER TABLE device_tasks ADD COLUMN approved_by text NOT NULL DEFAULT '';
ALTER TABLE device_tasks ADD COLUMN approved_at timestamptz;
ALTER TABLE device_tasks ADD COLUMN data jsonb;
CREATE INDEX device_tasks_approval ON device_tasks(id) WHERE status = 'pending_approval';

-- The first password of a new or reset domain account (sealed): shown once
-- in the console, then deleted; deleted after a day in any case.
CREATE TABLE ad_passwords (
    task_id    bigint PRIMARY KEY REFERENCES device_tasks(id) ON DELETE CASCADE,
    account    text NOT NULL,
    sealed     text NOT NULL,
    expires_at timestamptz NOT NULL
);
