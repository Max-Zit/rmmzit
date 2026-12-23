-- The automatic services that are not running now, each with the time since
-- when the agent reports it as stopped ({"Spooler": "2026-…"}), and when the
-- agent looked last. Agents from 0.28 (NULL: an older agent).
ALTER TABLE devices ADD COLUMN stopped_services jsonb;
ALTER TABLE devices ADD COLUMN stopped_services_at timestamptz;

-- The last result of each script check of a policy on a device. A check
-- runs every few minutes, so only its last result is kept and it is not
-- part of the script history. bad counts the results in a row that were not
-- OK; run_at is when the check was started last (the interval counts from
-- there), checked_at when a result came.
CREATE TABLE script_checks (
    device_id  bigint NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    script_id  bigint NOT NULL REFERENCES scripts(id) ON DELETE CASCADE,
    name       text NOT NULL,
    state      text NOT NULL DEFAULT '' CHECK (state IN ('', 'ok', 'warning', 'critical', 'unknown')),
    bad        integer NOT NULL DEFAULT 0,
    exit_code  integer,
    detail     text NOT NULL DEFAULT '',
    run_at     timestamptz NOT NULL,
    checked_at timestamptz,
    PRIMARY KEY (device_id, script_id)
);

-- Since when the email of an open alert is due: when it opened, or when it
-- became worse (NULL: when it opened).
ALTER TABLE alerts ADD COLUMN notify_from timestamptz;
