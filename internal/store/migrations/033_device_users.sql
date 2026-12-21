-- Users seen signed in on a device (from the agent's hello and heartbeats),
-- so the API can list who used it lately. Kept 90 days.
CREATE TABLE device_users (
    device_id bigint NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    name      text NOT NULL,
    first_at  timestamptz NOT NULL,
    last_at   timestamptz NOT NULL,
    PRIMARY KEY (device_id, name)
);
CREATE INDEX device_users_last ON device_users(last_at);
