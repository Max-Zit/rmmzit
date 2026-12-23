-- FullZit connections (one click instead of copied API tokens): one row per
-- FullZit address with the two API tokens it got. The approver is the
-- account the tokens act as; without it the connection ends too.
CREATE TABLE fullzit_connections (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    origin      text NOT NULL UNIQUE,          -- https://host[:port]
    name        text NOT NULL DEFAULT '',      -- what FullZit calls itself (informational)
    user_id     bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  timestamptz NOT NULL,
    renewed_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    address     text NOT NULL DEFAULT ''       -- the address the tokens are limited to ('' = none)
);

-- Tokens of a connection end with it. connection_kind is 'read' or
-- 'action'; an action token may do only the calls FullZit uses.
-- source_address limits any token to one address or network ('' = none).
ALTER TABLE api_tokens ADD COLUMN connection_id bigint REFERENCES fullzit_connections(id) ON DELETE CASCADE;
ALTER TABLE api_tokens ADD COLUMN connection_kind text NOT NULL DEFAULT '' CHECK (connection_kind IN ('', 'read', 'action'));
ALTER TABLE api_tokens ADD COLUMN source_address text NOT NULL DEFAULT '';
ALTER TABLE api_tokens ADD COLUMN manage_ad boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX api_tokens_connection ON api_tokens(connection_id, connection_kind) WHERE connection_id IS NOT NULL;
CREATE INDEX device_tasks_run ON device_tasks(run_id) WHERE run_id IS NOT NULL;
