-- The script run of a task (a script typed in the console or sent through
-- the API, or a job run), so the API can hand out its output.
ALTER TABLE device_tasks ADD COLUMN run_id bigint NULL REFERENCES script_runs(id) ON DELETE SET NULL;

-- Answers of API calls sent with an Idempotency-Key: a repeat with the same
-- key from the same token within 24 hours gets the first answer again
-- instead of a second task or job. status 0 = the first call still runs.
CREATE TABLE api_idempotency (
    token_id     bigint NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
    key          text NOT NULL,
    request_hash bytea NOT NULL,
    status       int NOT NULL DEFAULT 0,
    body         bytea,
    created_at   timestamptz NOT NULL,
    PRIMARY KEY (token_id, key)
);
CREATE INDEX api_idempotency_created ON api_idempotency(created_at);
