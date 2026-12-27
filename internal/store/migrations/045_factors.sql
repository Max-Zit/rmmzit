-- Several second factors for one account. Each authenticator app has a
-- secret and a last used time step (no replay) of its own, so the app of a
-- lost phone is removed without touching the others. The app an account has
-- already moves here with its sealed secret.
CREATE TABLE authenticators (
    id           bigserial PRIMARY KEY,
    user_id      bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         text NOT NULL DEFAULT '',
    secret       text NOT NULL CHECK (secret <> ''),
    last_step    bigint NOT NULL DEFAULT 0,
    created_at   timestamptz,          -- NULL: moved here, the date is not known
    last_used_at timestamptz
);
CREATE INDEX authenticators_user ON authenticators (user_id);

INSERT INTO authenticators (user_id, secret, last_step, last_used_at)
SELECT id, totp_secret, totp_last_step, CASE WHEN totp_last_step > 0 THEN to_timestamp(totp_last_step * 30) END
FROM users WHERE totp_enabled AND totp_secret <> '' ORDER BY id;

-- Security keys and passkeys (WebAuthn), used instead of a code. rp_id is
-- the host name of the console a key was made for; it works only there.
CREATE TABLE security_keys (
    id           bigserial PRIMARY KEY,
    user_id      bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         text NOT NULL DEFAULT '',
    cred_id      text NOT NULL UNIQUE,
    public_key   bytea NOT NULL,
    alg          int NOT NULL,
    sign_count   bigint NOT NULL DEFAULT 0,
    rp_id        text NOT NULL,
    created_at   timestamptz NOT NULL,
    last_used_at timestamptz
);
CREATE INDEX security_keys_user ON security_keys (user_id);

-- An account that says it has a second factor but has no secret could never
-- sign in; it sets one up again.
UPDATE users SET totp_enabled = false WHERE totp_enabled AND totp_secret = '';
ALTER TABLE users DROP COLUMN totp_secret;
ALTER TABLE users DROP COLUMN totp_last_step;

-- The last try to update the agent of a device to one package. A package
-- that was tried is not offered again by itself (the installer may have
-- gone back to the old agent, and every try takes the device offline).
CREATE TABLE agent_update_tries (
    device_id  bigint PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    version    text NOT NULL,
    sha256     text NOT NULL,
    tried_at   timestamptz NOT NULL,
    started    boolean NOT NULL DEFAULT false, -- the agent started the installer
    lost       int NOT NULL DEFAULT 0,         -- tries whose answer never came
    reason     text NOT NULL DEFAULT '',       -- what the agent found out: a code
    detail     text NOT NULL DEFAULT ''        -- and the text of the installer
);
