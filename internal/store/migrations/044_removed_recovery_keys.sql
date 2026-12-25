-- BitLocker recovery keys outlive their device in the console: the drive is
-- still encrypted after the removal. Names instead of references, because
-- the device, site and customer may be gone.
CREATE TABLE removed_recovery_keys (
    id           bigserial PRIMARY KEY,
    device_id    bigint NOT NULL,
    hostname     text NOT NULL,
    name         text NOT NULL,
    customer     text NOT NULL,
    site         text NOT NULL,
    protector_id text NOT NULL,
    volume       text NOT NULL,
    sealed       text NOT NULL,
    first_seen   timestamptz NOT NULL,
    last_seen    timestamptz NOT NULL,
    replaced_at  timestamptz,
    removed_at   timestamptz NOT NULL,
    removed_by   text NOT NULL
);
CREATE INDEX removed_recovery_keys_removed ON removed_recovery_keys(removed_at DESC, id DESC);
