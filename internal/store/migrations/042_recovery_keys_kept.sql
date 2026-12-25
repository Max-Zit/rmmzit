-- A device that suddenly reports another key for a known protector does not
-- overwrite the old one: both stay, the old one marked as replaced.
ALTER TABLE device_recovery_keys DROP CONSTRAINT device_recovery_keys_pkey;
ALTER TABLE device_recovery_keys ADD COLUMN id bigserial PRIMARY KEY;
ALTER TABLE device_recovery_keys ADD COLUMN replaced_at timestamptz;
CREATE UNIQUE INDEX device_recovery_keys_current ON device_recovery_keys(device_id, protector_id) WHERE replaced_at IS NULL;
