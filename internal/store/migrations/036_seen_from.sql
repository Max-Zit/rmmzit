-- Since when a device connects from its current address (remote_ip) without
-- a change in between. NULL: not known yet; set at the next connection.
ALTER TABLE devices ADD COLUMN remote_ip_since timestamptz;
