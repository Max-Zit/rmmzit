-- Since when a device belongs to its customer (NULL: it never moved to
-- another one). What it did before is for administrators.
ALTER TABLE devices ADD COLUMN customer_since timestamptz;
-- Devices that moved before this version: the audit log knows when.
UPDATE devices d SET customer_since = m.at
FROM (SELECT target, max(at) AS at
      FROM (SELECT target, at, regexp_match(detail, 'from site "(?:[^"\\]|\\.)*" of ("(?:[^"\\]|\\.)*") to site "(?:[^"\\]|\\.)*" of ("(?:[^"\\]|\\.)*")') AS c
            FROM audit_log WHERE action = 'device.move') x
      WHERE c[1] <> c[2] GROUP BY target) m
WHERE m.target = 'device:' || d.id;
-- As at a move: an alert about failed scripts begins anew.
DELETE FROM script_streaks WHERE device_id IN (SELECT id FROM devices WHERE customer_since IS NOT NULL);

-- A FullZit connection that may ask for new domain accounts.
ALTER TABLE api_tokens ADD COLUMN create_ad boolean NOT NULL DEFAULT false;
