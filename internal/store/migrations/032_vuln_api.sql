-- Vulnerability findings for the API: the CVSS vector, when a finding was
-- first seen on the device and when it last changed (a scan now updates
-- the rows it finds again instead of writing them anew), and whether the
-- vulnerability is in CISA's list of known exploited vulnerabilities (KEV)
-- with the date CISA set for fixing it ('' = not listed).
-- Findings that exist already count as first seen at the upgrade.
ALTER TABLE device_vulns
    ADD COLUMN vector       text NOT NULL DEFAULT '',
    ADD COLUMN kev          boolean NOT NULL DEFAULT false,
    ADD COLUMN kev_due      text NOT NULL DEFAULT '',
    ADD COLUMN first_seen   timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN last_changed timestamptz NOT NULL DEFAULT now();
-- The order of the API answer (oldest change first, then the key).
CREATE INDEX device_vulns_changed_order ON device_vulns(last_changed, device_id, vuln_id, product);
