-- The audit log of one device (or site, customer …), newest first.
CREATE INDEX audit_log_target ON audit_log (target, id DESC);
