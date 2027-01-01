-- The audit log of one device (or site, customer …), newest first. Only the
-- beginning of the target: entries of old versions may hold a very long one
-- (what somebody typed at the sign-in), too long for an index.
CREATE INDEX audit_log_target ON audit_log (left(target, 100), id DESC);
