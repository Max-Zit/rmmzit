-- Tokens of Active Directory / LDAP and single sign-on accounts are valid for
-- at most 90 days since 0.22 (RMMZit learns of a person who left only at a
-- sign-in). Tokens such accounts made before that ("no end" or longer) end
-- at the latest 90 days after this update.
UPDATE api_tokens t SET expires_at = now() + interval '90 days'
FROM users u
WHERE u.id = t.user_id AND u.source <> 'local'
  AND (t.expires_at IS NULL OR t.expires_at > now() + interval '90 days');
