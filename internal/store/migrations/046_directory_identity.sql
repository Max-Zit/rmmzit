-- The person behind a single sign-on account, as the identity provider
-- names it for good (OpenID Connect: issuer and sub; SAML: a persistent
-- NameID). The user name can change or be given to somebody else; this
-- cannot. Existing accounts are bound at their next sign-in.
ALTER TABLE users ADD COLUMN sso_issuer text NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN sso_subject text NOT NULL DEFAULT '';
CREATE UNIQUE INDEX users_sso ON users (sso_issuer, sso_subject) WHERE sso_subject <> '';

-- Since when the directory confirms the person but no longer allows them
-- into RMMZit (removed from every group): sessions, API tokens and waiting
-- work of the account do not count until a sign-in is allowed again.
ALTER TABLE users ADD COLUMN refused_at timestamptz;
