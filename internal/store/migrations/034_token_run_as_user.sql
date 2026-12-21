-- API tokens that may run scripts as the user signed in on a Windows
-- device (kind script, run_as "user"). Chosen when the token is made and
-- never changed afterwards: a token without it needs a new token.
ALTER TABLE api_tokens ADD COLUMN run_as_user boolean NOT NULL DEFAULT false;
