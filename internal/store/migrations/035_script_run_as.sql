-- How a script ran: run_as '' (SYSTEM / root) or 'user' (the user signed in
-- on a Windows device), and for 'user' the account the agent used
-- (DOMAIN\name), for the script history and the API.
ALTER TABLE script_runs ADD COLUMN run_as text NOT NULL DEFAULT '';
ALTER TABLE script_runs ADD COLUMN run_as_account text NOT NULL DEFAULT '';
