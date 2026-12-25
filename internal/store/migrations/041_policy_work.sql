-- The policy that queued a task or job (NULL: none, or queued before 0.30).
-- Names of policies are unique per customer only. No foreign key: the ID
-- stays when the policy is deleted, and its work no longer runs.
ALTER TABLE device_tasks ADD COLUMN policy_id bigint;
ALTER TABLE script_jobs ADD COLUMN policy_id bigint;
