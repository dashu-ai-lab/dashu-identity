-- Candidate only: separate deployment-owned provisioner; never the HTTP verifier.
-- The two roles must be distinct, non-owners, and not inherit each other's grants.
BEGIN;
GRANT USAGE ON SCHEMA identity_auth TO :"provisioner_role";
GRANT SELECT, INSERT ON identity_auth.worker_holder, identity_auth.worker_bearer TO :"provisioner_role";
GRANT UPDATE (revoked_at) ON identity_auth.worker_holder, identity_auth.worker_bearer TO :"provisioner_role";
COMMIT;
