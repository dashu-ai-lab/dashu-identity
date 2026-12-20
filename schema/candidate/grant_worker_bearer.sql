-- Apply explicitly after 009 to a dedicated NON-owner verifier role.
-- The verifier does not provision or revoke tokens and must not use a replica.
BEGIN;
GRANT USAGE ON SCHEMA identity_auth TO :"verifier_role";
GRANT SELECT ON identity_auth.worker_holder, identity_auth.worker_bearer TO :"verifier_role";
COMMIT;
