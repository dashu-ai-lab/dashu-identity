-- Run with psql as migration owner, with -v runtime_role=<pre-provisioned role>.
-- Runtime must not own the schema/tables or inherit the migration/ingestion roles.
BEGIN;
GRANT USAGE ON SCHEMA identity_auth TO :"runtime_role";
GRANT SELECT ON identity_auth.identity_employee_binding TO :"runtime_role";
GRANT EXECUTE ON FUNCTION identity_auth.lock_active_employee_binding(text, text, text, text, text, text, text) TO :"runtime_role";
GRANT SELECT, INSERT, DELETE ON identity_auth.identity_login_transaction TO :"runtime_role";
GRANT UPDATE (status, claim_digest, exchange_digest, exchange_expires_at, provider_subject_id, employee_id, consumed_at)
    ON identity_auth.identity_login_transaction TO :"runtime_role";
GRANT SELECT, INSERT ON identity_auth.identity_platform_session TO :"runtime_role";
GRANT UPDATE (recovery_ciphertext, revoked_at, logout_key_digest, access_digest, refresh_digest, refresh_generation, access_expires_at, refresh_expires_at, recover_until) ON identity_auth.identity_platform_session TO :"runtime_role";
GRANT SELECT, INSERT, DELETE ON identity_auth.identity_refresh_consumption TO :"runtime_role";
GRANT SELECT, INSERT, DELETE ON identity_auth.identity_session_proof_replay TO :"runtime_role";
GRANT UPDATE (expires_at) ON identity_auth.identity_session_proof_replay TO :"runtime_role";
COMMIT;
