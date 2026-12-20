-- Apply using the migration owner in the dedicated identity database.
-- 001–003 legacy tables are expected in public. Existing bindings fail closed
-- until an operator backfills connection_id from the authoritative directory.
BEGIN;
CREATE SCHEMA identity_auth;
REVOKE ALL ON SCHEMA identity_auth FROM PUBLIC;
ALTER TABLE public.identity_employee_binding SET SCHEMA identity_auth;
ALTER TABLE public.identity_login_transaction SET SCHEMA identity_auth;
ALTER TABLE public.identity_platform_session SET SCHEMA identity_auth;
ALTER TABLE public.identity_session_proof_replay SET SCHEMA identity_auth;
REVOKE ALL ON ALL TABLES IN SCHEMA identity_auth FROM PUBLIC;

ALTER TABLE identity_auth.identity_employee_binding ADD COLUMN connection_id text;
ALTER TABLE identity_auth.identity_employee_binding ADD CONSTRAINT ck_identity_binding_connection
    CHECK (connection_id IS NOT NULL AND connection_id <> '') NOT VALID;

-- The legacy in-flight browser links cannot be reconstructed with the new key.
-- Set an earlier expiry, keeping the original idempotency fence until cleanup.
UPDATE identity_auth.identity_login_transaction SET expires_at = LEAST(expires_at, statement_timestamp())
    WHERE status = 'created';
-- PostgreSQL removes the legacy same-table CHECK that depends on these columns.
-- Keep the default RESTRICT behavior so unexpected external dependencies still block migration.
ALTER TABLE identity_auth.identity_login_transaction DROP COLUMN launch_ticket, DROP COLUMN provider_state;
ALTER TABLE identity_auth.identity_login_transaction ADD CONSTRAINT ck_identity_login_state_fields CHECK (
    (status = 'created' AND claim_digest IS NULL AND exchange_digest IS NULL AND exchange_expires_at IS NULL AND provider_subject_id IS NULL AND employee_id IS NULL)
 OR (status = 'processing' AND claim_digest IS NOT NULL AND exchange_digest IS NULL AND exchange_expires_at IS NULL AND provider_subject_id IS NULL AND employee_id IS NULL)
 OR (status = 'ready' AND claim_digest IS NULL AND exchange_digest IS NOT NULL AND exchange_expires_at IS NOT NULL AND provider_subject_id IS NOT NULL AND employee_id IS NOT NULL)
);
ALTER TABLE identity_auth.identity_login_transaction ADD CONSTRAINT uq_identity_login_session_source
    UNIQUE (id, environment_ref, tenant_id, connection_id, employee_id, device_key_thumbprint);

-- Assert that removing the copied vendor fields cannot hide legacy drift.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM identity_auth.identity_platform_session AS s
        LEFT JOIN identity_auth.identity_login_transaction AS l ON l.id = s.login_transaction_id
        WHERE l.id IS NULL OR (s.provider_tenant_id, s.provider_app_id, s.provider_subject_id)
            IS DISTINCT FROM (l.provider_tenant_id, l.provider_app_id, l.provider_subject_id)
    ) THEN
        RAISE EXCEPTION 'identity session source mismatch; reconcile before migration';
    END IF;
END $$;
ALTER TABLE identity_auth.identity_platform_session ADD CONSTRAINT fk_identity_session_login_scope
    FOREIGN KEY (login_transaction_id, environment_ref, tenant_id, connection_id, employee_id, device_thumbprint)
    REFERENCES identity_auth.identity_login_transaction (id, environment_ref, tenant_id, connection_id, employee_id, device_key_thumbprint)
    ON DELETE RESTRICT;
ALTER TABLE identity_auth.identity_platform_session
    DROP COLUMN provider_tenant_id, DROP COLUMN provider_app_id, DROP COLUMN provider_subject_id;
COMMENT ON TABLE identity_auth.identity_employee_binding IS 'Authoritatively verified subject-to-employee mapping; no employee profile data.';
COMMENT ON COLUMN identity_auth.identity_employee_binding.connection_id IS 'Explicit login connection; NULL exists only during legacy backfill and cannot authorize login.';
COMMENT ON COLUMN identity_auth.identity_login_transaction.state_digest IS 'Digest of the browser callback state; raw launch ticket and state are not stored.';
COMMENT ON CONSTRAINT fk_identity_session_login_scope ON identity_auth.identity_platform_session IS 'One session per login; copied operational scope and principal must match the login source.';
COMMENT ON TABLE identity_auth.identity_session_proof_replay IS 'A device proof is single-use within an environment, across tenant boundaries.';

-- FOR SHARE needs UPDATE privilege in PostgreSQL. Expose a narrowly scoped
-- lock, not permission for the API runtime to mutate directory bindings.
CREATE FUNCTION identity_auth.lock_active_employee_binding(text, text, text, text, text, text, text)
RETURNS timestamptz LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS $$
    SELECT verified_until FROM identity_auth.identity_employee_binding
    WHERE environment_ref=$1 AND tenant_id=$2 AND connection_id=$3 AND provider='wecom'
      AND provider_tenant_id=$4 AND provider_app_id=$5 AND provider_subject_id=$6 AND employee_id=$7
      AND active AND verified_until > clock_timestamp()
    FOR SHARE
$$;
REVOKE ALL ON FUNCTION identity_auth.lock_active_employee_binding(text, text, text, text, text, text, text) FROM PUBLIC;
COMMIT;
