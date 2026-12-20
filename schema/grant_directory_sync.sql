-- psql -v directory_role=<dedicated isolated directory ingestion role>
-- Do not grant this role to the login runtime or control-plane service.
BEGIN;
GRANT USAGE ON SCHEMA identity_auth TO :"directory_role";
GRANT SELECT, INSERT ON identity_auth.identity_employee_binding TO :"directory_role";
GRANT UPDATE (active,verified_until,source_revision,invalid_before) ON identity_auth.identity_employee_binding TO :"directory_role";
GRANT SELECT (id,provider_tenant_id,provider_app_id,provider_subject_id) ON identity_auth.identity_login_transaction TO :"directory_role";
GRANT SELECT (login_transaction_id,environment_ref,tenant_id,connection_id,revoked_at) ON identity_auth.identity_platform_session TO :"directory_role";
GRANT UPDATE (revoked_at,logout_key_digest,recovery_ciphertext) ON identity_auth.identity_platform_session TO :"directory_role";
COMMIT;
