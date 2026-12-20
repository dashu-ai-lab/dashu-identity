-- Apply to the identity service database, not the control-plane database.
BEGIN;
CREATE TABLE identity_employee_binding (
    environment_ref text NOT NULL,
    provider text NOT NULL,
    provider_tenant_id text NOT NULL,
    provider_app_id text NOT NULL,
    provider_subject_id text NOT NULL,
    tenant_id text NOT NULL,
    employee_id text NOT NULL,
    active boolean NOT NULL,
    verified_until timestamptz NOT NULL,
    PRIMARY KEY (environment_ref, provider, provider_tenant_id, provider_app_id, provider_subject_id)
);
CREATE TABLE identity_login_transaction (
    id text PRIMARY KEY,
    environment_ref text NOT NULL,
    tenant_id text NOT NULL,
    connection_id text NOT NULL,
    provider_tenant_id text NOT NULL,
    provider_app_id text NOT NULL,
    idem_key text NOT NULL,
    challenge text NOT NULL,
    redirect_uri text NOT NULL,
    client_state text NOT NULL,
    launch_ticket text,
    provider_state text,
    state_digest bytea NOT NULL UNIQUE,
    claim_digest bytea,
    exchange_digest bytea,
    exchange_expires_at timestamptz,
    provider_subject_id text,
    employee_id text,
    status text NOT NULL CHECK (status IN ('created', 'processing', 'ready')),
    expires_at timestamptz NOT NULL DEFAULT (statement_timestamp() + interval '5 minutes'),
    UNIQUE (environment_ref, tenant_id, connection_id, provider_tenant_id, provider_app_id, challenge, idem_key),
    CHECK ((status = 'created') = (launch_ticket IS NOT NULL AND provider_state IS NOT NULL)),
    CHECK ((status = 'processing') = (claim_digest IS NOT NULL)),
    CHECK ((status = 'ready') = (exchange_digest IS NOT NULL AND exchange_expires_at IS NOT NULL AND employee_id IS NOT NULL AND provider_subject_id IS NOT NULL))
);
CREATE INDEX identity_login_expiry ON identity_login_transaction (expires_at);
COMMIT;
