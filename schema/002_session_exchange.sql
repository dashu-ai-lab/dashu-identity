-- Apply only in the identity service database, after 001_login.sql.
BEGIN;
ALTER TABLE identity_login_transaction
    ADD COLUMN consumed_at timestamptz,
    ADD CHECK (consumed_at IS NULL OR status = 'ready');

CREATE TABLE identity_platform_session (
    id text PRIMARY KEY,
    login_transaction_id text NOT NULL UNIQUE,
    environment_ref text NOT NULL,
    tenant_id text NOT NULL,
    connection_id text NOT NULL,
    provider_tenant_id text NOT NULL,
    provider_app_id text NOT NULL,
    provider_subject_id text NOT NULL,
    employee_id text NOT NULL,
    device_thumbprint text NOT NULL,
    exchange_key_digest bytea NOT NULL CHECK (octet_length(exchange_key_digest) = 32),
    access_digest bytea NOT NULL UNIQUE CHECK (octet_length(access_digest) = 32),
    refresh_digest bytea NOT NULL UNIQUE CHECK (octet_length(refresh_digest) = 32),
    refresh_generation bigint NOT NULL DEFAULT 1 CHECK (refresh_generation > 0),
    created_at timestamptz NOT NULL,
    access_expires_at timestamptz NOT NULL,
    refresh_expires_at timestamptz NOT NULL,
    session_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    recover_until timestamptz NOT NULL,
    recovery_ciphertext bytea,
    UNIQUE (environment_ref, tenant_id, device_thumbprint, exchange_key_digest),
    CHECK (created_at < access_expires_at AND access_expires_at <= session_expires_at),
    CHECK (created_at < refresh_expires_at AND refresh_expires_at <= session_expires_at),
    CHECK (created_at <= recover_until AND recover_until <= access_expires_at)
);
CREATE INDEX identity_session_recovery_expiry ON identity_platform_session (recover_until)
    WHERE recovery_ciphertext IS NOT NULL;
CREATE INDEX identity_session_employee ON identity_platform_session (environment_ref, tenant_id, employee_id);

CREATE TABLE identity_session_proof_replay (
    environment_ref text NOT NULL,
    device_thumbprint text NOT NULL,
    proof_id_digest bytea NOT NULL CHECK (octet_length(proof_id_digest) = 32),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (environment_ref, device_thumbprint, proof_id_digest)
);
CREATE INDEX identity_session_proof_expiry ON identity_session_proof_replay (expires_at);
COMMIT;
