-- Apply as migration owner after 004; configure runtime grants separately.
BEGIN;
ALTER TABLE identity_auth.identity_platform_session ADD COLUMN logout_key_digest bytea;
ALTER TABLE identity_auth.identity_platform_session ADD CONSTRAINT ck_identity_session_logout_receipt
    CHECK (logout_key_digest IS NULL OR (revoked_at IS NOT NULL AND octet_length(logout_key_digest) = 32));
COMMENT ON COLUMN identity_auth.identity_platform_session.logout_key_digest IS 'Non-secret idempotency digest for bounded self-logout recovery. Other revocation paths leave it null.';
COMMIT;
