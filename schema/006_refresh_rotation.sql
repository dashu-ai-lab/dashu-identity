-- Apply as migration owner after 005, then apply grant_runtime.sql.
BEGIN;
-- Only consumption facts are persisted. Current generation and encrypted
-- recovery result remain in the existing session, not in a second session row.
CREATE TABLE identity_auth.identity_refresh_consumption (
    session_id text NOT NULL REFERENCES identity_auth.identity_platform_session(id) ON DELETE CASCADE,
    generation bigint NOT NULL CHECK (generation > 0),
    refresh_digest bytea NOT NULL UNIQUE CHECK (octet_length(refresh_digest) = 32),
    renewal_key_digest bytea NOT NULL CHECK (octet_length(renewal_key_digest) = 32),
    PRIMARY KEY (session_id, generation),
    UNIQUE (session_id, renewal_key_digest)
);
REVOKE ALL ON TABLE identity_auth.identity_refresh_consumption FROM PUBLIC;
COMMENT ON TABLE identity_auth.identity_refresh_consumption IS 'Consumed refresh credentials, needed to distinguish same-request recovery from authenticated reuse of any older generation; purge after absolute session expiry.';
COMMIT;
