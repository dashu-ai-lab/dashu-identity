-- Candidate only. Not part of the 001–007 Pilot startup or its grants.
-- A trusted deployment provisioner must verify the actual client certificate
-- and bind its SHA-256 thumbprint to the assigned workload scope. The holder
-- has its own lifetime and terminal revocation; rotating a service bearer
-- cannot extend or resurrect a holder. No employee or business ACL is copied.
BEGIN;
CREATE TABLE identity_auth.worker_holder (
 certificate_thumbprint text PRIMARY KEY CHECK (certificate_thumbprint ~ '^[A-Za-z0-9_-]{43}$'),
 tenant_id text NOT NULL CHECK (tenant_id ~ '^[A-Za-z0-9_.:-]{1,128}$'),
 environment_ref text NOT NULL CHECK (environment_ref ~ '^[A-Za-z0-9_.:-]{1,128}$'),
 lane_key text NOT NULL CHECK (lane_key ~ '^[A-Za-z0-9_.:-]{1,128}$'),
 worker_ref text NOT NULL CHECK (worker_ref ~ '^[A-Za-z0-9_.:-]{1,128}$'),
 not_before timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 CHECK (isfinite(not_before) AND isfinite(expires_at) AND expires_at>not_before),
 CHECK (revoked_at IS NULL OR isfinite(revoked_at))
);
-- Ingestion must provision cryptographically random opaque tokens (32 bytes)
-- and persist only their SHA-256 digest. Scope lives only in worker_holder;
-- each service credential has its own audience, lifetime and revocation.
CREATE TABLE identity_auth.worker_bearer (
 token_digest bytea PRIMARY KEY CHECK (octet_length(token_digest)=32),
 certificate_thumbprint text NOT NULL REFERENCES identity_auth.worker_holder(certificate_thumbprint),
 audience text NOT NULL CHECK (audience ~ '^[A-Za-z0-9_.:-]{1,128}$'),
 not_before timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 CHECK (isfinite(not_before) AND isfinite(expires_at) AND expires_at>not_before AND expires_at<=not_before+interval '5 minutes'),
 CHECK (revoked_at IS NULL OR isfinite(revoked_at))
);
CREATE INDEX worker_bearer_by_holder ON identity_auth.worker_bearer(certificate_thumbprint);
-- Only the transition from unrevoked to revoked may change an issued fact.
-- Keep revoked proofs/tokens until their non-reuse and retention gates permit
-- maintenance; the verifier and provisioner must have no DELETE privilege.
CREATE FUNCTION identity_auth.worker_fact_terminal_revocation() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog AS $$
BEGIN
 IF (to_jsonb(NEW)-'revoked_at') IS DISTINCT FROM (to_jsonb(OLD)-'revoked_at')
    OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
  RAISE EXCEPTION 'worker identity fact is immutable or already revoked' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER worker_holder_terminal_revocation BEFORE UPDATE ON identity_auth.worker_holder
 FOR EACH ROW EXECUTE FUNCTION identity_auth.worker_fact_terminal_revocation();
CREATE TRIGGER worker_bearer_terminal_revocation BEFORE UPDATE ON identity_auth.worker_bearer
 FOR EACH ROW EXECUTE FUNCTION identity_auth.worker_fact_terminal_revocation();
REVOKE ALL ON identity_auth.worker_holder, identity_auth.worker_bearer FROM PUBLIC;
REVOKE ALL ON FUNCTION identity_auth.worker_fact_terminal_revocation() FROM PUBLIC;
COMMIT;
