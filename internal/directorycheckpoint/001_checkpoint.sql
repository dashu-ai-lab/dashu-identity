-- Apply to the directory worker database only, not to the identity database.
BEGIN;
DO $$
BEGIN
    IF to_regnamespace('identity_auth') IS NOT NULL THEN
        RAISE EXCEPTION 'Directory delivery checkpoints must not be installed in the identity database';
    END IF;
END
$$;
CREATE SCHEMA directory_delivery;
REVOKE ALL ON SCHEMA directory_delivery FROM PUBLIC;
CREATE TABLE directory_delivery.binding_checkpoint (
    tenant_id text NOT NULL CHECK (char_length(tenant_id) BETWEEN 1 AND 128),
    environment_ref text NOT NULL CHECK (char_length(environment_ref) BETWEEN 1 AND 128),
    connection_id text NOT NULL CHECK (char_length(connection_id) BETWEEN 1 AND 128),
    last_confirmed_position bigint NOT NULL CHECK (last_confirmed_position > 0),
    PRIMARY KEY (tenant_id, environment_ref, connection_id)
);
REVOKE ALL ON TABLE directory_delivery.binding_checkpoint FROM PUBLIC;
-- Provision a directory workload role separately with schema USAGE and only
-- SELECT, INSERT, UPDATE(last_confirmed_position) on this table; no DELETE or DDL.
COMMIT;
