-- Apply after 006. The directory source owns its monotonically increasing revision.
BEGIN;
ALTER TABLE identity_auth.identity_employee_binding
 ADD COLUMN source_revision bigint NOT NULL DEFAULT 0 CHECK (source_revision >= 0),
 ADD COLUMN invalid_before timestamptz;
-- NULL on older transactions intentionally prevents exchange of legacy pending codes.
ALTER TABLE identity_auth.identity_login_transaction ADD COLUMN created_at timestamptz;
ALTER TABLE identity_auth.identity_login_transaction ALTER COLUMN created_at SET DEFAULT clock_timestamp();
COMMENT ON COLUMN identity_auth.identity_employee_binding.source_revision IS 'Monotonic authoritative binding snapshot revision; zero is legacy/unversioned.';
COMMENT ON COLUMN identity_auth.identity_employee_binding.invalid_before IS 'Last eligibility discontinuity; login started before or at this time cannot issue credentials.';
COMMENT ON COLUMN identity_auth.identity_login_transaction.created_at IS 'Server start time used to reject login transactions predating an eligibility discontinuity.';
COMMIT;
