BEGIN;

ALTER TABLE identity_login_transaction
 ADD COLUMN device_key_thumbprint text CHECK (device_key_thumbprint ~ '^[A-Za-z0-9_-]{43}$');

COMMIT;
