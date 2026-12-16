-- Records the SHA-256 of the device identity public key that each certificate was issued for.
-- A device that repeats its enrollment with the same identity gets a new certificate for the same
-- record. Certificates issued before this migration have no identity, so they never match a retry.
ALTER TABLE device_certificates ADD COLUMN IF NOT EXISTS identity_sha256 TEXT;

CREATE INDEX IF NOT EXISTS idx_device_certificates_identity
    ON device_certificates (device_id, identity_sha256);
