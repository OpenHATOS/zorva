CREATE TABLE IF NOT EXISTS device_certificates (
    serial_hex TEXT PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    fingerprint_sha256 TEXT NOT NULL,
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    tpm_backed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_device_certificates_device_id ON device_certificates (device_id);
CREATE INDEX IF NOT EXISTS idx_device_certificates_fingerprint ON device_certificates (fingerprint_sha256);
