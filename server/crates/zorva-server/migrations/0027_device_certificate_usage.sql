-- The most recently observed authenticated sync identifies the certificate in use.
CREATE TABLE device_certificate_usage (
    device_id UUID PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    fingerprint_sha256 TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    fingerprint_since TIMESTAMPTZ NOT NULL
);
