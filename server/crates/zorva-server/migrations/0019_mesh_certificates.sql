CREATE TABLE mesh_certificates (
    cert_id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    certificate JSONB NOT NULL
);

CREATE INDEX idx_mesh_certificates_device ON mesh_certificates (device_id);
