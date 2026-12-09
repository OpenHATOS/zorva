CREATE TABLE IF NOT EXISTS devices (
    id UUID PRIMARY KEY,
    hostname TEXT NOT NULL,
    platform TEXT NOT NULL,
    form_factor TEXT NOT NULL,
    enrollment TEXT NOT NULL,
    spec JSONB NOT NULL,
    status JSONB NOT NULL,
    packages JSONB,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_devices_hostname ON devices (hostname);
