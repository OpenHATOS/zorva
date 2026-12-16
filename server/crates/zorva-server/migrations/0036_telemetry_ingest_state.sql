-- Shared per-device request windows and server-observed telemetry receipt time.
CREATE TABLE IF NOT EXISTS device_telemetry_ingest_state (
    device_id UUID PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    request_times TIMESTAMPTZ[] NOT NULL DEFAULT '{}',
    last_data_at TIMESTAMPTZ
);
