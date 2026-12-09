-- Emergency host isolation state and audit log (#24)
CREATE TABLE IF NOT EXISTS host_isolation_events (
    event_id TEXT PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_host_isolation_events_device
    ON host_isolation_events (device_id, occurred_at DESC);
