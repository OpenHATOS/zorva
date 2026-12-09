CREATE TABLE IF NOT EXISTS protection_events (
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    event_id UUID NOT NULL,
    received_seq BIGINT GENERATED ALWAYS AS IDENTITY,
    event JSONB NOT NULL,
    PRIMARY KEY (device_id, event_id)
);

CREATE INDEX IF NOT EXISTS idx_protection_events_device_seq
    ON protection_events (device_id, received_seq DESC);
