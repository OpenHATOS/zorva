-- Pending administrator digest events are retained until delivery succeeds.
CREATE TABLE alert_digest_queue (
    id UUID PRIMARY KEY,
    channel_id TEXT NOT NULL REFERENCES alert_channels(channel_id) ON DELETE CASCADE,
    payload JSONB NOT NULL,
    due_at TIMESTAMPTZ NOT NULL,
    queued_at TIMESTAMPTZ NOT NULL,
    lease_id UUID,
    lease_until TIMESTAMPTZ
);
CREATE INDEX alert_digest_queue_due ON alert_digest_queue (channel_id, due_at, id);
CREATE INDEX alert_digest_queue_dedup ON alert_digest_queue (channel_id, (payload->>'dedup_key'), queued_at);
