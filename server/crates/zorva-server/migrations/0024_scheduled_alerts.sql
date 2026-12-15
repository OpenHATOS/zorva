-- A stable event key keeps one warning per underlying expiring object.
CREATE TABLE scheduled_alerts (
    event_key TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    source_expires_at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    lease_id UUID,
    lease_until TIMESTAMPTZ,
    completed_at TIMESTAMPTZ
);
CREATE INDEX scheduled_alerts_pending ON scheduled_alerts (next_attempt_at, event_key)
    WHERE completed_at IS NULL;
CREATE INDEX scheduled_alerts_expired ON scheduled_alerts (source_expires_at, event_key)
    WHERE completed_at IS NOT NULL;
