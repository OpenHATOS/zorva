-- Queue delivery in the same transaction as the event so a restart does not
-- discard an acknowledged protection event's webhook notification.
CREATE TABLE webhook_outbox (
    id UUID PRIMARY KEY,
    device_id UUID NOT NULL,
    event_id UUID NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'dead')),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_id UUID,
    lease_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, event_id),
    FOREIGN KEY (device_id, event_id) REFERENCES protection_events (device_id, event_id) ON DELETE CASCADE
);
CREATE INDEX webhook_outbox_ready ON webhook_outbox (next_attempt_at, created_at) WHERE state = 'pending';
