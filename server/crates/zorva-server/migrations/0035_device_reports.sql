-- Reports that a device queued while it could not reach the server (issue #61).
-- A row is one report per device and report ID. A repeated report is ignored, so a device can
-- replay its queue. The history keeps every stored report, and `applied` tells whether it
-- changed the current device state when it arrived. No existing row needs a backfill.
CREATE TABLE device_reports (
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    report_id UUID NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    applied BOOLEAN NOT NULL,
    report JSONB NOT NULL,
    PRIMARY KEY (device_id, report_id)
);

CREATE INDEX device_reports_history_idx ON device_reports (device_id, observed_at DESC, received_at DESC);
