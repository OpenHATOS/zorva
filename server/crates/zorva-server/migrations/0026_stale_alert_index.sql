-- Look up the scheduled warning for a device's last observed check-in.
CREATE INDEX scheduled_alerts_stale_source
    ON scheduled_alerts (source_id, source_expires_at)
    WHERE event_key LIKE 'stale:%';
