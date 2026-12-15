-- Recovery cancels pending warnings without scanning unrelated alert queues.
CREATE INDEX scheduled_alerts_noncompliant_pending
    ON scheduled_alerts (source_id)
    WHERE event_key LIKE 'non_compliant:%' AND completed_at IS NULL;
CREATE INDEX alert_digest_noncompliant_key
    ON alert_digest_queue ((payload->>'dedup_key'))
    WHERE payload->>'event_kind' = 'device_non_compliant_or_stale';
