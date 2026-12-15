-- Support bounded history retrieval and successful-delivery deduplication.
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_recent
    ON alert_deliveries (delivered_at DESC, delivery_id DESC);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_dedup
    ON alert_deliveries (channel_id, dedup_key, delivered_at DESC)
    WHERE status = 'delivered';
