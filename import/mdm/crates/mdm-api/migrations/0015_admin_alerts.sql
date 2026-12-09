-- Admin alert channels (SMTP, ntfy, HMAC-signed webhook) and delivery history.
CREATE TABLE IF NOT EXISTS alert_channels (
    channel_id         TEXT PRIMARY KEY,
    name               TEXT NOT NULL,
    kind               TEXT NOT NULL,
    target             TEXT NOT NULL,
    recipient          TEXT,
    sealed_secret      TEXT,
    event_filters      JSONB NOT NULL DEFAULT '[]'::jsonb,
    daily_digest       BOOLEAN NOT NULL DEFAULT FALSE,
    quiet_start_hour   SMALLINT,
    quiet_end_hour     SMALLINT,
    dedup_window_secs  INTEGER NOT NULL DEFAULT 3600,
    enabled            BOOLEAN NOT NULL DEFAULT TRUE,
    created_at         TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_deliveries (
    delivery_id   TEXT PRIMARY KEY,
    channel_id    TEXT NOT NULL,
    dedup_key     TEXT NOT NULL,
    event_kind    TEXT NOT NULL,
    status        TEXT NOT NULL,
    attempts      SMALLINT NOT NULL,
    last_error    TEXT,
    delivered_at  TIMESTAMPTZ NOT NULL
);
