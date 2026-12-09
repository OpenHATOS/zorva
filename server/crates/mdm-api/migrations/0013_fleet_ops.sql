-- Device groups, staged rollout rings, append-only audit trail, and audit forwarding sinks.
CREATE TABLE IF NOT EXISTS device_groups (
    group_id         TEXT PRIMARY KEY,
    name             TEXT NOT NULL,
    priority         INTEGER NOT NULL DEFAULT 100,
    tags             JSONB NOT NULL DEFAULT '[]'::jsonb,
    spec             JSONB NOT NULL,
    pack_id          TEXT,
    pack_version     INTEGER,
    check_overrides  JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at       TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS device_group_members (
    group_id   TEXT NOT NULL REFERENCES device_groups(group_id) ON DELETE CASCADE,
    device_id  UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, device_id)
);

CREATE TABLE IF NOT EXISTS rollout_rings (
    rollout_id                 TEXT PRIMARY KEY,
    name                       TEXT NOT NULL,
    group_id                   TEXT NOT NULL,
    pack_id                    TEXT,
    from_pack_version          INTEGER,
    to_pack_version            INTEGER,
    stage                      TEXT NOT NULL,
    failure_threshold_percent  SMALLINT NOT NULL,
    evaluated_count            INTEGER NOT NULL DEFAULT 0,
    failed_count               INTEGER NOT NULL DEFAULT 0,
    updated_at                 TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id         TEXT PRIMARY KEY,
    device_id        UUID,
    category         TEXT NOT NULL,
    actor            TEXT NOT NULL,
    summary          TEXT NOT NULL,
    rfc5425_message  TEXT NOT NULL,
    occurred_at      TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_occurred
    ON audit_events (occurred_at DESC);

CREATE TABLE IF NOT EXISTS audit_sinks (
    sink_id     TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    target_url  TEXT NOT NULL,
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL
);
