-- RFC-0002 check results and append-only transition history
CREATE TABLE IF NOT EXISTS check_results (
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    status TEXT NOT NULL,
    mode TEXT NOT NULL,
    enforcement_json JSONB NOT NULL,
    summary TEXT NOT NULL,
    details TEXT,
    remediation_hint TEXT,
    evaluated_at TIMESTAMPTZ NOT NULL,
    duration_ms BIGINT NOT NULL,
    PRIMARY KEY (device_id, check_id)
);

CREATE TABLE IF NOT EXISTS check_result_changes (
    id BIGSERIAL PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    previous_status TEXT,
    new_status TEXT NOT NULL,
    summary TEXT NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_check_result_changes_device_check
    ON check_result_changes (device_id, check_id, changed_at DESC);

CREATE INDEX IF NOT EXISTS idx_check_result_changes_changed_at
    ON check_result_changes (changed_at);

-- Default retention setting (400 days)
CREATE TABLE IF NOT EXISTS check_retention_settings (
    id SMALLINT PRIMARY KEY DEFAULT 1,
    retention_days INTEGER NOT NULL DEFAULT 400
);

INSERT INTO check_retention_settings (id, retention_days)
VALUES (1, 400)
ON CONFLICT (id) DO NOTHING;
