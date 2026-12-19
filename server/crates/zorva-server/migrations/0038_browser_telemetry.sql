-- Opt-in browser telemetry for the administrator console. Disabled by default.
CREATE TABLE IF NOT EXISTS browser_telemetry_settings (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO browser_telemetry_settings (id, enabled)
VALUES (1, FALSE)
ON CONFLICT (id) DO NOTHING;
