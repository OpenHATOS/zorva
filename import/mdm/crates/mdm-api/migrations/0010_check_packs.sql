-- Check packs and per-device policy assignments (RFC-0002 § 6)
CREATE TABLE IF NOT EXISTS check_packs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    version TEXT NOT NULL,
    builtin BOOLEAN NOT NULL DEFAULT FALSE,
    entries_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS device_assignments (
    device_id UUID PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    pack_id TEXT NOT NULL REFERENCES check_packs(id),
    pack_version TEXT NOT NULL,
    overrides_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    maintenance_window_utc TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
