-- Admin-issued enrollment codes (single or multi-use with expiry and default pack).
CREATE TABLE IF NOT EXISTS enrollment_codes (
    code_id          TEXT PRIMARY KEY,
    code_hash        TEXT NOT NULL UNIQUE,
    max_uses         INTEGER NOT NULL,
    used_count       INTEGER NOT NULL DEFAULT 0,
    default_pack_id  TEXT,
    created_by       TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ
);
