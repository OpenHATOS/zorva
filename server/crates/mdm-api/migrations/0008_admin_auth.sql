-- Admin RBAC accounts, passkey credentials, HTTP sessions, first-admin bootstrap tokens, and audit log.
CREATE TABLE IF NOT EXISTS admin_users (
    id           UUID PRIMARY KEY,
    email        TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role         TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_passkeys (
    credential_id  TEXT PRIMARY KEY,
    user_id        UUID NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    public_key_b64 TEXT NOT NULL,
    sign_count     INTEGER NOT NULL DEFAULT 0,
    label          TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    session_token_hash TEXT PRIMARY KEY,
    user_id            UUID NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    csrf_token         TEXT NOT NULL,
    expires_at         TIMESTAMPTZ NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_bootstrap_tokens (
    token_hash TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS admin_audit_events (
    event_id    TEXT PRIMARY KEY,
    actor       TEXT,
    action      TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    detail      TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_events_occurred
    ON admin_audit_events (occurred_at DESC);
