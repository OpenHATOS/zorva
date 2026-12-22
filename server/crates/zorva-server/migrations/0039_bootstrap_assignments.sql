-- Durable overlay address assignments for bootstrap enrollment and mesh registration (RFC-0007).
CREATE TABLE IF NOT EXISTS bootstrap_address_assignments (
    device_id UUID PRIMARY KEY,
    ipv4_cgnat TEXT NOT NULL,
    ipv6_ula TEXT,
    wireguard_pubkey TEXT NOT NULL,
    identity_sha256 TEXT NOT NULL,
    code_hash TEXT,
    state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'removing', 'conflict')),
    generation BIGINT NOT NULL DEFAULT 1,
    conflict_reason TEXT,
    recovery_response_json JSONB,
    recovery_expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_bootstrap_assignments_ipv4
    ON bootstrap_address_assignments (ipv4_cgnat);

CREATE UNIQUE INDEX IF NOT EXISTS idx_bootstrap_assignments_pubkey
    ON bootstrap_address_assignments (wireguard_pubkey);

CREATE TABLE IF NOT EXISTS bootstrap_recovery_challenges (
    challenge_id TEXT PRIMARY KEY,
    device_id UUID NOT NULL,
    code_hash TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_bootstrap_recovery_challenges_device
    ON bootstrap_recovery_challenges (device_id, expires_at);
