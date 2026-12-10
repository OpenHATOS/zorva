-- Encrypted LUKS2 / Stratis recovery key escrow and reveal audit trail.
CREATE TABLE IF NOT EXISTS recovery_key_escrows (
    escrow_id   TEXT PRIMARY KEY,
    device_id   UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    key_id      TEXT NOT NULL,
    volume_path TEXT NOT NULL,
    backend     TEXT NOT NULL,
    sealed_key  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recovery_key_escrows_device
    ON recovery_key_escrows (device_id, created_at DESC);

CREATE TABLE IF NOT EXISTS recovery_key_audit (
    event_id    TEXT PRIMARY KEY,
    escrow_id   TEXT NOT NULL REFERENCES recovery_key_escrows(escrow_id) ON DELETE CASCADE,
    device_id   UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    actor       TEXT NOT NULL,
    reason      TEXT NOT NULL,
    revealed_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recovery_key_audit_device
    ON recovery_key_audit (device_id, revealed_at DESC);
