-- Tamper-evident HMAC-SHA256 hash chain on administrator audit events (RFC-0008-R9, R14).
-- Pre-existing rows keep chain_seq = 0 (legacy unsealed); all new records receive a
-- contiguous per-tenant sequence number, previous record MAC, and HMAC-SHA256 seal.

ALTER TABLE admin_audit_events
    ADD COLUMN IF NOT EXISTS chain_seq BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS prev_hash TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS record_mac TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_admin_audit_events_tenant_chain_seq
    ON admin_audit_events (tenant_id, chain_seq ASC);
