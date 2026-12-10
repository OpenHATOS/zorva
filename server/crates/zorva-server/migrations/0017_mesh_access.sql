-- Mesh overlay nodes, named private resources, posture-gated access grants, and MagicDNS records.
CREATE TABLE IF NOT EXISTS mesh_nodes (
    device_id        UUID PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    ipv4_cgnat       TEXT NOT NULL UNIQUE,
    ipv6_ula         TEXT UNIQUE,
    wireguard_pubkey TEXT NOT NULL,
    magic_dns_label  TEXT NOT NULL UNIQUE,
    config           JSONB NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS private_resources (
    resource_id TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL,
    target      TEXT NOT NULL,
    dns_alias   TEXT
);

CREATE TABLE IF NOT EXISTS access_grants (
    grant_id    TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    definition  JSONB NOT NULL,
    expires_at  TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS dns_records (
    fqdn        TEXT PRIMARY KEY,
    ipv4        TEXT NOT NULL,
    ipv6        TEXT
);
