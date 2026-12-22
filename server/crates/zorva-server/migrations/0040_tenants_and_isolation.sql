-- Multi-tenant data isolation (RFC-0008-R1 through R8, R11, R12).
-- Seeds the default organization tenant and assigns all existing rows without
-- changing any existing device, pack, or administrator identities (RFC-0008-R8).

CREATE TABLE IF NOT EXISTS tenants (
    id           UUID PRIMARY KEY,
    slug         TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO tenants (id, slug, display_name)
VALUES (
    '00000000-0000-0000-0000-000000000001'::uuid,
    'default',
    'Default Organization'
)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS tenant_memberships (
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id    UUID NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    role       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_tenant_memberships_user
    ON tenant_memberships (user_id);

-- Preserve all existing administrator accounts as members of the default tenant.
INSERT INTO tenant_memberships (tenant_id, user_id, role, created_at)
SELECT '00000000-0000-0000-0000-000000000001'::uuid, id, role, created_at
FROM admin_users
ON CONFLICT (tenant_id, user_id) DO NOTHING;

-- Bind active sessions to an explicit tenant context.
ALTER TABLE admin_sessions
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id) ON DELETE CASCADE;

ALTER TABLE admin_audit_events
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_admin_audit_events_tenant_occurred
    ON admin_audit_events (tenant_id, occurred_at DESC);

-- Device identity & enrollment tables.
ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_devices_tenant ON devices (tenant_id);
ALTER TABLE devices
    ADD CONSTRAINT uq_devices_id_tenant UNIQUE (id, tenant_id);

ALTER TABLE device_certificates
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_device_certificates_tenant ON device_certificates (tenant_id);
ALTER TABLE device_certificates
    ADD CONSTRAINT fk_device_certificates_device_tenant
        FOREIGN KEY (device_id, tenant_id) REFERENCES devices (id, tenant_id) ON DELETE CASCADE;

ALTER TABLE device_certificate_usage
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE unenroll_tokens
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE enrollment_codes
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_enrollment_codes_tenant ON enrollment_codes (tenant_id);

DO $$
BEGIN
    IF to_regclass('public.bootstrap_address_assignments') IS NOT NULL THEN
        ALTER TABLE bootstrap_address_assignments
            ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
                DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
                REFERENCES tenants(id);
        CREATE INDEX IF NOT EXISTS idx_bootstrap_assignments_tenant
            ON bootstrap_address_assignments (tenant_id);
    END IF;
END $$;

-- Device records & telemetry tables.
ALTER TABLE tamper_events
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE recovery_key_escrows
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE recovery_key_audit
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE check_results
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE check_result_changes
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE device_check_catalogs
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE host_isolation_events
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE device_commands
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE device_commands
    ADD CONSTRAINT fk_device_commands_device_tenant
        FOREIGN KEY (device_id, tenant_id) REFERENCES devices (id, tenant_id) ON DELETE CASCADE;

ALTER TABLE protection_events
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_protection_events_tenant ON protection_events (tenant_id);
ALTER TABLE protection_events
    ADD CONSTRAINT uq_protection_events_device_event_tenant UNIQUE (device_id, event_id, tenant_id);
ALTER TABLE protection_events
    ADD CONSTRAINT fk_protection_events_device_tenant
        FOREIGN KEY (device_id, tenant_id) REFERENCES devices (id, tenant_id) ON DELETE CASCADE;

ALTER TABLE device_reports
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE device_telemetry_ingest_state
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

-- Checks and fleet tables.
ALTER TABLE check_packs
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_check_packs_tenant ON check_packs (tenant_id);

ALTER TABLE device_assignments
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE device_assignments
    ADD CONSTRAINT fk_device_assignments_device_tenant
        FOREIGN KEY (device_id, tenant_id) REFERENCES devices (id, tenant_id) ON DELETE CASCADE;

CREATE OR REPLACE FUNCTION enforce_device_assignment_pack_tenant()
RETURNS TRIGGER AS $$
DECLARE
    pack_builtin BOOLEAN;
    pack_tenant UUID;
BEGIN
    SELECT builtin, tenant_id INTO pack_builtin, pack_tenant
    FROM check_packs
    WHERE id = NEW.pack_id;

    IF NOT FOUND THEN
        RETURN NEW;
    END IF;

    IF NOT pack_builtin AND pack_tenant <> NEW.tenant_id THEN
        RAISE EXCEPTION 'cross-tenant check pack assignment is forbidden'
            USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_device_assignments_pack_tenant ON device_assignments;
CREATE TRIGGER trg_device_assignments_pack_tenant
    BEFORE INSERT OR UPDATE ON device_assignments
    FOR EACH ROW EXECUTE FUNCTION enforce_device_assignment_pack_tenant();

ALTER TABLE device_groups
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_device_groups_tenant ON device_groups (tenant_id);
ALTER TABLE device_groups
    ADD CONSTRAINT uq_device_groups_id_tenant UNIQUE (group_id, tenant_id);

ALTER TABLE device_group_members
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

-- Enforce RFC-0008-R6 at database level: group and device must belong to the same tenant.
ALTER TABLE device_group_members
    ADD CONSTRAINT fk_group_members_group_tenant
        FOREIGN KEY (group_id, tenant_id) REFERENCES device_groups (group_id, tenant_id) ON DELETE CASCADE;
ALTER TABLE device_group_members
    ADD CONSTRAINT fk_group_members_device_tenant
        FOREIGN KEY (device_id, tenant_id) REFERENCES devices (id, tenant_id) ON DELETE CASCADE;

ALTER TABLE rollout_rings
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_rollout_rings_tenant ON rollout_rings (tenant_id);

ALTER TABLE check_exceptions
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_check_exceptions_tenant ON check_exceptions (tenant_id);

-- Audit, alerts, and background worker queues.
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_occurred
    ON audit_events (tenant_id, occurred_at DESC);

ALTER TABLE audit_sinks
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE alert_channels
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_alert_channels_tenant ON alert_channels (tenant_id);
ALTER TABLE alert_channels
    ADD CONSTRAINT uq_alert_channels_id_tenant UNIQUE (channel_id, tenant_id);

ALTER TABLE alert_deliveries
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_alert_deliveries_tenant ON alert_deliveries (tenant_id);

ALTER TABLE alert_digest_queue
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE alert_digest_queue
    ADD CONSTRAINT fk_alert_digest_channel_tenant
        FOREIGN KEY (channel_id, tenant_id) REFERENCES alert_channels (channel_id, tenant_id) ON DELETE CASCADE;

ALTER TABLE scheduled_alerts
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_scheduled_alerts_tenant ON scheduled_alerts (tenant_id);

ALTER TABLE webhook_outbox
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_webhook_outbox_tenant ON webhook_outbox (tenant_id);
ALTER TABLE webhook_outbox
    ADD CONSTRAINT fk_webhook_outbox_event_tenant
        FOREIGN KEY (device_id, event_id, tenant_id)
        REFERENCES protection_events (device_id, event_id, tenant_id) ON DELETE CASCADE;

-- Mesh tables.
ALTER TABLE mesh_nodes
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_mesh_nodes_tenant ON mesh_nodes (tenant_id);
ALTER TABLE mesh_nodes
    ADD CONSTRAINT fk_mesh_nodes_device_tenant
        FOREIGN KEY (device_id, tenant_id) REFERENCES devices (id, tenant_id) ON DELETE CASCADE;

ALTER TABLE mesh_certificates
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

ALTER TABLE private_resources
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_private_resources_tenant ON private_resources (tenant_id);
ALTER TABLE private_resources
    ADD CONSTRAINT uq_private_resources_id_tenant UNIQUE (resource_id, tenant_id);

ALTER TABLE access_grants
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_access_grants_tenant ON access_grants (tenant_id);

ALTER TABLE dns_records
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL
        DEFAULT '00000000-0000-0000-0000-000000000001'::uuid
        REFERENCES tenants(id);
