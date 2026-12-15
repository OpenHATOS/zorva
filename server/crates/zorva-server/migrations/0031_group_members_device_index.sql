-- Effective check policies are resolved by device for compliance and mesh views.
CREATE INDEX IF NOT EXISTS idx_device_group_members_device
    ON device_group_members (device_id, group_id);
