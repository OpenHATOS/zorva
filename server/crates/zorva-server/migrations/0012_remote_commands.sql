-- Signed remote command queue (lock, reboot, VT lockdown, cryptographic wipe).
CREATE TABLE IF NOT EXISTS device_commands (
    command_id   TEXT PRIMARY KEY,
    device_id    UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    sequence     BIGINT NOT NULL,
    envelope     JSONB NOT NULL,
    lifecycle    TEXT NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_device_commands_device
    ON device_commands (device_id, sequence DESC);
