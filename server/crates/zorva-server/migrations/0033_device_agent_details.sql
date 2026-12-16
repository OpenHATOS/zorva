-- Latest agent details from an authenticated sync (issue #58).
-- A device without a row is a legacy peer. Each sync replaces or removes the row, so a peer
-- that stops declaring details loses its earlier claims. Existing devices need no backfill.
CREATE TABLE device_agent_details (
    device_id UUID PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    protocol_version BIGINT NOT NULL CHECK (protocol_version >= 1),
    observed_at TIMESTAMPTZ NOT NULL,
    edition TEXT CHECK (edition IS NULL OR char_length(edition) BETWEEN 1 AND 64),
    build BIGINT CHECK (build IS NULL OR build BETWEEN 1 AND 4294967295),
    revision BIGINT CHECK (revision IS NULL OR revision BETWEEN 0 AND 4294967295),
    architecture TEXT CHECK (architecture IS NULL OR char_length(architecture) BETWEEN 1 AND 64),
    report_capabilities TEXT[] NOT NULL DEFAULT '{}',
    enforcement_capabilities TEXT[] NOT NULL DEFAULT '{}'
);
