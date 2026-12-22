-- Public hash sources for deep scan (RFC-0010 section 6.14). Without a row, all sources are off.
CREATE TABLE deep_scan_lookups (
    only_row BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (only_row),
    circl BOOLEAN NOT NULL,
    malware_bazaar BOOLEAN NOT NULL,
    sealed_key TEXT,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CHECK (NOT malware_bazaar OR sealed_key IS NOT NULL)
);
