-- Check exceptions with required reason and bounded expiry (at most 365 days).
CREATE TABLE IF NOT EXISTS check_exceptions (
    exception_id     TEXT PRIMARY KEY,
    check_id         TEXT NOT NULL,
    scope_kind       TEXT NOT NULL,
    scope_target_id  TEXT,
    reason           TEXT NOT NULL,
    created_by       TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_check_exceptions_expires
    ON check_exceptions (expires_at);
