-- Bound the periodic search to unrevoked codes with remaining uses.
CREATE INDEX enrollment_codes_expiry_active
    ON enrollment_codes (expires_at, code_id)
    WHERE revoked_at IS NULL AND used_count < max_uses;
