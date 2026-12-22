-- Migration 0042: OIDC ID-token nonce, session-bound account linking, and verified (issuer, subject) bindings (RFC-0008, #146).

-- Extend single-use OIDC state records with ID-token nonce and optional session-bound link context.
ALTER TABLE admin_oidc_states
    ADD COLUMN IF NOT EXISTS nonce TEXT,
    ADD COLUMN IF NOT EXISTS link_session_hash TEXT,
    ADD COLUMN IF NOT EXISTS link_user_id UUID REFERENCES admin_users(id) ON DELETE CASCADE;

-- Verified provider identities bound explicitly to an administrator account.
-- Uniqueness on (issuer, subject) enforces OIDC Core section 5.7 identity rules across all accounts.
CREATE TABLE IF NOT EXISTS admin_oidc_identities (
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id UUID NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    email_at_link TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, subject)
);

CREATE INDEX IF NOT EXISTS idx_admin_oidc_identities_user
    ON admin_oidc_identities (user_id);

-- Short-lived pending OIDC link records created by the cross-site callback (where SameSite=Strict
-- omits the admin session cookie) and confirmed on a same-origin request with session + CSRF + passkey.
CREATE TABLE IF NOT EXISTS admin_oidc_pending_links (
    link_id TEXT PRIMARY KEY,
    session_token_hash TEXT NOT NULL,
    user_id UUID NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    email TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_admin_oidc_pending_links_session
    ON admin_oidc_pending_links (session_token_hash, expires_at);

-- Bind passkey re-authentication challenges to a specific pending OIDC link request when used for confirmation.
ALTER TABLE admin_auth_challenges
    ADD COLUMN IF NOT EXISTS binding_link_id TEXT;
