CREATE TABLE admin_auth_challenges (
    challenge_id TEXT PRIMARY KEY,
    challenge_b64 TEXT NOT NULL,
    user_id UUID REFERENCES admin_users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX admin_auth_challenges_expiry ON admin_auth_challenges (expires_at);

CREATE TABLE admin_oidc_states (
    state_hash TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX admin_oidc_states_expiry ON admin_oidc_states (expires_at);
