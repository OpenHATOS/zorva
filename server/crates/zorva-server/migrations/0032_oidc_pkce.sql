-- Existing in-flight states have no verifier and must restart sign-in.
ALTER TABLE admin_oidc_states ADD COLUMN code_verifier TEXT;
