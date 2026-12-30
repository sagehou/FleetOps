-- A pre-upgrade session has no evidence of which local factor was presented.
-- A trusted OIDC login can also lack a verified local method.
ALTER TABLE sessions ADD COLUMN mfa_method TEXT
    CHECK (mfa_method IS NULL OR mfa_method IN ('totp', 'recovery_code'));
