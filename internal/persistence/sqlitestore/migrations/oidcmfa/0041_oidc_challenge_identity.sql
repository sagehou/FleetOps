-- Pre-upgrade challenges cannot distinguish native from external authentication.
-- Require a fresh login without changing enrolled factors, sessions or audit history.
UPDATE mfa_challenges SET expires_at = created_at
 WHERE consumed_at IS NULL AND expires_at > created_at;

ALTER TABLE mfa_challenges ADD COLUMN oidc_identity_id TEXT
    REFERENCES oidc_identities(id) ON DELETE RESTRICT ON UPDATE RESTRICT;

CREATE INDEX mfa_challenges_oidc_identity ON mfa_challenges(oidc_identity_id)
    WHERE oidc_identity_id IS NOT NULL;

CREATE TRIGGER mfa_challenges_check_identity BEFORE INSERT ON mfa_challenges
WHEN NEW.oidc_identity_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM oidc_identities i JOIN oidc_providers p ON p.id = i.provider_id
     WHERE i.id = NEW.oidc_identity_id AND i.user_id = NEW.user_id AND p.enabled = 1
)
BEGIN
    SELECT RAISE(ABORT, 'invalid MFA identity binding');
END;

-- Remove pending challenges before unlinking. Keep used challenges consumed
-- and detach their reference so the foreign key does not block unlinking.
CREATE TRIGGER oidc_identity_revoke_mfa BEFORE DELETE ON oidc_identities
BEGIN
    DELETE FROM mfa_challenges WHERE oidc_identity_id = OLD.id AND consumed_at IS NULL;
    UPDATE mfa_challenges SET oidc_identity_id = NULL
     WHERE oidc_identity_id = OLD.id AND consumed_at IS NOT NULL;
END;

-- A saved edit fences pending MFA just as it fences an in-flight OIDC state.
-- The administrative write and its audit commit or roll back together.
CREATE TRIGGER oidc_provider_revoke_mfa AFTER UPDATE ON oidc_providers
BEGIN
    DELETE FROM mfa_challenges
     WHERE consumed_at IS NULL AND oidc_identity_id IN (
         SELECT id FROM oidc_identities WHERE provider_id = OLD.id
     );
END;
