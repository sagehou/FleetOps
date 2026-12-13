package sqlitestore

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// credentialRepo stores MCP Agent credentials and hash-only secret rows.
//
// A credential row and its first secret are inserted together: a credential without a secret
// would be a visible but unusable object, and a secret without a credential could authenticate
// into an empty lifecycle.
type credentialRepo struct {
	r *repos
}

var _ persistence.CredentialRepository = (*credentialRepo)(nil)

const credentialColumns = `id, agent_id, kind, name, status, client_id, issuer, expires_at, created_by,
	created_at, updated_at, revoked_at, revocation_reason, reminded_at, secret_rotated_at`

const secretColumns = `hash, credential_id, purpose, fingerprint, created_at, not_after, revoked_at`

// CreateCredential inserts the credential and every secret in one transaction.
func (c *credentialRepo) CreateCredential(ctx context.Context, credential domain.AgentCredential) error {
	if err := credential.ValidateAt(credential.CreatedAt); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return c.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO mcp_credentials
			 (id, agent_id, kind, name, status, client_id, issuer, expires_at, created_by,
			  created_at, updated_at, revoked_at, revocation_reason, reminded_at, secret_rotated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			credential.ID, credential.AgentID, string(credential.Kind), credential.Name,
			string(credential.Status), nullableString(credential.ClientID), credential.Issuer,
			formatTimePtr(credential.ExpiresAt), nullableString(credential.CreatedBy),
			formatTime(credential.CreatedAt), formatTime(credential.UpdatedAt),
			formatTimePtr(credential.RevokedAt), credential.RevocationReason,
			formatTimePtr(credential.RemindedAt), formatTimePtr(credential.SecretRotatedAt))
		if err != nil {
			return err
		}
		for _, secret := range credential.Secrets {
			if err := insertSecret(ctx, tx, credential.ID, secret); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetCredential returns one credential with its secret rows.
func (c *credentialRepo) GetCredential(ctx context.Context, id domain.CredentialID) (domain.AgentCredential, error) {
	if id == "" {
		return domain.AgentCredential{}, fmt.Errorf("%w: credential id is required", persistence.ErrInvalidRecord)
	}
	row := c.r.read().QueryRowContext(ctx,
		`SELECT `+credentialColumns+` FROM mcp_credentials WHERE id = ?`, id)
	credential, err := scanCredential(row)
	if err != nil {
		return domain.AgentCredential{}, mapError(err)
	}
	secrets, err := c.loadSecrets(ctx, id)
	if err != nil {
		return domain.AgentCredential{}, err
	}
	credential.Secrets = secrets
	return credential, nil
}

// GetCredentialByClientID resolves an OAuth client by its public identifier.
func (c *credentialRepo) GetCredentialByClientID(ctx context.Context, clientID string) (domain.AgentCredential, error) {
	if clientID == "" {
		return domain.AgentCredential{}, fmt.Errorf("%w: client id is required", persistence.ErrInvalidRecord)
	}
	row := c.r.read().QueryRowContext(ctx,
		`SELECT `+credentialColumns+` FROM mcp_credentials WHERE client_id = ?`, clientID)
	credential, err := scanCredential(row)
	if err != nil {
		return domain.AgentCredential{}, mapError(err)
	}
	secrets, err := c.loadSecrets(ctx, credential.ID)
	if err != nil {
		return domain.AgentCredential{}, err
	}
	credential.Secrets = secrets
	return credential, nil
}

// ListCredentials returns every credential for one Agent.
func (c *credentialRepo) ListCredentials(ctx context.Context, agentID domain.AgentIdentityID) ([]domain.AgentCredential, error) {
	if agentID == "" {
		return nil, fmt.Errorf("%w: agent id is required", persistence.ErrInvalidRecord)
	}
	rows, err := c.r.read().QueryContext(ctx,
		`SELECT `+credentialColumns+` FROM mcp_credentials WHERE agent_id = ? ORDER BY created_at DESC, id`,
		agentID)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	credentials := make([]domain.AgentCredential, 0, 4)
	for rows.Next() {
		credential, scanErr := scanCredential(rows)
		if scanErr != nil {
			return nil, mapError(scanErr)
		}
		credentials = append(credentials, credential)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	for index := range credentials {
		secrets, secretErr := c.loadSecrets(ctx, credentials[index].ID)
		if secretErr != nil {
			return nil, secretErr
		}
		credentials[index].Secrets = secrets
	}
	return credentials, nil
}

// FindSecret resolves one presented value by its digest.
func (c *credentialRepo) FindSecret(ctx context.Context, hash string, now domain.Timestamp) (domain.CredentialSecret, domain.AgentCredential, error) {
	if len(hash) != 64 {
		return domain.CredentialSecret{}, domain.AgentCredential{}, persistence.ErrNotFound
	}
	row := c.r.read().QueryRowContext(ctx,
		`SELECT s.hash, s.purpose, s.fingerprint, s.created_at, s.not_after, s.revoked_at,
		        c.id, c.agent_id, c.kind, c.name, c.status, c.client_id, c.issuer, c.expires_at, c.created_by,
		        c.created_at, c.updated_at, c.revoked_at, c.revocation_reason, c.reminded_at, c.secret_rotated_at
		 FROM mcp_credential_secrets s
		 JOIN mcp_credentials c ON c.id = s.credential_id
		 WHERE s.hash = ? AND s.revoked_at IS NULL AND (s.not_after IS NULL OR s.not_after > ?)`,
		hash, formatTime(now))
	var (
		secret          domain.CredentialSecret
		purpose         string
		createdAt       string
		notAfter        sql.NullString
		secretRevokedAt sql.NullString
		credential      domain.AgentCredential
		kind            string
		status          string
		clientID        sql.NullString
		issuer          string
		expiresAt       sql.NullString
		createdBy       sql.NullString
		credCreatedAt   string
		credUpdatedAt   string
		credRevokedAt   sql.NullString
		remindedAt      sql.NullString
		rotatedAt       sql.NullString
	)
	if err := row.Scan(&secret.Hash, &purpose, &secret.Fingerprint, &createdAt, &notAfter,
		&secretRevokedAt, &credential.ID, &credential.AgentID, &kind, &credential.Name, &status,
		&clientID, &issuer, &expiresAt, &createdBy, &credCreatedAt, &credUpdatedAt, &credRevokedAt,
		&credential.RevocationReason, &remindedAt, &rotatedAt); err != nil {
		return domain.CredentialSecret{}, domain.AgentCredential{}, mapError(err)
	}
	secret.Purpose = domain.CredentialSecretPurpose(purpose)
	var err error
	secret.CreatedAt, err = parseTime(createdAt)
	if err != nil {
		return domain.CredentialSecret{}, domain.AgentCredential{}, err
	}
	secret.NotAfter, err = parseTimePtr(notAfter)
	if err != nil {
		return domain.CredentialSecret{}, domain.AgentCredential{}, err
	}
	secret.RevokedAt, err = parseTimePtr(secretRevokedAt)
	if err != nil {
		return domain.CredentialSecret{}, domain.AgentCredential{}, err
	}
	credential.Kind = domain.CredentialKind(kind)
	credential.Status = domain.CredentialStatus(status)
	if !credential.Kind.IsKnown() || !credential.Status.IsKnown() || !secret.Purpose.IsKnown() {
		return domain.CredentialSecret{}, domain.AgentCredential{}, fmt.Errorf("%w: credential row holds an undeclared value", persistence.ErrCorrupt)
	}
	if clientID.Valid {
		credential.ClientID = clientID.String
	}
	credential.Issuer = issuer
	if createdBy.Valid {
		credential.CreatedBy = createdBy.String
	}
	credential.ExpiresAt, err = parseTimePtr(expiresAt)
	if err != nil {
		return domain.CredentialSecret{}, domain.AgentCredential{}, err
	}
	credential.RevokedAt, err = parseTimePtr(credRevokedAt)
	if err != nil {
		return domain.CredentialSecret{}, domain.AgentCredential{}, err
	}
	credential.RemindedAt, err = parseTimePtr(remindedAt)
	if err != nil {
		return domain.CredentialSecret{}, domain.AgentCredential{}, err
	}
	credential.SecretRotatedAt, err = parseTimePtr(rotatedAt)
	if err != nil {
		return domain.CredentialSecret{}, domain.AgentCredential{}, err
	}
	credential.CreatedAt, err = parseTime(credCreatedAt)
	if err != nil {
		return domain.CredentialSecret{}, domain.AgentCredential{}, err
	}
	credential.UpdatedAt, err = parseTime(credUpdatedAt)
	if err != nil {
		return domain.CredentialSecret{}, domain.AgentCredential{}, err
	}
	credential.Secrets = []domain.CredentialSecret{secret}
	return secret, credential, nil
}

// RotateSecret replaces the active secret atomically.
func (c *credentialRepo) RotateSecret(ctx context.Context, id domain.CredentialID, rotation persistence.CredentialRotation) (domain.AgentCredential, error) {
	if err := rotation.NewSecret.Validate(); err != nil {
		return domain.AgentCredential{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	var credential domain.AgentCredential
	err := c.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		secrets, err := c.loadSecretsTx(ctx, tx, id)
		if err != nil {
			return err
		}
		purpose, err := currentSecretPurpose(secrets)
		if err != nil {
			return err
		}
		if rotation.NewSecret.Purpose != purpose {
			return fmt.Errorf("%w: new secret purpose does not match the credential kind", persistence.ErrInvalidRecord)
		}
		// The newest unrevoked current secret is the one that may receive an overlap window.
		// Every older secret is revoked immediately, so at most two client secrets are usable
		// at once even when an operator rotates twice in quick succession.
		currentHash := ""
		var currentCreated domain.Timestamp
		for _, secret := range secrets {
			if secret.Purpose == purpose && secret.RevokedAt == nil && secret.NotAfter == nil {
				if currentHash == "" || secret.CreatedAt.After(currentCreated) {
					currentHash = secret.Hash
					currentCreated = secret.CreatedAt
				}
			}
		}
		for _, secret := range secrets {
			// Rotation only replaces the long-lived client secret. Access tokens are derived
			// credentials with their own short lifetime; rotating the secret must not 401 an
			// in-flight MCP request. Terminal revocation is the explicit path that kills them.
			if secret.Purpose != purpose {
				continue
			}
			if secret.Hash == currentHash && rotation.PreviousNotAfter != nil {
				if _, updateErr := tx.ExecContext(ctx,
					`UPDATE mcp_credential_secrets SET not_after = ? WHERE hash = ? AND revoked_at IS NULL`,
					formatTime(*rotation.PreviousNotAfter), secret.Hash); updateErr != nil {
					return updateErr
				}
				continue
			}
			if _, updateErr := tx.ExecContext(ctx,
				`UPDATE mcp_credential_secrets SET revoked_at = ? WHERE hash = ? AND revoked_at IS NULL`,
				formatTime(rotation.At), secret.Hash); updateErr != nil {
				return updateErr
			}
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE mcp_credentials SET secret_rotated_at = ?, updated_at = ? WHERE id = ?`,
			formatTime(rotation.At), formatTime(rotation.At), id); err != nil {
			return err
		}
		if err := insertSecret(ctx, tx, id, rotation.NewSecret); err != nil {
			return err
		}
		row := tx.QueryRowContext(ctx,
			`SELECT `+credentialColumns+` FROM mcp_credentials WHERE id = ?`, id)
		credential, err = scanCredential(row)
		return err
	})
	if err != nil {
		return domain.AgentCredential{}, mapError(err)
	}
	credential.Secrets, err = c.loadSecrets(ctx, id)
	if err != nil {
		return domain.AgentCredential{}, err
	}
	return credential, nil
}

// currentSecretPurpose maps a credential kind to its long-lived secret purpose.
func currentSecretPurpose(secrets []domain.CredentialSecret) (domain.CredentialSecretPurpose, error) {
	for _, secret := range secrets {
		switch secret.Purpose {
		case domain.CredentialSecretPurposeStaticToken, domain.CredentialSecretPurposeClientSecret:
			return secret.Purpose, nil
		case domain.CredentialSecretPurposeAccessToken:
			continue
		}
	}
	return "", fmt.Errorf("%w: credential has no long-lived secret", persistence.ErrInvalidRecord)
}

// RevokeCredential marks the credential and every secret revoked. A second revocation is
// idempotent and returns the stored row.
func (c *credentialRepo) RevokeCredential(ctx context.Context, id domain.CredentialID, reason string, now domain.Timestamp) (domain.AgentCredential, error) {
	var credential domain.AgentCredential
	err := c.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE mcp_credentials SET status = 'revoked', revoked_at = ?, revocation_reason = ?, updated_at = ?
			 WHERE id = ? AND status = 'active'`,
			formatTime(now), reason, formatTime(now), id)
		if err != nil {
			return err
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			row := tx.QueryRowContext(ctx, `SELECT `+credentialColumns+` FROM mcp_credentials WHERE id = ?`, id)
			existing, scanErr := scanCredential(row)
			if scanErr != nil {
				return scanErr
			}
			if existing.Status != domain.CredentialStatusRevoked {
				return fmt.Errorf("%w: credential cannot be revoked from its current state", persistence.ErrConflict)
			}
			credential = existing
			return nil
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE mcp_credential_secrets SET revoked_at = ? WHERE credential_id = ? AND revoked_at IS NULL`,
			formatTime(now), id); err != nil {
			return err
		}
		row := tx.QueryRowContext(ctx, `SELECT `+credentialColumns+` FROM mcp_credentials WHERE id = ?`, id)
		updated, scanErr := scanCredential(row)
		if scanErr != nil {
			return scanErr
		}
		credential = updated
		return nil
	})
	if err != nil {
		return domain.AgentCredential{}, mapError(err)
	}
	secrets, err := c.loadSecrets(ctx, id)
	if err != nil {
		return domain.AgentCredential{}, err
	}
	credential.Secrets = secrets
	return credential, nil
}

// InsertSecret adds one access-token row.
func (c *credentialRepo) InsertSecret(ctx context.Context, id domain.CredentialID, secret domain.CredentialSecret) error {
	if err := secret.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return c.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		return insertSecret(ctx, tx, id, secret)
	})
}

// DeleteExpiredSecrets removes access-token rows whose lifetime has ended.
func (c *credentialRepo) DeleteExpiredSecrets(ctx context.Context, before domain.Timestamp) (int64, error) {
	var removed int64
	err := c.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`DELETE FROM mcp_credential_secrets
			 WHERE purpose = 'access_token' AND not_after IS NOT NULL AND not_after < ?`,
			formatTime(before))
		if err != nil {
			return err
		}
		removed, _ = result.RowsAffected()
		return nil
	})
	return removed, mapError(err)
}

// ListCredentialsDueForReminder returns active credentials approaching their expiry.
func (c *credentialRepo) ListCredentialsDueForReminder(ctx context.Context, from, to domain.Timestamp) ([]domain.AgentCredential, error) {
	rows, err := c.r.read().QueryContext(ctx,
		`SELECT `+credentialColumns+` FROM mcp_credentials
		 WHERE status = 'active' AND expires_at IS NOT NULL AND reminded_at IS NULL
		   AND expires_at > ? AND expires_at <= ?
		 ORDER BY expires_at, id`,
		formatTime(from), formatTime(to))
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	credentials := make([]domain.AgentCredential, 0, 4)
	for rows.Next() {
		credential, scanErr := scanCredential(rows)
		if scanErr != nil {
			return nil, mapError(scanErr)
		}
		credentials = append(credentials, credential)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return credentials, nil
}

// ListOAuthCredentialsDueForRotation returns active OAuth clients whose secret is due.
func (c *credentialRepo) ListOAuthCredentialsDueForRotation(ctx context.Context, now, before domain.Timestamp) ([]domain.AgentCredential, error) {
	rows, err := c.r.read().QueryContext(ctx,
		`SELECT `+credentialColumns+` FROM mcp_credentials
		 WHERE kind = 'oauth_client' AND status = 'active'
		   AND (expires_at IS NULL OR expires_at > ?)
		   AND COALESCE(secret_rotated_at, created_at) <= ?
		 ORDER BY COALESCE(secret_rotated_at, created_at), id
		 LIMIT 100`,
		formatTime(now), formatTime(before))
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	credentials := make([]domain.AgentCredential, 0, 8)
	for rows.Next() {
		credential, scanErr := scanCredential(rows)
		if scanErr != nil {
			return nil, mapError(scanErr)
		}
		credentials = append(credentials, credential)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return credentials, nil
}

// MarkCredentialReminderSent records one delivered reminder.
func (c *credentialRepo) MarkCredentialReminderSent(ctx context.Context, id domain.CredentialID, at domain.Timestamp) error {
	return c.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE mcp_credentials SET reminded_at = ?, updated_at = ? WHERE id = ?`,
			formatTime(at), formatTime(at), id)
		if err != nil {
			return err
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			return persistence.ErrNotFound
		}
		return nil
	})
}

// loadSecrets returns every secret row for one credential.
func (c *credentialRepo) loadSecrets(ctx context.Context, id domain.CredentialID) ([]domain.CredentialSecret, error) {
	return c.loadSecretsTx(ctx, c.r.read(), id)
}

// loadSecretsTx reads secret rows through a given statement surface.
func (c *credentialRepo) loadSecretsTx(ctx context.Context, query dbTX, id domain.CredentialID) ([]domain.CredentialSecret, error) {
	rows, err := query.QueryContext(ctx,
		`SELECT `+secretColumns+` FROM mcp_credential_secrets WHERE credential_id = ? ORDER BY created_at DESC, hash`,
		id)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	secrets := make([]domain.CredentialSecret, 0, 4)
	for rows.Next() {
		secret, scanErr := scanSecret(rows)
		if scanErr != nil {
			return nil, mapError(scanErr)
		}
		secrets = append(secrets, secret)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return secrets, nil
}

// insertSecret inserts one hash-only row through the caller's transaction.
func insertSecret(ctx context.Context, tx dbTX, credentialID domain.CredentialID, secret domain.CredentialSecret) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO mcp_credential_secrets (hash, credential_id, purpose, fingerprint, created_at, not_after, revoked_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		secret.Hash, credentialID, string(secret.Purpose), secret.Fingerprint,
		formatTime(secret.CreatedAt), formatTimePtr(secret.NotAfter), formatTimePtr(secret.RevokedAt))
	return err
}

// scanCredential reads one credential tuple.
func scanCredential(row rowScanner) (domain.AgentCredential, error) {
	var (
		credential domain.AgentCredential
		kind       string
		status     string
		clientID   sql.NullString
		issuer     string
		expiresAt  sql.NullString
		createdBy  sql.NullString
		revokedAt  sql.NullString
		remindedAt sql.NullString
		rotatedAt  sql.NullString
		createdAt  string
		updatedAt  string
	)
	if err := row.Scan(&credential.ID, &credential.AgentID, &kind, &credential.Name, &status,
		&clientID, &issuer, &expiresAt, &createdBy, &createdAt, &updatedAt, &revokedAt,
		&credential.RevocationReason, &remindedAt, &rotatedAt); err != nil {
		return domain.AgentCredential{}, err
	}
	credential.Kind = domain.CredentialKind(kind)
	credential.Status = domain.CredentialStatus(status)
	if !credential.Kind.IsKnown() || !credential.Status.IsKnown() {
		return domain.AgentCredential{}, fmt.Errorf("%w: credential holds an undeclared kind or status", persistence.ErrCorrupt)
	}
	if clientID.Valid {
		credential.ClientID = clientID.String
	}
	credential.Issuer = issuer
	if createdBy.Valid {
		credential.CreatedBy = createdBy.String
	}
	var err error
	credential.ExpiresAt, err = parseTimePtr(expiresAt)
	if err != nil {
		return domain.AgentCredential{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	credential.RevokedAt, err = parseTimePtr(revokedAt)
	if err != nil {
		return domain.AgentCredential{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	credential.RemindedAt, err = parseTimePtr(remindedAt)
	if err != nil {
		return domain.AgentCredential{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	credential.SecretRotatedAt, err = parseTimePtr(rotatedAt)
	if err != nil {
		return domain.AgentCredential{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	credential.CreatedAt, err = parseTime(createdAt)
	if err != nil {
		return domain.AgentCredential{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	credential.UpdatedAt, err = parseTime(updatedAt)
	if err != nil {
		return domain.AgentCredential{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return credential, nil
}

// scanSecret reads one secret tuple.
func scanSecret(row rowScanner) (domain.CredentialSecret, error) {
	var (
		secret    domain.CredentialSecret
		purpose   string
		notAfter  sql.NullString
		revokedAt sql.NullString
		createdAt string
	)
	if err := row.Scan(&secret.Hash, new(string), &purpose, &secret.Fingerprint, &createdAt,
		&notAfter, &revokedAt); err != nil {
		return domain.CredentialSecret{}, err
	}
	secret.Purpose = domain.CredentialSecretPurpose(purpose)
	if !secret.Purpose.IsKnown() {
		return domain.CredentialSecret{}, fmt.Errorf("%w: secret holds an undeclared purpose", persistence.ErrCorrupt)
	}
	var err error
	secret.CreatedAt, err = parseTime(createdAt)
	if err != nil {
		return domain.CredentialSecret{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	secret.NotAfter, err = parseTimePtr(notAfter)
	if err != nil {
		return domain.CredentialSecret{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	secret.RevokedAt, err = parseTimePtr(revokedAt)
	if err != nil {
		return domain.CredentialSecret{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return secret, nil
}
