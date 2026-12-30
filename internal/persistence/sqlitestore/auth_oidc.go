package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/persistence"
)

// ---------------------------------------------------------------------------
// OIDC providers
// ---------------------------------------------------------------------------

const oidcProviderColumns = `id, slug, display_name, issuer, client_id, client_secret_ref, scopes,
	redirect_uri, enabled, trust_idp_mfa, auto_provision, allowlist, created_at, updated_at, created_by`

func scanOIDCProvider(row rowScanner) (persistence.OIDCProvider, error) {
	var (
		provider     persistence.OIDCProvider
		scopesRaw    string
		allowlistRaw string
		enabled      int64
		trustIDP     int64
		auto         int64
		createdAt    string
		updatedAt    string
		createdBy    sql.NullString
	)
	err := row.Scan(&provider.ID, &provider.Slug, &provider.DisplayName, &provider.Issuer,
		&provider.ClientID, &provider.ClientSecretRef, &scopesRaw, &provider.RedirectURI,
		&enabled, &trustIDP, &auto, &allowlistRaw, &createdAt, &updatedAt, &createdBy)
	if err != nil {
		return persistence.OIDCProvider{}, err
	}
	if err := unmarshalJSON(scopesRaw, &provider.Scopes); err != nil {
		return persistence.OIDCProvider{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	if err := unmarshalJSON(allowlistRaw, &provider.Allowlist); err != nil {
		return persistence.OIDCProvider{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	provider.Enabled = enabled == 1
	provider.TrustIDPMFA = trustIDP == 1
	provider.AutoProvision = auto == 1
	provider.CreatedBy = createdBy.String
	if provider.CreatedAt, err = parseTime(createdAt); err != nil {
		return persistence.OIDCProvider{}, err
	}
	if provider.UpdatedAt, err = parseTime(updatedAt); err != nil {
		return persistence.OIDCProvider{}, err
	}
	return provider, nil
}

func (a *authRepo) ListOIDCProviders(ctx context.Context) ([]persistence.OIDCProvider, error) {
	return a.listOIDCProviders(ctx, false)
}

func (a *authRepo) ListEnabledOIDCProviders(ctx context.Context) ([]persistence.OIDCProvider, error) {
	return a.listOIDCProviders(ctx, true)
}

func (a *authRepo) listOIDCProviders(ctx context.Context, enabledOnly bool) ([]persistence.OIDCProvider, error) {
	query := `SELECT ` + oidcProviderColumns + ` FROM oidc_providers`
	if enabledOnly {
		query += ` WHERE enabled = 1`
	}
	query += ` ORDER BY display_name, slug`
	rows, err := a.r.read().QueryContext(ctx, query)
	if err != nil {
		return nil, mapError(err)
	}
	defer rows.Close()
	var providers []persistence.OIDCProvider
	for rows.Next() {
		provider, scanErr := scanOIDCProvider(rows)
		if scanErr != nil {
			return nil, mapError(scanErr)
		}
		providers = append(providers, provider)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return providers, nil
}

func (a *authRepo) GetOIDCProvider(ctx context.Context, id string) (persistence.OIDCProvider, error) {
	return a.getOIDCProvider(ctx, `SELECT `+oidcProviderColumns+` FROM oidc_providers WHERE id = ?`, id)
}

func (a *authRepo) GetOIDCProviderBySlug(ctx context.Context, slug string) (persistence.OIDCProvider, error) {
	return a.getOIDCProvider(ctx, `SELECT `+oidcProviderColumns+` FROM oidc_providers WHERE slug = ?`, slug)
}

func (a *authRepo) getOIDCProvider(ctx context.Context, query string, argument any) (persistence.OIDCProvider, error) {
	provider, err := scanOIDCProvider(a.r.read().QueryRowContext(ctx, query, argument))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.OIDCProvider{}, persistence.ErrNotFound
		}
		return persistence.OIDCProvider{}, mapError(err)
	}
	return provider, nil
}

func (a *authRepo) InsertOIDCProvider(ctx context.Context, provider persistence.OIDCProvider) error {
	if provider.ID == "" || provider.Slug == "" || provider.Issuer == "" ||
		provider.ClientID == "" || provider.ClientSecretRef == "" || provider.RedirectURI == "" {
		return fmt.Errorf("%w: OIDC provider is incomplete", persistence.ErrInvalidRecord)
	}
	if provider.CreatedAt.IsZero() {
		provider.CreatedAt = a.now()
	}
	if provider.UpdatedAt.IsZero() {
		provider.UpdatedAt = provider.CreatedAt
	}
	scopes, err := marshalJSON(provider.Scopes, "[]")
	if err != nil {
		return err
	}
	allowlist, err := marshalJSON(provider.Allowlist, "[]")
	if err != nil {
		return err
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO oidc_providers (`+oidcProviderColumns+`)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			provider.ID, provider.Slug, provider.DisplayName, provider.Issuer, provider.ClientID,
			provider.ClientSecretRef, scopes, provider.RedirectURI, boolInt(provider.Enabled),
			boolInt(provider.TrustIDPMFA), boolInt(provider.AutoProvision), allowlist,
			formatTime(provider.CreatedAt), formatTime(provider.UpdatedAt), nullableString(provider.CreatedBy))
		return err
	})
}

func (a *authRepo) UpdateOIDCProvider(ctx context.Context, provider persistence.OIDCProvider) error {
	scopes, err := marshalJSON(provider.Scopes, "[]")
	if err != nil {
		return err
	}
	allowlist, err := marshalJSON(provider.Allowlist, "[]")
	if err != nil {
		return err
	}
	if provider.UpdatedAt.IsZero() {
		provider.UpdatedAt = a.now()
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE oidc_providers SET display_name = ?, client_id = ?, client_secret_ref = ?,
			   scopes = ?, redirect_uri = ?, enabled = ?, trust_idp_mfa = ?, auto_provision = ?,
			   allowlist = ?, updated_at = ?
			 WHERE id = ?`,
			provider.DisplayName, provider.ClientID, provider.ClientSecretRef, scopes,
			provider.RedirectURI, boolInt(provider.Enabled), boolInt(provider.TrustIDPMFA),
			boolInt(provider.AutoProvision), allowlist, formatTime(provider.UpdatedAt), provider.ID)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return persistence.ErrNotFound
		}
		// Invalidate only this provider's pending authorizations. A subsequent
		// re-enable must never make a pre-disable callback usable again.
		_, err = tx.ExecContext(ctx,
			"DELETE FROM oidc_transactions WHERE provider_id = ? AND consumed_at IS NULL", provider.ID)
		return err
	})
}

func (a *authRepo) DeleteOIDCProvider(ctx context.Context, id string) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM oidc_providers WHERE id = ?`, id)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return persistence.ErrNotFound
		}
		return nil
	})
}

func (a *authRepo) CountOIDCIdentitiesForProvider(ctx context.Context, providerID string) (int, error) {
	var count int
	err := a.r.read().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM oidc_identities WHERE provider_id = ?`, providerID).Scan(&count)
	if err != nil {
		return 0, mapError(err)
	}
	return count, nil
}

func boolInt(value bool) int64 {
	if value {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------------------
// OIDC identities
// ---------------------------------------------------------------------------

const oidcIdentityColumns = `id, provider_id, issuer, subject, user_id, linked_at`

func scanOIDCIdentity(row rowScanner) (persistence.OIDCIdentity, error) {
	var (
		identity persistence.OIDCIdentity
		linkedAt string
	)
	err := row.Scan(&identity.ID, &identity.ProviderID, &identity.Issuer, &identity.Subject,
		&identity.UserID, &linkedAt)
	if err != nil {
		return persistence.OIDCIdentity{}, err
	}
	if identity.LinkedAt, err = parseTime(linkedAt); err != nil {
		return persistence.OIDCIdentity{}, err
	}
	return identity, nil
}

func (a *authRepo) ListOIDCIdentities(ctx context.Context, userID string) ([]persistence.OIDCIdentity, error) {
	rows, err := a.r.read().QueryContext(ctx,
		`SELECT `+oidcIdentityColumns+` FROM oidc_identities WHERE user_id = ? ORDER BY linked_at`, userID)
	if err != nil {
		return nil, mapError(err)
	}
	defer rows.Close()
	var identities []persistence.OIDCIdentity
	for rows.Next() {
		identity, scanErr := scanOIDCIdentity(rows)
		if scanErr != nil {
			return nil, mapError(scanErr)
		}
		identities = append(identities, identity)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return identities, nil
}

func (a *authRepo) GetOIDCIdentity(ctx context.Context, providerID, issuer, subject string) (persistence.OIDCIdentity, error) {
	identity, err := scanOIDCIdentity(a.r.read().QueryRowContext(ctx,
		`SELECT `+oidcIdentityColumns+` FROM oidc_identities
		 WHERE provider_id = ? AND issuer = ? AND subject = ?`, providerID, issuer, subject))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.OIDCIdentity{}, persistence.ErrNotFound
		}
		return persistence.OIDCIdentity{}, mapError(err)
	}
	return identity, nil
}

func (a *authRepo) InsertOIDCIdentity(ctx context.Context, identity persistence.OIDCIdentity) error {
	if identity.ID == "" || identity.ProviderID == "" || identity.Issuer == "" ||
		identity.Subject == "" || identity.UserID == "" {
		return fmt.Errorf("%w: OIDC identity is incomplete", persistence.ErrInvalidRecord)
	}
	if identity.LinkedAt.IsZero() {
		identity.LinkedAt = a.now()
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO oidc_identities (`+oidcIdentityColumns+`) VALUES (?, ?, ?, ?, ?, ?)`,
			identity.ID, identity.ProviderID, identity.Issuer, identity.Subject, identity.UserID,
			formatTime(identity.LinkedAt))
		return err
	})
}

func (a *authRepo) DeleteOIDCIdentity(ctx context.Context, id string) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM oidc_identities WHERE id = ?`, id)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return persistence.ErrNotFound
		}
		return nil
	})
}

// ---------------------------------------------------------------------------
// OIDC transactions
// ---------------------------------------------------------------------------

const oidcTransactionColumns = `state_hash, provider_id, nonce, code_verifier, redirect_uri,
	redirect_after, mode, user_id, created_at, expires_at, consumed_at, bound_origin`

func scanOIDCTransaction(row rowScanner) (persistence.OIDCTransaction, error) {
	var (
		transaction persistence.OIDCTransaction
		userID      sql.NullString
		createdAt   string
		expiresAt   string
		consumedAt  sql.NullString
	)
	err := row.Scan(&transaction.StateHash, &transaction.ProviderID, &transaction.Nonce,
		&transaction.CodeVerifier, &transaction.RedirectURI, &transaction.RedirectAfter,
		&transaction.Mode, &userID, &createdAt, &expiresAt, &consumedAt, &transaction.BoundOrigin)
	if err != nil {
		return persistence.OIDCTransaction{}, err
	}
	transaction.UserID = userID.String
	if transaction.CreatedAt, err = parseTime(createdAt); err != nil {
		return persistence.OIDCTransaction{}, err
	}
	if transaction.ExpiresAt, err = parseTime(expiresAt); err != nil {
		return persistence.OIDCTransaction{}, err
	}
	if transaction.ConsumedAt, err = parseTimePtr(consumedAt); err != nil {
		return persistence.OIDCTransaction{}, err
	}
	return transaction, nil
}

func (a *authRepo) InsertOIDCTransaction(ctx context.Context, transaction persistence.OIDCTransaction) error {
	if len(transaction.StateHash) != 64 || transaction.ProviderID == "" ||
		transaction.Nonce == "" || len(transaction.CodeVerifier) < 32 || transaction.RedirectURI == "" {
		return fmt.Errorf("%w: OIDC transaction is incomplete", persistence.ErrInvalidRecord)
	}
	if transaction.BoundOrigin == "" {
		return fmt.Errorf("%w: OIDC transaction must be bound to an origin", persistence.ErrInvalidRecord)
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO oidc_transactions (`+oidcTransactionColumns+`)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			transaction.StateHash, transaction.ProviderID, transaction.Nonce, transaction.CodeVerifier,
			transaction.RedirectURI, transaction.RedirectAfter, transaction.Mode,
			nullableString(transaction.UserID), formatTime(transaction.CreatedAt),
			formatTime(transaction.ExpiresAt), formatTimePtr(transaction.ConsumedAt), transaction.BoundOrigin)
		return err
	})
}

func (a *authRepo) GetOIDCTransaction(ctx context.Context, stateHash string) (persistence.OIDCTransaction, error) {
	transaction, err := scanOIDCTransaction(a.r.read().QueryRowContext(ctx,
		`SELECT `+oidcTransactionColumns+` FROM oidc_transactions WHERE state_hash = ?`, stateHash))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.OIDCTransaction{}, persistence.ErrNotFound
		}
		return persistence.OIDCTransaction{}, mapError(err)
	}
	return transaction, nil
}

func (a *authRepo) ConsumeOIDCTransaction(ctx context.Context, stateHash string, at time.Time) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE oidc_transactions SET consumed_at = ? WHERE state_hash = ? AND consumed_at IS NULL`,
			formatTime(at), stateHash)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return persistence.ErrConflict
		}
		return nil
	})
}

func (a *authRepo) DeleteExpiredOIDCTransactions(ctx context.Context, now time.Time) (int, error) {
	deleted := 0
	err := a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`DELETE FROM oidc_transactions WHERE expires_at <= ? OR consumed_at IS NOT NULL`,
			formatTime(now))
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		deleted = int(affected)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return deleted, nil
}

// ---------------------------------------------------------------------------
// Idempotency
// ---------------------------------------------------------------------------

func (a *authRepo) GetIdempotency(ctx context.Context, userID, endpoint, keyHash string) (persistence.IdempotencyRecord, error) {
	const query = `SELECT user_id, endpoint, key_hash, body_hash, created_at, status_code, response
		FROM auth_idempotency WHERE user_id = ? AND endpoint = ? AND key_hash = ?`
	var (
		record    persistence.IdempotencyRecord
		createdAt string
	)
	err := a.r.read().QueryRowContext(ctx, query, userID, endpoint, keyHash).Scan(
		&record.UserID, &record.Endpoint, &record.KeyHash, &record.BodyHash,
		&createdAt, &record.StatusCode, &record.Response)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.IdempotencyRecord{}, persistence.ErrNotFound
		}
		return persistence.IdempotencyRecord{}, mapError(err)
	}
	if record.CreatedAt, err = parseTime(createdAt); err != nil {
		return persistence.IdempotencyRecord{}, err
	}
	return record, nil
}

func (a *authRepo) PutIdempotency(ctx context.Context, record persistence.IdempotencyRecord) error {
	if record.UserID == "" || record.Endpoint == "" || len(record.KeyHash) != 64 || len(record.BodyHash) != 64 {
		return fmt.Errorf("%w: idempotency record is incomplete", persistence.ErrInvalidRecord)
	}
	if record.CreatedAt.IsZero() {
		record.CreatedAt = a.now()
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO auth_idempotency (user_id, endpoint, key_hash, body_hash, created_at, status_code, response)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			record.UserID, record.Endpoint, record.KeyHash, record.BodyHash,
			formatTime(record.CreatedAt), record.StatusCode, record.Response)
		return err
	})
}
