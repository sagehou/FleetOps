package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// authRepo implements persistence.AuthRepository.
//
// It is the only place that knows the auth tables. Every method joins the caller's transaction
// when one is active, so a setup completion or a credential change commits all of its rows or none.
type authRepo struct {
	r *repos
}

var _ persistence.AuthRepository = (*authRepo)(nil)

// rowScanner is satisfied by *sql.Row and *sql.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

func (a *authRepo) now() time.Time {
	return a.r.store.clock.Now().UTC()
}

// ---------------------------------------------------------------------------
// Instance state and first-run setup
// ---------------------------------------------------------------------------

func (a *authRepo) GetInstance(ctx context.Context) (persistence.AuthInstanceState, error) {
	const query = `SELECT instance_id, setup_completed_at, setup_token_hash, setup_token_created_at, created_at ` +
		`FROM instance_state WHERE id = 'instance'`
	var (
		instanceID string
		completed  sql.NullString
		tokenHash  sql.NullString
		tokenAt    sql.NullString
		createdAt  string
	)
	err := a.r.read().QueryRowContext(ctx, query).Scan(&instanceID, &completed, &tokenHash, &tokenAt, &createdAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.AuthInstanceState{}, persistence.ErrNotFound
		}
		return persistence.AuthInstanceState{}, mapError(err)
	}
	state := persistence.AuthInstanceState{InstanceID: instanceID}
	if state.CreatedAt, err = parseTime(createdAt); err != nil {
		return persistence.AuthInstanceState{}, err
	}
	if state.SetupCompletedAt, err = parseTimePtr(completed); err != nil {
		return persistence.AuthInstanceState{}, err
	}
	if state.SetupTokenCreatedAt, err = parseTimePtr(tokenAt); err != nil {
		return persistence.AuthInstanceState{}, err
	}
	if tokenHash.Valid {
		state.SetupTokenHash = tokenHash.String
	}
	return state, nil
}

func (a *authRepo) InsertInstance(ctx context.Context, state persistence.AuthInstanceState) error {
	if state.InstanceID == "" {
		return fmt.Errorf("%w: instance id is required", persistence.ErrInvalidRecord)
	}
	if state.CreatedAt.IsZero() {
		state.CreatedAt = a.now()
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO instance_state (id, instance_id, setup_completed_at, setup_token_hash, setup_token_created_at, created_at)
			 VALUES ('instance', ?, ?, ?, ?, ?)`,
			state.InstanceID, formatTimePtr(state.SetupCompletedAt), nullableToken(state.SetupTokenHash),
			formatTimePtr(state.SetupTokenCreatedAt), formatTime(state.CreatedAt))
		return err
	})
}

func nullableToken(hash string) any {
	if hash == "" {
		return nil
	}
	return hash
}

func (a *authRepo) UpdateSetupToken(ctx context.Context, hash string, at time.Time) error {
	if len(hash) != 64 {
		return fmt.Errorf("%w: setup token digest must be 64 hex characters", persistence.ErrInvalidRecord)
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE instance_state SET setup_token_hash = ?, setup_token_created_at = ?
			 WHERE id = 'instance' AND setup_completed_at IS NULL`, hash, formatTime(at))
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

func (a *authRepo) MarkSetupComplete(ctx context.Context, at time.Time) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE instance_state
			 SET setup_completed_at = ?, setup_token_hash = NULL, setup_token_created_at = NULL
			 WHERE id = 'instance' AND setup_completed_at IS NULL`, formatTime(at))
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

func (a *authRepo) InsertSetupChallenge(ctx context.Context, challenge persistence.SetupChallenge) error {
	if challenge.ID == "" || len(challenge.TokenHash) != 64 || challenge.Username == "" ||
		challenge.PasswordHash == "" || challenge.TOTPSecret == "" {
		return fmt.Errorf("%w: setup challenge is incomplete", persistence.ErrInvalidRecord)
	}
	if challenge.CreatedAt.IsZero() {
		challenge.CreatedAt = a.now()
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO setup_challenges
			 (id, token_hash, username, display_name, email, password_hash, totp_secret, created_at, expires_at, consumed_at, attempts, bound_origin)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			challenge.ID, challenge.TokenHash, challenge.Username, challenge.DisplayName,
			nullableString(challenge.Email), challenge.PasswordHash, challenge.TOTPSecret,
			formatTime(challenge.CreatedAt), formatTime(challenge.ExpiresAt),
			formatTimePtr(challenge.ConsumedAt), challenge.Attempts, challenge.BoundOrigin)
		return err
	})
}

func (a *authRepo) GetSetupChallengeByHash(ctx context.Context, tokenHash string) (persistence.SetupChallenge, error) {
	const query = `SELECT id, token_hash, username, display_name, email, password_hash, totp_secret,
		created_at, expires_at, consumed_at, attempts, bound_origin FROM setup_challenges WHERE token_hash = ?`
	var (
		challenge   persistence.SetupChallenge
		displayName sql.NullString
		email       sql.NullString
		createdAt   string
		expiresAt   string
		consumedAt  sql.NullString
	)
	err := a.r.read().QueryRowContext(ctx, query, tokenHash).Scan(
		&challenge.ID, &challenge.TokenHash, &challenge.Username, &displayName, &email,
		&challenge.PasswordHash, &challenge.TOTPSecret, &createdAt, &expiresAt, &consumedAt, &challenge.Attempts, &challenge.BoundOrigin)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.SetupChallenge{}, persistence.ErrNotFound
		}
		return persistence.SetupChallenge{}, mapError(err)
	}
	challenge.DisplayName = displayName.String
	challenge.Email = email.String
	if challenge.CreatedAt, err = parseTime(createdAt); err != nil {
		return persistence.SetupChallenge{}, err
	}
	if challenge.ExpiresAt, err = parseTime(expiresAt); err != nil {
		return persistence.SetupChallenge{}, err
	}
	if challenge.ConsumedAt, err = parseTimePtr(consumedAt); err != nil {
		return persistence.SetupChallenge{}, err
	}
	return challenge, nil
}

func (a *authRepo) IncrementSetupAttempts(ctx context.Context, id string) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `UPDATE setup_challenges SET attempts = attempts + 1 WHERE id = ?`, id)
		return err
	})
}

func (a *authRepo) DeleteSetupChallenge(ctx context.Context, id string) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM setup_challenges WHERE id = ?`, id)
		return err
	})
}

// ---------------------------------------------------------------------------
// Accounts, credentials, roles and scopes
// ---------------------------------------------------------------------------

func (a *authRepo) CreateAccount(ctx context.Context, account persistence.AccountRecord) error {
	if account.User.ID == "" || account.User.Username == "" {
		return fmt.Errorf("%w: account requires an id and a username", persistence.ErrInvalidRecord)
	}
	if !domain.IsKnownRole(account.Role) {
		return fmt.Errorf("%w: unknown role %q", persistence.ErrInvalidRecord, account.Role)
	}
	if account.Credential.Hash == "" {
		return fmt.Errorf("%w: credential hash is required", persistence.ErrInvalidRecord)
	}
	now := a.now()
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		if err := (&userRepo{r: a.r}).CreateUser(ctx, account.User); err != nil {
			return err
		}
		changedAt := account.Credential.ChangedAt
		if changedAt.IsZero() {
			changedAt = now
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO user_credentials (user_id, password_hash, password_changed_at, last_login_at) VALUES (?, ?, ?, ?)`,
			account.User.ID, account.Credential.Hash, formatTime(changedAt), formatTimePtr(account.Credential.LastLoginAt))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_roles (user_id, role, granted_at) VALUES (?, ?, ?)`,
			account.User.ID, string(account.Role), formatTime(now)); err != nil {
			return err
		}
		for _, scope := range account.Scopes {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO user_scopes (user_id, scope_type, scope_id) VALUES (?, ?, ?)`,
				account.User.ID, string(scope.Type), scope.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

func (a *authRepo) GetCredential(ctx context.Context, userID string) (persistence.Credential, error) {
	const query = `SELECT user_id, password_hash, password_changed_at, last_login_at FROM user_credentials WHERE user_id = ?`
	var (
		credential persistence.Credential
		changedAt  string
		lastLogin  sql.NullString
	)
	err := a.r.read().QueryRowContext(ctx, query, userID).Scan(&credential.UserID, &credential.Hash, &changedAt, &lastLogin)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.Credential{}, persistence.ErrNotFound
		}
		return persistence.Credential{}, mapError(err)
	}
	if credential.ChangedAt, err = parseTime(changedAt); err != nil {
		return persistence.Credential{}, err
	}
	if credential.LastLoginAt, err = parseTimePtr(lastLogin); err != nil {
		return persistence.Credential{}, err
	}
	return credential, nil
}

func (a *authRepo) UpsertCredential(ctx context.Context, credential persistence.Credential) error {
	if credential.UserID == "" || credential.Hash == "" {
		return fmt.Errorf("%w: credential is incomplete", persistence.ErrInvalidRecord)
	}
	now := a.now()
	if credential.ChangedAt.IsZero() {
		credential.ChangedAt = now
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO user_credentials (user_id, password_hash, password_changed_at, last_login_at)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT (user_id) DO UPDATE SET
			   password_hash = excluded.password_hash,
			   password_changed_at = excluded.password_changed_at,
			   last_login_at = CASE WHEN excluded.last_login_at IS NULL THEN user_credentials.last_login_at ELSE excluded.last_login_at END`,
			credential.UserID, credential.Hash, formatTime(credential.ChangedAt), formatTimePtr(credential.LastLoginAt))
		return err
	})
}

func (a *authRepo) TouchLastLogin(ctx context.Context, userID string, at time.Time) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE user_credentials SET last_login_at = ? WHERE user_id = ?`, formatTime(at), userID)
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

func (a *authRepo) GetAuthorization(ctx context.Context, userID string) (persistence.Authorization, error) {
	var role string
	err := a.r.read().QueryRowContext(ctx, `SELECT role FROM user_roles WHERE user_id = ?`, userID).Scan(&role)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.Authorization{}, persistence.ErrNotFound
		}
		return persistence.Authorization{}, mapError(err)
	}
	authorization := persistence.Authorization{Role: domain.Role(role)}
	if !domain.IsKnownRole(authorization.Role) {
		return persistence.Authorization{}, fmt.Errorf("%w: stored role %q", persistence.ErrCorrupt, role)
	}
	rows, err := a.r.read().QueryContext(ctx,
		`SELECT scope_type, scope_id FROM user_scopes WHERE user_id = ? ORDER BY scope_type, scope_id`, userID)
	if err != nil {
		return persistence.Authorization{}, mapError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var scopeType, scopeID string
		if err := rows.Scan(&scopeType, &scopeID); err != nil {
			return persistence.Authorization{}, mapError(err)
		}
		scope, scopeErr := domain.NewResourceScope(domain.ScopeType(scopeType), scopeID)
		if scopeErr != nil {
			return persistence.Authorization{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, scopeErr)
		}
		authorization.Scopes = append(authorization.Scopes, scope)
	}
	if err := rows.Err(); err != nil {
		return persistence.Authorization{}, mapError(err)
	}
	// No rows is a valid, fail-closed answer. An account that was deactivated has its scopes
	// removed and must not silently regain instance-wide access from a read default. Accounts
	// created by setup, administration or OIDC provisioning always write an explicit scope.
	return authorization, nil
}

func (a *authRepo) SetRole(ctx context.Context, userID string, role domain.Role, grantedBy string, at time.Time) error {
	if !domain.IsKnownRole(role) {
		return fmt.Errorf("%w: unknown role %q", persistence.ErrInvalidRecord, role)
	}
	if at.IsZero() {
		at = a.now()
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO user_roles (user_id, role, granted_at, granted_by) VALUES (?, ?, ?, ?)
			 ON CONFLICT (user_id) DO UPDATE SET role = excluded.role, granted_at = excluded.granted_at, granted_by = excluded.granted_by`,
			userID, string(role), formatTime(at), nullableString(grantedBy))
		return err
	})
}

func (a *authRepo) SetScopes(ctx context.Context, userID string, scopes []domain.ResourceScope) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE users SET scope_version = scope_version + 1 WHERE id = ?`, userID)
		if err != nil {
			return err
		}
		if err := requireAffected(result, "user", userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_scopes WHERE user_id = ?`, userID); err != nil {
			return err
		}
		for _, scope := range scopes {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO user_scopes (user_id, scope_type, scope_id) VALUES (?, ?, ?)`,
				userID, string(scope.Type), scope.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

func (a *authRepo) CountActiveOwners(ctx context.Context) (int, error) {
	var count int
	err := a.r.read().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_roles r JOIN users u ON u.id = r.user_id
		 WHERE r.role = 'owner' AND u.status = 'active'`).Scan(&count)
	if err != nil {
		return 0, mapError(err)
	}
	return count, nil
}

// ---------------------------------------------------------------------------
// TOTP and recovery codes
// ---------------------------------------------------------------------------

func (a *authRepo) GetTOTP(ctx context.Context, userID string) (persistence.TOTPFactor, error) {
	const query = `SELECT user_id, secret, confirmed_at, last_used_step, created_at FROM user_totp WHERE user_id = ?`
	var (
		factor      persistence.TOTPFactor
		confirmedAt sql.NullString
		createdAt   string
	)
	err := a.r.read().QueryRowContext(ctx, query, userID).Scan(
		&factor.UserID, &factor.Secret, &confirmedAt, &factor.LastUsedStep, &createdAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.TOTPFactor{}, persistence.ErrNotFound
		}
		return persistence.TOTPFactor{}, mapError(err)
	}
	if factor.ConfirmedAt, err = parseTimePtr(confirmedAt); err != nil {
		return persistence.TOTPFactor{}, err
	}
	if factor.CreatedAt, err = parseTime(createdAt); err != nil {
		return persistence.TOTPFactor{}, err
	}
	return factor, nil
}

func (a *authRepo) UpsertTOTP(ctx context.Context, factor persistence.TOTPFactor) error {
	if factor.UserID == "" || factor.Secret == "" {
		return fmt.Errorf("%w: TOTP factor is incomplete", persistence.ErrInvalidRecord)
	}
	if factor.CreatedAt.IsZero() {
		factor.CreatedAt = a.now()
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO user_totp (user_id, secret, confirmed_at, last_used_step, created_at)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT (user_id) DO UPDATE SET
			   secret = excluded.secret,
			   confirmed_at = excluded.confirmed_at,
			   last_used_step = 0,
			   created_at = excluded.created_at`,
			factor.UserID, factor.Secret, formatTimePtr(factor.ConfirmedAt), factor.LastUsedStep, formatTime(factor.CreatedAt))
		if err != nil || factor.ConfirmedAt == nil {
			return err
		}
		return deletePendingMFA(ctx, tx, factor.UserID)
	})
}

func (a *authRepo) DeleteTOTP(ctx context.Context, userID string) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM user_totp WHERE user_id = ?`, userID)
		if err != nil {
			return err
		}
		return deletePendingMFA(ctx, tx, userID)
	})
}

// Pending challenges belong to the previous factor configuration, even when
// the account had no factor yet. Keep consumed records for their normal TTL.
func deletePendingMFA(ctx context.Context, tx dbTX, userID string) error {
	_, err := tx.ExecContext(ctx,
		`DELETE FROM mfa_challenges WHERE user_id = ? AND consumed_at IS NULL`, userID)
	return err
}

func (a *authRepo) SetTOTPLastStep(ctx context.Context, userID string, step int64) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE user_totp SET last_used_step = ? WHERE user_id = ?`, step, userID)
		return err
	})
}

func (a *authRepo) AdvanceTOTPStep(ctx context.Context, userID string, step int64) (bool, error) {
	advanced := false
	err := a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE user_totp SET last_used_step = ? WHERE user_id = ? AND last_used_step < ?`,
			step, userID, step)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		advanced = affected == 1
		return nil
	})
	if err != nil {
		return false, err
	}
	return advanced, nil
}

func (a *authRepo) ReplaceRecoveryCodes(ctx context.Context, userID string, codes []persistence.RecoveryCode) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID); err != nil {
			return err
		}
		for _, code := range codes {
			if code.ID == "" || len(code.CodeHash) != 64 {
				return fmt.Errorf("%w: recovery code is incomplete", persistence.ErrInvalidRecord)
			}
			createdAt := code.CreatedAt
			if createdAt.IsZero() {
				createdAt = a.now()
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO user_recovery_codes (id, user_id, code_hash, created_at) VALUES (?, ?, ?, ?)`,
				code.ID, userID, code.CodeHash, formatTime(createdAt)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (a *authRepo) CountUnusedRecoveryCodes(ctx context.Context, userID string) (int, error) {
	var count int
	err := a.r.read().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID).Scan(&count)
	if err != nil {
		return 0, mapError(err)
	}
	return count, nil
}

func (a *authRepo) ConsumeRecoveryCode(ctx context.Context, userID, codeHash string, at time.Time) (bool, error) {
	consumed := false
	err := a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE user_recovery_codes SET used_at = ?
			 WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
			formatTime(at), userID, codeHash)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		consumed = affected == 1
		return nil
	})
	if err != nil {
		return false, err
	}
	return consumed, nil
}

func (a *authRepo) DeleteRecoveryCodes(ctx context.Context, userID string) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID)
		return err
	})
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

const sessionColumns = `id, user_id, token_hash, csrf_secret, created_at, last_seen_at, mfa_at,
	idle_expires_at, absolute_expires_at, revoked_at, revoke_reason, bound_origin, instance_id,
	user_agent, source_ip_hash, mfa_method`

func scanSession(row rowScanner) (persistence.SessionRecord, error) {
	var (
		record     persistence.SessionRecord
		createdAt  string
		lastSeen   string
		mfaAt      string
		method     sql.NullString
		idleExpiry string
		absExpiry  string
		revokedAt  sql.NullString
	)
	err := row.Scan(&record.ID, &record.UserID, &record.TokenHash, &record.CSRFSecret,
		&createdAt, &lastSeen, &mfaAt, &idleExpiry, &absExpiry, &revokedAt,
		&record.RevokeReason, &record.BoundOrigin, &record.InstanceID, &record.UserAgent, &record.SourceIPHash, &method)
	if err != nil {
		return persistence.SessionRecord{}, err
	}
	record.MFAMethod = domain.MFAMethod(method.String)
	if record.CreatedAt, err = parseTime(createdAt); err != nil {
		return persistence.SessionRecord{}, err
	}
	if record.LastSeenAt, err = parseTime(lastSeen); err != nil {
		return persistence.SessionRecord{}, err
	}
	if record.MFAAt, err = parseTime(mfaAt); err != nil {
		return persistence.SessionRecord{}, err
	}
	if record.IdleExpiresAt, err = parseTime(idleExpiry); err != nil {
		return persistence.SessionRecord{}, err
	}
	if record.AbsoluteExpiresAt, err = parseTime(absExpiry); err != nil {
		return persistence.SessionRecord{}, err
	}
	if record.RevokedAt, err = parseTimePtr(revokedAt); err != nil {
		return persistence.SessionRecord{}, err
	}
	return record, nil
}

func (a *authRepo) InsertSession(ctx context.Context, session persistence.SessionRecord) error {
	if session.ID == "" || session.UserID == "" || len(session.TokenHash) != 64 || len(session.CSRFSecret) < 32 {
		return fmt.Errorf("%w: session is incomplete", persistence.ErrInvalidRecord)
	}
	if session.BoundOrigin == "" || session.InstanceID == "" {
		return fmt.Errorf("%w: session must be bound to an origin and instance", persistence.ErrInvalidRecord)
	}
	if session.MFAMethod != "" && session.MFAMethod != domain.MFAMethodTOTP && session.MFAMethod != domain.MFAMethodRecoveryCode {
		return fmt.Errorf("%w: unknown session MFA method", persistence.ErrInvalidRecord)
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO sessions (`+sessionColumns+`)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, ''))`,
			session.ID, session.UserID, session.TokenHash, session.CSRFSecret,
			formatTime(session.CreatedAt), formatTime(session.LastSeenAt), formatTime(session.MFAAt),
			formatTime(session.IdleExpiresAt), formatTime(session.AbsoluteExpiresAt),
			formatTimePtr(session.RevokedAt), session.RevokeReason, session.BoundOrigin,
			session.InstanceID, session.UserAgent, session.SourceIPHash, session.MFAMethod)
		return err
	})
}

func (a *authRepo) GetSessionByHash(ctx context.Context, tokenHash string) (persistence.SessionRecord, error) {
	record, err := scanSession(a.r.read().QueryRowContext(ctx,
		`SELECT `+sessionColumns+` FROM sessions WHERE token_hash = ?`, tokenHash))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.SessionRecord{}, persistence.ErrNotFound
		}
		return persistence.SessionRecord{}, mapError(err)
	}
	return record, nil
}

func (a *authRepo) GetSessionByID(ctx context.Context, id string) (persistence.SessionRecord, error) {
	record, err := scanSession(a.r.read().QueryRowContext(ctx,
		`SELECT `+sessionColumns+` FROM sessions WHERE id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.SessionRecord{}, persistence.ErrNotFound
		}
		return persistence.SessionRecord{}, mapError(err)
	}
	return record, nil
}

func (a *authRepo) TouchSession(ctx context.Context, id string, lastSeen, idleExpiresAt time.Time) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE sessions SET last_seen_at = ?, idle_expires_at = ? WHERE id = ? AND revoked_at IS NULL`,
			formatTime(lastSeen), formatTime(idleExpiresAt), id)
		return err
	})
}

func (a *authRepo) RevokeSession(ctx context.Context, id, reason string, at time.Time) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE sessions SET revoked_at = ?, revoke_reason = ? WHERE id = ? AND revoked_at IS NULL`,
			formatTime(at), reason, id)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 1 {
			return nil
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM sessions WHERE id = ?`, id).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return persistence.ErrNotFound
			}
			return err
		}
		return nil
	})
}

func (a *authRepo) RevokeUserSessions(ctx context.Context, userID, reason string, at time.Time) (int, error) {
	revoked := 0
	err := a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE sessions SET revoked_at = ?, revoke_reason = ? WHERE user_id = ? AND revoked_at IS NULL`,
			formatTime(at), reason, userID)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		revoked = int(affected)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revoked, nil
}

func (a *authRepo) ListSessions(ctx context.Context, userID string) ([]persistence.SessionRecord, error) {
	rows, err := a.r.read().QueryContext(ctx,
		`SELECT `+sessionColumns+` FROM sessions
		 WHERE user_id = ? AND revoked_at IS NULL
		 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, mapError(err)
	}
	defer rows.Close()
	var sessions []persistence.SessionRecord
	for rows.Next() {
		record, scanErr := scanSession(rows)
		if scanErr != nil {
			return nil, mapError(scanErr)
		}
		sessions = append(sessions, record)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return sessions, nil
}

func (a *authRepo) DeleteExpiredSessions(ctx context.Context, now time.Time) (int, error) {
	deleted := 0
	err := a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`DELETE FROM sessions WHERE revoked_at IS NOT NULL OR absolute_expires_at <= ?`, formatTime(now))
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
// MFA challenges
// ---------------------------------------------------------------------------

const mfaChallengeColumns = `id, token_hash, user_id, purpose, pending_totp_secret,
	created_at, expires_at, consumed_at, attempts, bound_origin, oidc_identity_id`

func scanMFAChallenge(row rowScanner) (persistence.MFAChallenge, error) {
	var (
		challenge    persistence.MFAChallenge
		identity     sql.NullString
		pending      sql.NullString
		createdAt    string
		expiresAt    string
		consumedAt   sql.NullString
		purposeValue string
	)
	err := row.Scan(&challenge.ID, &challenge.TokenHash, &challenge.UserID, &purposeValue,
		&pending, &createdAt, &expiresAt, &consumedAt, &challenge.Attempts, &challenge.BoundOrigin, &identity)
	if err != nil {
		return persistence.MFAChallenge{}, err
	}
	challenge.Purpose = domain.MFAChallengePurpose(purposeValue)
	switch challenge.Purpose {
	case domain.MFAPurposeLogin, domain.MFAPurposeEnroll:
	default:
		return persistence.MFAChallenge{}, fmt.Errorf("%w: stored MFA purpose %q", persistence.ErrCorrupt, purposeValue)
	}
	challenge.OIDCIdentityID = identity.String
	challenge.PendingTOTPSecret = pending.String
	if challenge.CreatedAt, err = parseTime(createdAt); err != nil {
		return persistence.MFAChallenge{}, err
	}
	if challenge.ExpiresAt, err = parseTime(expiresAt); err != nil {
		return persistence.MFAChallenge{}, err
	}
	if challenge.ConsumedAt, err = parseTimePtr(consumedAt); err != nil {
		return persistence.MFAChallenge{}, err
	}
	return challenge, nil
}

func (a *authRepo) InsertMFAChallenge(ctx context.Context, challenge persistence.MFAChallenge) error {
	if challenge.ID == "" || len(challenge.TokenHash) != 64 || challenge.UserID == "" {
		return fmt.Errorf("%w: MFA challenge is incomplete", persistence.ErrInvalidRecord)
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		var pending any
		if challenge.PendingTOTPSecret != "" {
			pending = challenge.PendingTOTPSecret
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO mfa_challenges (`+mfaChallengeColumns+`)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			challenge.ID, challenge.TokenHash, challenge.UserID, string(challenge.Purpose),
			pending, formatTime(challenge.CreatedAt), formatTime(challenge.ExpiresAt),
			formatTimePtr(challenge.ConsumedAt), challenge.Attempts, challenge.BoundOrigin,
			nullableString(challenge.OIDCIdentityID))
		return err
	})
}

func (a *authRepo) GetMFAChallengeByHash(ctx context.Context, tokenHash string) (persistence.MFAChallenge, error) {
	challenge, err := scanMFAChallenge(a.r.read().QueryRowContext(ctx,
		`SELECT `+mfaChallengeColumns+` FROM mfa_challenges WHERE token_hash = ?`, tokenHash))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.MFAChallenge{}, persistence.ErrNotFound
		}
		return persistence.MFAChallenge{}, mapError(err)
	}
	return challenge, nil
}

func (a *authRepo) ConsumeMFAChallenge(ctx context.Context, id string, at time.Time) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE mfa_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL`,
			formatTime(at), id)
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

func (a *authRepo) IncrementMFAAttempts(ctx context.Context, id string) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `UPDATE mfa_challenges SET attempts = attempts + 1 WHERE id = ?`, id)
		return err
	})
}

func (a *authRepo) DeleteMFAChallenge(ctx context.Context, id string) error {
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM mfa_challenges WHERE id = ?`, id)
		return err
	})
}
