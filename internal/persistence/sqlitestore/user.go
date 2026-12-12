package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// userRepo stores the minimal account directory.
//
// Authentication columns do not exist here on purpose: Issue #8 owns credentials, MFA factors,
// sessions and external identity bindings. This table exists so foreign keys from agents, audit and
// policies can point at a real account, and so the profile preference table has an owner.
type userRepo struct {
	r *repos
}

var _ persistence.UserRepository = (*userRepo)(nil)

// userColumns is the column list every read uses, in scan order.
const userColumns = `id, username, display_name, email, status, created_at, updated_at`

// CreateUser inserts an account row.
func (u *userRepo) CreateUser(ctx context.Context, account persistence.UserAccount) error {
	if account.ID == "" {
		return fmt.Errorf("%w: user id is required", persistence.ErrInvalidRecord)
	}
	if strings.TrimSpace(account.Username) == "" {
		return fmt.Errorf("%w: username is required", persistence.ErrInvalidRecord)
	}
	status := account.Status
	if status == "" {
		status = persistence.UserStatusActive
	}
	if !isKnownUserStatus(status) {
		return fmt.Errorf("%w: undeclared user status %q", persistence.ErrInvalidRecord, status)
	}
	now := u.r.store.clock.Now().UTC()
	createdAt := account.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := account.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}
	return u.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		statement := "INSERT INTO users (id, username, display_name, email, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
		_, err := tx.ExecContext(ctx, statement, account.ID, account.Username, account.DisplayName,
			nullableString(account.Email), string(status), formatTime(createdAt), formatTime(updatedAt))
		return err
	})
}

func isKnownUserStatus(status persistence.UserStatus) bool {
	switch status {
	case persistence.UserStatusActive, persistence.UserStatusDisabled, persistence.UserStatusDeleted:
		return true
	default:
		return false
	}
}

// scanUser reads one row.
func scanUser(row interface{ Scan(dest ...any) error }) (persistence.UserAccount, error) {
	var (
		id          string
		username    string
		displayName string
		email       sql.NullString
		status      string
		createdAt   string
		updatedAt   string
	)
	if err := row.Scan(&id, &username, &displayName, &email, &status, &createdAt, &updatedAt); err != nil {
		return persistence.UserAccount{}, err
	}
	return hydrateUser(id, username, displayName, email, status, createdAt, updatedAt)
}

// hydrateUser validates a stored row against the declared status set.
func hydrateUser(id, username, displayName string, email sql.NullString, status, createdAt, updatedAt string) (persistence.UserAccount, error) {
	if !isKnownUserStatus(persistence.UserStatus(status)) {
		return persistence.UserAccount{}, fmt.Errorf("%w: stored user status %q", persistence.ErrCorrupt, status)
	}
	created, err := parseTime(createdAt)
	if err != nil {
		return persistence.UserAccount{}, err
	}
	updated, err := parseTime(updatedAt)
	if err != nil {
		return persistence.UserAccount{}, err
	}
	account := persistence.UserAccount{
		ID:          id,
		Username:    username,
		DisplayName: displayName,
		Status:      persistence.UserStatus(status),
		CreatedAt:   created,
		UpdatedAt:   updated,
	}
	if email.Valid {
		account.Email = email.String
	}
	return account, nil
}

// GetUser returns one account row.
func (u *userRepo) GetUser(ctx context.Context, id domain.UserID) (persistence.UserAccount, error) {
	if id == "" {
		return persistence.UserAccount{}, fmt.Errorf("%w: user id is required", persistence.ErrInvalidRecord)
	}
	query := "SELECT " + userColumns + " FROM users WHERE id = ?"
	account, err := scanUser(u.r.read().QueryRowContext(ctx, query, id))
	if err != nil {
		return persistence.UserAccount{}, mapError(err)
	}
	return account, nil
}

// GetUserByUsername resolves a login name case-insensitively, matching the unique index.
func (u *userRepo) GetUserByUsername(ctx context.Context, username string) (persistence.UserAccount, error) {
	trimmed := strings.TrimSpace(username)
	if trimmed == "" {
		return persistence.UserAccount{}, fmt.Errorf("%w: username is required", persistence.ErrInvalidRecord)
	}
	query := "SELECT " + userColumns + " FROM users WHERE lower(username) = lower(?)"
	account, err := scanUser(u.r.read().QueryRowContext(ctx, query, trimmed))
	if err != nil {
		return persistence.UserAccount{}, mapError(err)
	}
	return account, nil
}

// GetUserByEmail resolves an email case-insensitively and refuses to guess on ambiguity.
func (u *userRepo) GetUserByEmail(ctx context.Context, email string) (persistence.UserAccount, error) {
	trimmed := strings.TrimSpace(email)
	if trimmed == "" {
		return persistence.UserAccount{}, fmt.Errorf("%w: email is required", persistence.ErrInvalidRecord)
	}
	rows, err := u.r.read().QueryContext(ctx,
		"SELECT "+userColumns+" FROM users WHERE email IS NOT NULL AND lower(email) = lower(?) ORDER BY id LIMIT 2", trimmed)
	if err != nil {
		return persistence.UserAccount{}, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	var matches []persistence.UserAccount
	for rows.Next() {
		account, scanErr := scanUser(rows)
		if scanErr != nil {
			return persistence.UserAccount{}, mapError(scanErr)
		}
		matches = append(matches, account)
	}
	if err := rows.Err(); err != nil {
		return persistence.UserAccount{}, mapError(err)
	}
	switch len(matches) {
	case 0:
		return persistence.UserAccount{}, persistence.ErrNotFound
	case 1:
		return matches[0], nil
	default:
		return persistence.UserAccount{}, persistence.ErrAmbiguousIdentity
	}
}

// ListUsers returns every account, ordered by username.
func (u *userRepo) ListUsers(ctx context.Context) ([]persistence.UserAccount, error) {
	query := "SELECT " + userColumns + " FROM users ORDER BY lower(username)"
	rows, err := u.r.read().QueryContext(ctx, query)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	var accounts []persistence.UserAccount
	for rows.Next() {
		var (
			id          string
			username    string
			displayName string
			email       sql.NullString
			status      string
			createdAt   string
			updatedAt   string
		)
		if err := rows.Scan(&id, &username, &displayName, &email, &status, &createdAt, &updatedAt); err != nil {
			return nil, mapError(err)
		}
		account, err := hydrateUser(id, username, displayName, email, status, createdAt, updatedAt)
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, account)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return accounts, nil
}

// UpdateUserStatus changes only the lifecycle state.
//
// A deleted account is terminal: re-enabling it would resurrect ownership references that were
// intentionally kept for audit. Issue #8 defines the recovery path; this repository refuses to
// guess one.
func (u *userRepo) UpdateUserStatus(ctx context.Context, id domain.UserID, status persistence.UserStatus) error {
	if id == "" {
		return fmt.Errorf("%w: user id is required", persistence.ErrInvalidRecord)
	}
	if !isKnownUserStatus(status) {
		return fmt.Errorf("%w: undeclared user status %q", persistence.ErrInvalidRecord, status)
	}
	now := u.r.store.clock.Now().UTC()
	return u.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		var currentStatus string
		err := tx.QueryRowContext(ctx, "SELECT status FROM users WHERE id = ?", id).Scan(&currentStatus)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: user %s", persistence.ErrNotFound, id)
			}
			return err
		}
		if persistence.UserStatus(currentStatus) == persistence.UserStatusDeleted && status != persistence.UserStatusDeleted {
			return fmt.Errorf("%w: a deleted account cannot be reactivated by this path", persistence.ErrConflict)
		}
		_, err = tx.ExecContext(ctx, "UPDATE users SET status = ?, updated_at = ? WHERE id = ?",
			string(status), formatTime(now), id)
		return err
	})
}
