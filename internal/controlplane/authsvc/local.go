package authsvc

import (
	"context"
	"errors"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// ResetPasswordLocal is the owner-recovery path used by fleetopsctl.
//
// It is deliberately not reachable through HTTP: authorization is possession of the local
// database file and the OS account that can read it. The credential is never accepted from argv,
// an environment variable or a log; the CLI reads it from a hidden terminal prompt. Every session
// is revoked immediately and the action is audited as a CLI transport event.
func (s *Service) ResetPasswordLocal(ctx context.Context, username, replacement string) (domain.User, int, error) {
	if err := domain.ValidateUsername(username); err != nil {
		return domain.User{}, 0, fieldError("username", err)
	}
	if err := domain.ValidatePassword(replacement, username); err != nil {
		return domain.User{}, 0, fieldError("new_password", err)
	}
	hash, err := s.hasher.Hash(replacement)
	if err != nil {
		return domain.User{}, 0, mapStoreError(err)
	}
	now := s.now()
	var (
		user    domain.User
		revoked int
	)
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		account, err := repos.Users().GetUserByUsername(ctx, strings.ToLower(strings.TrimSpace(username)))
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return app.NewAuthError(app.AuthCodeNotFound, "the account was not found")
			}
			return err
		}
		if err := repos.Auth().UpsertCredential(ctx, persistence.Credential{
			UserID: account.ID, Hash: hash, ChangedAt: now,
		}); err != nil {
			return err
		}
		// Recovery must also clear the factors. A lost authenticator is the common case; keeping
		// the old TOTP secret and recovery codes would lock the owner out permanently.
		if err := repos.Auth().DeleteTOTP(ctx, account.ID); err != nil {
			return err
		}
		if err := repos.Auth().DeleteRecoveryCodes(ctx, account.ID); err != nil {
			return err
		}
		loaded, err := s.loadUser(ctx, repos, account.ID)
		if err != nil {
			return err
		}
		count, err := repos.Auth().RevokeUserSessions(ctx, account.ID, "local_cli_reset", now)
		if err != nil {
			return err
		}
		if err := s.appendAudit(ctx, repos, nil, domain.AuditActionPasswordReset,
			domain.AuditOutcomeSuccess, domain.TransportCLI, "", "",
			map[string]any{
				"username":         loaded.Username,
				"revoked_sessions": count,
				"mfa_cleared":      true,
				"reason":           "local_cli_reset",
			}); err != nil {
			return err
		}
		user = loaded
		revoked = count
		return nil
	})
	if err != nil {
		return domain.User{}, 0, mapStoreError(err)
	}
	return user, revoked, nil
}
