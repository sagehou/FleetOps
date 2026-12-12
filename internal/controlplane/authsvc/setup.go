package authsvc

import (
	"context"
	"errors"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Status reports the unauthenticated-safe first-run state.
//
// It uses SetupState rather than a read transaction because the very first call must be able to
// create the instance row; a write inside a read-only transaction would fail on a fresh database.
func (s *Service) Status(ctx context.Context) (app.SetupStatus, error) {
	state, err := s.SetupState(ctx)
	if err != nil {
		return app.SetupStatus{}, err
	}
	return app.SetupStatus{
		SetupRequired: state.SetupRequired(),
		Initialized:   !state.SetupRequired(),
	}, nil
}

// Begin validates the one-time setup token and returns TOTP enrollment material.
func (s *Service) Begin(ctx context.Context, input app.SetupBeginInput) (app.SetupBeginResult, error) {
	origin, err := normalizeOrigin(input.Origin)
	if err != nil {
		return app.SetupBeginResult{}, app.NewAuthError(app.AuthCodeValidationFailed, "the request origin is not valid")
	}
	keys := []string{"setup:" + strings.TrimSpace(input.SourceIP)}
	if allowed, wait := s.allowRate(keys...); !allowed {
		return app.SetupBeginResult{}, &app.AuthError{
			Code: app.AuthCodeRateLimited, Status: 429,
			Detail: "too many setup attempts", RetryAfter: wait,
		}
	}
	if strings.TrimSpace(input.SetupToken) == "" {
		return app.SetupBeginResult{}, app.NewAuthError(app.AuthCodeUnauthenticated, "the setup token is invalid")
	}
	if err := domain.ValidateUsername(input.Username); err != nil {
		return app.SetupBeginResult{}, fieldError("username", err)
	}
	if err := domain.ValidateEmail(input.Email); err != nil {
		return app.SetupBeginResult{}, fieldError("email", err)
	}
	if strings.TrimSpace(input.DisplayName) == "" {
		input.DisplayName = input.Username
	}
	if len(input.DisplayName) > 128 {
		return app.SetupBeginResult{}, fieldError("display_name", errors.New("display name is too long"))
	}
	if err := domain.ValidatePassword(input.Password, input.Username); err != nil {
		return app.SetupBeginResult{}, fieldError("password", err)
	}

	now := s.now()
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return app.SetupBeginResult{}, mapStoreError(err)
	}
	challengeToken, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		return app.SetupBeginResult{}, mapStoreError(err)
	}
	passwordHash, err := s.hasher.Hash(input.Password)
	if err != nil {
		return app.SetupBeginResult{}, mapStoreError(err)
	}

	var result app.SetupBeginResult
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		state, err := s.instance(ctx, repos)
		if err != nil {
			return err
		}
		if !state.SetupRequired() {
			return app.NewAuthError(app.AuthCodeSetupClosed, "setup is already complete")
		}
		if !auth.Equal(state.SetupTokenHash, auth.Digest(input.SetupToken)) {
			return app.NewAuthError(app.AuthCodeUnauthenticated, "the setup token is invalid")
		}
		challenge := persistence.SetupChallenge{
			ID:           newID(),
			TokenHash:    auth.Digest(challengeToken),
			Username:     input.Username,
			DisplayName:  input.DisplayName,
			Email:        input.Email,
			PasswordHash: passwordHash,
			TOTPSecret:   secret,
			CreatedAt:    now,
			ExpiresAt:    now.Add(s.cfg.SetupChallengeTTL),
			BoundOrigin:  origin,
		}
		if err := repos.Auth().InsertSetupChallenge(ctx, challenge); err != nil {
			return err
		}
		if err := s.appendAudit(ctx, repos, nil, "auth.setup.started", domain.AuditOutcomeSuccess,
			domain.TransportWeb, input.SourceIP, input.UserAgent, map[string]any{
				"username": input.Username,
			}); err != nil {
			return err
		}
		result = app.SetupBeginResult{
			SetupID:    challengeToken,
			TOTPSecret: secret,
			OTPAuthURI: auth.OTPAuthURI(s.cfg.Issuer, input.Username, secret),
			ExpiresAt:  challenge.ExpiresAt,
		}
		return nil
	})
	if err != nil {
		s.failRate(keys...)
		return app.SetupBeginResult{}, mapStoreError(err)
	}
	s.succeedRate(keys...)
	return result, nil
}

// Complete atomically creates the first owner and closes setup mode.
func (s *Service) Complete(ctx context.Context, input app.SetupCompleteInput) (app.SetupCompleteResult, error) {
	origin, err := normalizeOrigin(input.Origin)
	if err != nil {
		return app.SetupCompleteResult{}, app.NewAuthError(app.AuthCodeValidationFailed, "the request origin is not valid")
	}
	keys := []string{"setup-complete:" + strings.TrimSpace(input.SourceIP)}
	if allowed, wait := s.allowRate(keys...); !allowed {
		return app.SetupCompleteResult{}, &app.AuthError{
			Code: app.AuthCodeRateLimited, Status: 429,
			Detail: "too many setup attempts", RetryAfter: wait,
		}
	}
	if input.SetupID == "" || input.Binding == "" || !auth.Equal(input.SetupID, input.Binding) {
		return app.SetupCompleteResult{}, app.NewAuthError(app.AuthCodeUnauthenticated, "the setup session is invalid")
	}
	code := strings.TrimSpace(input.Code)
	if len(code) != 6 {
		return app.SetupCompleteResult{}, fieldError("totp_code", errors.New("the code must be six digits"))
	}

	now := s.now()
	recoveryCodes, recoveryDigests, err := auth.NewRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		return app.SetupCompleteResult{}, mapStoreError(err)
	}

	var result app.SetupCompleteResult
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		state, err := s.instance(ctx, repos)
		if err != nil {
			return err
		}
		if !state.SetupRequired() {
			return app.NewAuthError(app.AuthCodeSetupClosed, "setup is already complete")
		}
		challenge, err := repos.Auth().GetSetupChallengeByHash(ctx, auth.Digest(input.SetupID))
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return app.NewAuthError(app.AuthCodeUnauthenticated, "the setup session is invalid")
			}
			return err
		}
		if challenge.ConsumedAt != nil || now.After(challenge.ExpiresAt) ||
			challenge.Attempts >= s.cfg.MFAChallengeMaxAttempts || !auth.Equal(challenge.BoundOrigin, origin) {
			return app.NewAuthError(app.AuthCodeUnauthenticated, "the setup session is invalid")
		}
		step, ok := auth.VerifyTOTP(challenge.TOTPSecret, code, now)
		if !ok {
			if incrementErr := repos.Auth().IncrementSetupAttempts(ctx, challenge.ID); incrementErr != nil {
				return incrementErr
			}
			if auditErr := s.appendAudit(ctx, repos, nil, "auth.setup.failed", domain.AuditOutcomeFailure,
				domain.TransportWeb, input.SourceIP, input.UserAgent, map[string]any{
					"reason": "invalid_totp",
				}); auditErr != nil {
				return auditErr
			}
			return app.NewAuthError(app.AuthCodeMFAInvalid, "the code is not valid")
		}

		userID := newID()
		account := persistence.UserAccount{
			ID:          userID,
			Username:    challenge.Username,
			DisplayName: challenge.DisplayName,
			Email:       domain.CanonicalEmail(challenge.Email),
			Status:      persistence.UserStatusActive,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := repos.Auth().CreateAccount(ctx, persistence.AccountRecord{
			User:       account,
			Credential: persistence.Credential{UserID: userID, Hash: challenge.PasswordHash, ChangedAt: now},
			Role:       domain.RoleOwner,
			Scopes:     []domain.ResourceScope{domain.InstanceScope()},
		}); err != nil {
			return err
		}
		if err := repos.Auth().UpsertTOTP(ctx, persistence.TOTPFactor{
			UserID:       userID,
			Secret:       challenge.TOTPSecret,
			ConfirmedAt:  &now,
			LastUsedStep: step,
			CreatedAt:    now,
		}); err != nil {
			return err
		}
		codes := make([]persistence.RecoveryCode, 0, len(recoveryDigests))
		for _, digest := range recoveryDigests {
			codes = append(codes, persistence.RecoveryCode{
				ID:        newID(),
				UserID:    userID,
				CodeHash:  digest,
				CreatedAt: now,
			})
		}
		if err := repos.Auth().ReplaceRecoveryCodes(ctx, userID, codes); err != nil {
			return err
		}
		if err := repos.Auth().MarkSetupComplete(ctx, now); err != nil {
			if errors.Is(err, persistence.ErrConflict) {
				return app.NewAuthError(app.AuthCodeSetupClosed, "setup is already complete")
			}
			return err
		}
		if err := repos.Auth().DeleteSetupChallenge(ctx, challenge.ID); err != nil {
			return err
		}
		user, err := s.loadUser(ctx, repos, userID)
		if err != nil {
			return err
		}
		if err := s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionSetupCompleted,
			domain.AuditOutcomeSuccess, domain.TransportWeb, input.SourceIP, input.UserAgent,
			map[string]any{"username": user.Username}); err != nil {
			return err
		}
		result = app.SetupCompleteResult{
			User:                   user,
			RecoveryCodes:          recoveryCodes,
			RecoveryCodesRemaining: len(recoveryCodes),
		}
		return nil
	})
	if err != nil {
		s.failRate(keys...)
		return app.SetupCompleteResult{}, mapStoreError(err)
	}
	s.succeedRate(keys...)
	return result, nil
}

func fieldError(field string, err error) *app.AuthError {
	return &app.AuthError{
		Code:   app.AuthCodeValidationFailed,
		Status: 422,
		Field:  field,
		Detail: err.Error(),
	}
}
