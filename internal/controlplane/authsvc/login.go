package authsvc

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func mfaInvalid() *app.AuthError {
	return &app.AuthError{
		Code:   app.AuthCodeMFAInvalid,
		Status: 401,
		Detail: "the second factor is not valid",
	}
}

func unauthenticated() *app.AuthError {
	return app.NewAuthError(app.AuthCodeUnauthenticated, "the credentials are not valid")
}

// Authenticate resolves a session cookie and enforces revocation, expiry, instance binding and
// origin binding. Every request goes through this method; there is no authorization cache.
func (s *Service) Authenticate(ctx context.Context, token, origin string) (app.AuthContext, error) {
	if token == "" {
		return app.AuthContext{}, app.SessionExpired("the session is not present")
	}
	normalizedOrigin, err := normalizeOrigin(origin)
	if err != nil {
		return app.AuthContext{}, app.SessionExpired("the session is not valid for this origin")
	}
	now := s.now()
	var (
		actx    app.AuthContext
		session persistence.SessionRecord
	)
	err = s.store.ReadTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		session, err = repos.Auth().GetSessionByHash(ctx, auth.Digest(token))
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return app.SessionExpired("the session is not valid")
			}
			return err
		}
		if !session.Domain().Active(now) {
			return app.SessionExpired("the session has expired")
		}
		state, err := s.instance(ctx, repos)
		if err != nil {
			return err
		}
		if session.InstanceID != state.InstanceID {
			return app.SessionExpired("the session does not belong to this instance")
		}
		if !auth.Equal(session.BoundOrigin, normalizedOrigin) {
			return app.SessionExpired("the session is bound to a different origin")
		}
		user, err := s.loadUser(ctx, repos, session.UserID)
		if err != nil {
			return err
		}
		if !user.IsActive() {
			return app.SessionExpired("the account is not active")
		}
		effectiveScopes, scopeErr := resolveEffectiveScopes(ctx, repos, user.Scopes)
		if scopeErr != nil {
			return scopeErr
		}
		actx = app.AuthContext{
			User:            user,
			Session:         session.Domain(),
			EffectiveScopes: effectiveScopes,
			CSRFSecret:      session.CSRFSecret,
		}
		return nil
	})
	if err != nil {
		return app.AuthContext{}, mapStoreError(err)
	}

	// Slide the idle window, but at most once every 30 seconds: a read-heavy client must not turn
	// every request into a write. The absolute expiry is never extended.
	if now.Sub(session.LastSeenAt) > 30*time.Second {
		idle, _ := s.cfg.SessionPolicy.Lifetimes(actx.User.Role)
		nextIdle := now.Add(idle)
		if nextIdle.After(session.AbsoluteExpiresAt) {
			nextIdle = session.AbsoluteExpiresAt
		}
		if touchErr := s.store.Auth().TouchSession(ctx, session.ID, now, nextIdle); touchErr == nil {
			session.LastSeenAt = now
			session.IdleExpiresAt = nextIdle
			actx.Session = session.Domain()
		} else {
			s.logger.Warn("session touch failed")
		}
	}
	return actx, nil
}

// CSRFToken derives the per-session token.
func (s *Service) CSRFToken(_ context.Context, actx app.AuthContext) string {
	return auth.CSRFToken(actx.CSRFSecret, actx.Session.ID)
}

// CheckCSRF compares the presented token in constant time.
func (s *Service) CheckCSRF(_ context.Context, actx app.AuthContext, submitted string) error {
	if !auth.VerifyCSRF(actx.CSRFSecret, actx.Session.ID, submitted) {
		return &app.AuthError{
			Code:   app.AuthCodePermissionDenied,
			Status: 403,
			Detail: "the CSRF token is invalid",
		}
	}
	return nil
}

// Login verifies the password and returns the mandatory second-factor challenge.
//
// Password verification is deliberately outside any write transaction: Argon2id is CPU- and
// memory-intensive, and holding SQLite's single writer for its duration would serialise every
// other write. The expensive work happens after the read transaction closes; the short write
// transaction only re-checks the account, stores a rehash and creates the challenge.
func (s *Service) Login(ctx context.Context, input app.LoginInput) (app.LoginResult, error) {
	origin, err := normalizeOrigin(input.Origin)
	if err != nil {
		return app.LoginResult{}, app.NewAuthError(app.AuthCodeValidationFailed, "the request origin is not valid")
	}
	username := domain.CanonicalUsername(input.Username)
	email := domain.CanonicalEmail(input.Email)
	if username != "" && email != "" {
		return app.LoginResult{}, fieldError("identity", errors.New("provide exactly one of username or email"))
	}
	if username == "" && email == "" {
		return app.LoginResult{}, fieldError("identity", errors.New("username or email is required"))
	}
	identity := username
	if email != "" {
		identity = email
	}
	accountKey, addressKey := rateKeys(identity, input.SourceIP)
	if allowed, wait := s.allowRate(accountKey, addressKey); !allowed {
		return app.LoginResult{}, &app.AuthError{
			Code: app.AuthCodeRateLimited, Status: 429,
			Detail: "too many failed attempts", RetryAfter: wait,
		}
	}
	if input.Password == "" {
		s.failRate(accountKey, addressKey)
		return app.LoginResult{}, unauthenticated()
	}

	var (
		account    persistence.UserAccount
		credential persistence.Credential
		user       domain.User
	)
	readErr := s.store.ReadTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		var err error
		if email != "" {
			account, err = repos.Users().GetUserByEmail(ctx, email)
		} else {
			account, err = repos.Users().GetUserByUsername(ctx, username)
		}
		if err != nil {
			return err
		}
		credential, err = repos.Auth().GetCredential(ctx, account.ID)
		if err != nil {
			return err
		}
		user, err = s.loadUser(ctx, repos, account.ID)
		return err
	})
	if readErr != nil {
		if errors.Is(readErr, persistence.ErrNotFound) || errors.Is(readErr, persistence.ErrAmbiguousIdentity) {
			reason := "unknown_identity"
			if errors.Is(readErr, persistence.ErrAmbiguousIdentity) {
				reason = "ambiguous_email"
			}
			s.dummyVerify(input.Password)
			if err := s.auditLoginFailure(ctx, input, reason); err != nil {
				return app.LoginResult{}, mapStoreError(err)
			}
			s.failRate(accountKey, addressKey)
			return app.LoginResult{}, unauthenticated()
		}
		return app.LoginResult{}, mapStoreError(readErr)
	}

	matches, needsRehash, verifyErr := s.hasher.Verify(credential.Hash, input.Password)
	if verifyErr != nil {
		return app.LoginResult{}, mapStoreError(verifyErr)
	}
	if !matches || !user.IsActive() {
		reason := "invalid_credential"
		if !user.IsActive() {
			reason = "inactive_account"
		}
		if err := s.auditLoginFailure(ctx, input, reason); err != nil {
			return app.LoginResult{}, mapStoreError(err)
		}
		s.failRate(accountKey, addressKey)
		return app.LoginResult{}, unauthenticated()
	}

	rehashed := ""
	if needsRehash {
		rehashed, err = s.hasher.Hash(input.Password)
		if err != nil {
			return app.LoginResult{}, mapStoreError(err)
		}
	}

	now := s.now()
	var result app.LoginResult
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		current, err := s.loadUser(ctx, repos, user.ID)
		if err != nil {
			return err
		}
		if !current.IsActive() {
			return unauthenticated()
		}
		if rehashed != "" {
			if err := repos.Auth().UpsertCredential(ctx, persistence.Credential{
				UserID: current.ID, Hash: rehashed, ChangedAt: now,
			}); err != nil {
				return err
			}
		}
		factor, factorErr := repos.Auth().GetTOTP(ctx, current.ID)
		if factorErr != nil && !errors.Is(factorErr, persistence.ErrNotFound) {
			return factorErr
		}
		if factorErr == nil && factor.ConfirmedAt != nil {
			challengeToken, challenge, err := s.createMFAChallenge(ctx, repos, current.ID, "",
				domain.MFAPurposeLogin, "", origin, now)
			if err != nil {
				return err
			}
			methods := []domain.MFAMethod{domain.MFAMethodTOTP}
			remaining, countErr := repos.Auth().CountUnusedRecoveryCodes(ctx, current.ID)
			if countErr != nil {
				return countErr
			}
			if remaining > 0 {
				methods = append(methods, domain.MFAMethodRecoveryCode)
			}
			result = app.LoginResult{
				ChallengeID: challengeToken,
				NextStep:    app.MFANextStepVerify,
				Methods:     methods,
				ExpiresAt:   challenge.ExpiresAt,
			}
		} else {
			secret, secretErr := auth.NewTOTPSecret()
			if secretErr != nil {
				return secretErr
			}
			challengeToken, challenge, err := s.createMFAChallenge(ctx, repos, current.ID, "",
				domain.MFAPurposeEnroll, secret, origin, now)
			if err != nil {
				return err
			}
			result = app.LoginResult{
				ChallengeID: challengeToken,
				NextStep:    app.MFANextStepEnroll,
				Methods:     []domain.MFAMethod{domain.MFAMethodTOTP},
				TOTPSecret:  secret,
				OTPAuthURI:  auth.OTPAuthURI(s.cfg.Issuer, current.Username, secret),
				ExpiresAt:   challenge.ExpiresAt,
			}
		}
		return s.appendAudit(ctx, repos, &app.AuthContext{User: current},
			domain.AuditActionMfaChallengeCreated, domain.AuditOutcomeSuccess,
			domain.TransportWeb, input.SourceIP, input.UserAgent,
			map[string]any{"next_step": string(result.NextStep)})
	})
	if err != nil {
		return app.LoginResult{}, mapStoreError(err)
	}
	s.succeedRate(accountKey, addressKey)
	return result, nil
}

// auditLoginFailure records a rejected credential attempt without revealing why to the caller.
func (s *Service) auditLoginFailure(ctx context.Context, input app.LoginInput, reason string) error {
	detail := map[string]any{"reason": reason}
	if username := domain.CanonicalUsername(input.Username); username != "" {
		detail["username"] = username
	}
	if email := domain.CanonicalEmail(input.Email); email != "" {
		detail["email_digest"] = auth.Digest(email)
	}
	return s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return s.appendAudit(ctx, repos, nil, domain.AuditActionLoginFailed,
			domain.AuditOutcomeFailure, domain.TransportWeb, input.SourceIP, input.UserAgent, detail)
	})
}

// createMFAChallenge stores a single-use challenge and returns its plaintext token.
func (s *Service) createMFAChallenge(
	ctx context.Context,
	repos persistence.Repositories,
	userID, oidcIdentityID string,
	purpose domain.MFAChallengePurpose,
	pendingSecret, origin string,
	now time.Time,
) (string, persistence.MFAChallenge, error) {
	token, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		return "", persistence.MFAChallenge{}, err
	}
	challenge := persistence.MFAChallenge{
		OIDCIdentityID:    oidcIdentityID,
		ID:                newID(),
		TokenHash:         auth.Digest(token),
		UserID:            userID,
		Purpose:           purpose,
		PendingTOTPSecret: pendingSecret,
		CreatedAt:         now,
		ExpiresAt:         now.Add(s.cfg.MFAChallengeTTL),
		BoundOrigin:       origin,
	}
	if err := repos.Auth().InsertMFAChallenge(ctx, challenge); err != nil {
		return "", persistence.MFAChallenge{}, err
	}
	return token, challenge, nil
}

// Legacy challenges have an empty validity interval after the upgrade.
func challengeCurrent(challenge persistence.MFAChallenge, now time.Time) bool {
	return !now.Before(challenge.CreatedAt) && now.Before(challenge.ExpiresAt)
}

// VerifyMFA completes a login challenge and creates the session.
func (s *Service) VerifyMFA(ctx context.Context, input app.VerifyMFAInput) (app.SessionResult, error) {
	origin, err := normalizeOrigin(input.Origin)
	if err != nil {
		return app.SessionResult{}, app.NewAuthError(app.AuthCodeValidationFailed, "the request origin is not valid")
	}
	keys := []string{"mfa:" + input.ChallengeID, "address:" + strings.TrimSpace(input.SourceIP)}
	if allowed, wait := s.allowRate(keys...); !allowed {
		return app.SessionResult{}, &app.AuthError{
			Code: app.AuthCodeRateLimited, Status: 429,
			Detail: "too many failed attempts", RetryAfter: wait,
		}
	}
	if input.ChallengeID == "" || input.Binding == "" || !auth.Equal(input.ChallengeID, input.Binding) {
		return app.SessionResult{}, app.NewAuthError(app.AuthCodeUnauthenticated, "the challenge is not valid")
	}
	var (
		result     app.SessionResult
		failureErr error
	)
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		now := s.now()
		challenge, err := repos.Auth().GetMFAChallengeByHash(ctx, auth.Digest(input.ChallengeID))
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				failureErr = mfaInvalid()
				return nil
			}
			return err
		}
		if challenge.Purpose != domain.MFAPurposeLogin || challenge.ConsumedAt != nil ||
			challenge.Attempts >= s.cfg.MFAChallengeMaxAttempts || !challengeCurrent(challenge, now) ||
			!auth.Equal(challenge.BoundOrigin, origin) {
			failureErr = mfaInvalid()
			return nil
		}
		user, err := s.loadUser(ctx, repos, challenge.UserID)
		if err != nil {
			return err
		}
		if !user.IsActive() {
			failureErr = mfaInvalid()
			return nil
		}

		switch input.Method {
		case domain.MFAMethodTOTP:
			factor, err := repos.Auth().GetTOTP(ctx, challenge.UserID)
			if err != nil || factor.ConfirmedAt == nil {
				failureErr = mfaInvalid()
				//nolint:nilerr // the failed attempt and its audit must commit before the caller returns failureErr.
				return nil
			}
			step, ok := auth.VerifyTOTP(factor.Secret, input.Code, now)
			if !ok {
				if err := repos.Auth().IncrementMFAAttempts(ctx, challenge.ID); err != nil {
					return err
				}
				if err := s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionMfaFailed,
					domain.AuditOutcomeFailure, domain.TransportWeb, input.SourceIP, input.UserAgent,
					map[string]any{"method": "totp"}); err != nil {
					return err
				}
				failureErr = mfaInvalid()
				return nil
			}
			advanced, err := repos.Auth().AdvanceTOTPStep(ctx, challenge.UserID, step)
			if err != nil {
				return err
			}
			if !advanced {
				failureErr = mfaInvalid()
				return nil
			}
		case domain.MFAMethodRecoveryCode:
			consumed, err := repos.Auth().ConsumeRecoveryCode(ctx, challenge.UserID,
				auth.DigestRecoveryCode(input.Code), now)
			if err != nil {
				return err
			}
			if !consumed {
				if err := repos.Auth().IncrementMFAAttempts(ctx, challenge.ID); err != nil {
					return err
				}
				if err := s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionMfaFailed,
					domain.AuditOutcomeFailure, domain.TransportWeb, input.SourceIP, input.UserAgent,
					map[string]any{"method": "recovery_code"}); err != nil {
					return err
				}
				failureErr = mfaInvalid()
				return nil
			}
		default:
			return app.NewAuthError(app.AuthCodeValidationFailed, "the MFA method is not supported")
		}

		if err := repos.Auth().ConsumeMFAChallenge(ctx, challenge.ID, now); err != nil {
			if errors.Is(err, persistence.ErrConflict) {
				failureErr = mfaInvalid()
				return nil
			}
			return err
		}
		session, sessionToken, csrf, err := s.issueSession(ctx, repos, user, origin,
			input.SourceIP, input.UserAgent, input.Method, now, now)
		if err != nil {
			return err
		}
		if err := repos.Auth().TouchLastLogin(ctx, user.ID, now); err != nil {
			return err
		}
		if err := s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionLoginSucceeded,
			domain.AuditOutcomeSuccess, domain.TransportWeb, input.SourceIP, input.UserAgent,
			map[string]any{"method": string(input.Method)}); err != nil {
			return err
		}
		result = sessionResult(user, session, csrf, sessionToken)
		return nil
	})
	if err != nil {
		return app.SessionResult{}, mapStoreError(err)
	}
	if failureErr != nil {
		s.failRate(keys...)
		return app.SessionResult{}, failureErr
	}
	s.succeedRate(keys...)
	return result, nil
}

// CompleteEnrollment confirms the first TOTP factor and starts the session.
func (s *Service) CompleteEnrollment(ctx context.Context, input app.CompleteEnrollmentInput) (app.SessionResult, error) {
	origin, err := normalizeOrigin(input.Origin)
	if err != nil {
		return app.SessionResult{}, app.NewAuthError(app.AuthCodeValidationFailed, "the request origin is not valid")
	}
	keys := []string{"mfa:" + input.ChallengeID, "address:" + strings.TrimSpace(input.SourceIP)}
	if allowed, wait := s.allowRate(keys...); !allowed {
		return app.SessionResult{}, &app.AuthError{
			Code: app.AuthCodeRateLimited, Status: 429,
			Detail: "too many failed attempts", RetryAfter: wait,
		}
	}
	if input.ChallengeID == "" || input.Binding == "" || !auth.Equal(input.ChallengeID, input.Binding) {
		return app.SessionResult{}, app.NewAuthError(app.AuthCodeUnauthenticated, "the challenge is not valid")
	}
	recoveryCodes, recoveryDigests, err := auth.NewRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		return app.SessionResult{}, mapStoreError(err)
	}
	var (
		result     app.SessionResult
		failureErr error
	)
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		now := s.now()
		challenge, err := repos.Auth().GetMFAChallengeByHash(ctx, auth.Digest(input.ChallengeID))
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				failureErr = mfaInvalid()
				return nil
			}
			return err
		}
		if challenge.Purpose != domain.MFAPurposeEnroll || challenge.ConsumedAt != nil ||
			challenge.Attempts >= s.cfg.MFAChallengeMaxAttempts || !challengeCurrent(challenge, now) ||
			!auth.Equal(challenge.BoundOrigin, origin) {
			failureErr = mfaInvalid()
			return nil
		}
		user, err := s.loadUser(ctx, repos, challenge.UserID)
		if err != nil {
			return err
		}
		// A different first-login challenge may have enrolled the account
		// already. Replacing a factor requires the authenticated flow.
		if !user.IsActive() || user.MFAEnrolled {
			failureErr = mfaInvalid()
			return nil
		}
		if _, ok := auth.VerifyTOTP(challenge.PendingTOTPSecret, input.Code, now); !ok {
			if err := repos.Auth().IncrementMFAAttempts(ctx, challenge.ID); err != nil {
				return err
			}
			if err := s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionMfaFailed,
				domain.AuditOutcomeFailure, domain.TransportWeb, input.SourceIP, input.UserAgent,
				map[string]any{"method": "totp", "stage": "enrollment"}); err != nil {
				return err
			}
			failureErr = mfaInvalid()
			return nil
		}
		if err := repos.Auth().ConsumeMFAChallenge(ctx, challenge.ID, now); err != nil {
			if errors.Is(err, persistence.ErrConflict) {
				failureErr = mfaInvalid()
				return nil
			}
			return err
		}
		if err := repos.Auth().UpsertTOTP(ctx, persistence.TOTPFactor{
			UserID: challenge.UserID, Secret: challenge.PendingTOTPSecret,
			ConfirmedAt: &now, CreatedAt: now,
		}); err != nil {
			return err
		}
		codes := make([]persistence.RecoveryCode, 0, len(recoveryDigests))
		for _, digest := range recoveryDigests {
			codes = append(codes, persistence.RecoveryCode{
				ID: newID(), UserID: challenge.UserID, CodeHash: digest, CreatedAt: now,
			})
		}
		if err := repos.Auth().ReplaceRecoveryCodes(ctx, challenge.UserID, codes); err != nil {
			return err
		}
		user.MFAEnrolled = true
		session, sessionToken, csrf, err := s.issueSession(ctx, repos, user, origin,
			input.SourceIP, input.UserAgent, domain.MFAMethodTOTP, now, now)
		if err != nil {
			return err
		}
		if err := repos.Auth().TouchLastLogin(ctx, user.ID, now); err != nil {
			return err
		}
		if err := s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionMfaEnrolled,
			domain.AuditOutcomeSuccess, domain.TransportWeb, input.SourceIP, input.UserAgent, nil); err != nil {
			return err
		}
		if err := s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionLoginSucceeded,
			domain.AuditOutcomeSuccess, domain.TransportWeb, input.SourceIP, input.UserAgent,
			map[string]any{"method": "totp", "first_enrollment": true}); err != nil {
			return err
		}
		result = sessionResult(user, session, csrf, sessionToken)
		result.RecoveryCodes = recoveryCodes
		result.RecoveryRemaining = len(recoveryCodes)
		return nil
	})
	if err != nil {
		return app.SessionResult{}, mapStoreError(err)
	}
	if failureErr != nil {
		s.failRate(keys...)
		return app.SessionResult{}, failureErr
	}
	s.succeedRate(keys...)
	return result, nil
}

// CurrentSession returns the current user and session without touching storage again.
func (s *Service) CurrentSession(_ context.Context, actx app.AuthContext) (app.SessionResult, error) {
	return sessionResult(actx.User, persistence.SessionRecord{
		ID:                actx.Session.ID,
		UserID:            actx.Session.UserID,
		CreatedAt:         actx.Session.CreatedAt,
		LastSeenAt:        actx.Session.LastSeenAt,
		MFAAt:             actx.Session.MFAAt,
		MFAMethod:         actx.Session.MFAMethod,
		IdleExpiresAt:     actx.Session.IdleExpiresAt,
		AbsoluteExpiresAt: actx.Session.AbsoluteExpiresAt,
		RevokedAt:         actx.Session.RevokedAt,
		RevokeReason:      actx.Session.RevokeReason,
		BoundOrigin:       actx.Session.BoundOrigin,
		InstanceID:        actx.Session.InstanceID,
		UserAgent:         actx.Session.UserAgent,
	}, auth.CSRFToken(actx.CSRFSecret, actx.Session.ID), ""), nil
}

// Logout revokes the current session.
func (s *Service) Logout(ctx context.Context, actx app.AuthContext) error {
	now := s.now()
	return mapStoreError(s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Auth().RevokeSession(ctx, actx.Session.ID, "logout", now); err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionLogout, domain.AuditOutcomeSuccess,
			domain.TransportWeb, "", actx.Session.UserAgent, nil)
	}))
}

// ChangePassword verifies the current credential, rotates the session and revokes every other one.
//
// As with Login, the current-credential check and the new hash run outside the write transaction;
// the transaction only re-checks the account and commits the credential, revocation and session.
func (s *Service) ChangePassword(ctx context.Context, actx app.AuthContext, current, replacement string) (app.SessionResult, error) {
	accountKey, addressKey := rateKeys(actx.User.Username, "")
	if allowed, wait := s.allowRate(accountKey, addressKey); !allowed {
		return app.SessionResult{}, &app.AuthError{
			Code: app.AuthCodeRateLimited, Status: 429,
			Detail: "too many failed attempts", RetryAfter: wait,
		}
	}
	if err := domain.ValidatePassword(replacement, actx.User.Username); err != nil {
		return app.SessionResult{}, fieldError("new_password", err)
	}
	var credential persistence.Credential
	readErr := s.store.ReadTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		var err error
		credential, err = repos.Auth().GetCredential(ctx, actx.User.ID)
		return err
	})
	if readErr != nil {
		return app.SessionResult{}, mapStoreError(readErr)
	}
	matches, _, verifyErr := s.hasher.Verify(credential.Hash, current)
	if verifyErr != nil {
		return app.SessionResult{}, mapStoreError(verifyErr)
	}
	if !matches {
		if err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
			return s.appendAudit(ctx, repos, &actx, domain.AuditActionPasswordChanged,
				domain.AuditOutcomeFailure, domain.TransportWeb, "", actx.Session.UserAgent,
				map[string]any{"reason": "current_credential_invalid"})
		}); err != nil {
			return app.SessionResult{}, mapStoreError(err)
		}
		s.failRate(accountKey, addressKey)
		return app.SessionResult{}, app.NewAuthError(app.AuthCodeUnauthenticated, "the current credential is not valid")
	}
	replacementHash, err := s.hasher.Hash(replacement)
	if err != nil {
		return app.SessionResult{}, mapStoreError(err)
	}

	var result app.SessionResult
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		now := s.now()
		user, err := s.loadUser(ctx, repos, actx.User.ID)
		if err != nil {
			return err
		}
		if !user.IsActive() {
			return unauthenticated()
		}
		// The session or credential may have changed during password verification.
		// Only the original, still-active session can supply evidence for its replacement.
		previous, err := repos.Auth().GetSessionByID(ctx, actx.Session.ID)
		if errors.Is(err, persistence.ErrNotFound) {
			return unauthenticated()
		}
		if err != nil {
			return err
		}
		if previous.UserID != user.ID || actx.Session.UserID != user.ID || !previous.Domain().Active(now) ||
			previous.InstanceID != actx.Session.InstanceID || previous.BoundOrigin != actx.Session.BoundOrigin {
			return unauthenticated()
		}
		latest, err := repos.Auth().GetCredential(ctx, user.ID)
		if err != nil {
			return err
		}
		if !auth.Equal(latest.Hash, credential.Hash) {
			return unauthenticated()
		}
		if err := repos.Auth().UpsertCredential(ctx, persistence.Credential{
			UserID: user.ID, Hash: replacementHash, ChangedAt: now,
		}); err != nil {
			return err
		}
		if _, err := repos.Auth().RevokeUserSessions(ctx, user.ID, "credential_changed", now); err != nil {
			return err
		}
		session, token, csrf, err := s.issueSession(ctx, repos, user, previous.BoundOrigin,
			"", previous.UserAgent, previous.MFAMethod, previous.MFAAt, now)
		if err != nil {
			return err
		}
		if err := s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionPasswordChanged,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent, nil); err != nil {
			return err
		}
		result = sessionResult(user, session, csrf, token)
		return nil
	})
	if err != nil {
		return app.SessionResult{}, mapStoreError(err)
	}
	s.succeedRate(accountKey, addressKey)
	return result, nil
}

// ListSessions returns the caller's active sessions.
func (s *Service) ListSessions(ctx context.Context, actx app.AuthContext) ([]app.SessionView, error) {
	records, err := s.store.Auth().ListSessions(ctx, actx.User.ID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	now := s.now()
	views := make([]app.SessionView, 0, len(records))
	for _, record := range records {
		session := record.Domain()
		if !session.Active(now) {
			continue
		}
		views = append(views, app.SessionView{Session: session, Current: record.ID == actx.Session.ID})
	}
	return views, nil
}

// RevokeSession revokes one of the caller's sessions immediately.
func (s *Service) RevokeSession(ctx context.Context, actx app.AuthContext, sessionID string) error {
	now := s.now()
	return mapStoreError(s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		record, err := repos.Auth().GetSessionByID(ctx, sessionID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return app.NewAuthError(app.AuthCodeNotFound, "the session was not found")
			}
			return err
		}
		if record.UserID != actx.User.ID {
			return app.NewAuthError(app.AuthCodeNotFound, "the session was not found")
		}
		if err := repos.Auth().RevokeSession(ctx, sessionID, "revoked_by_owner", now); err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionSessionRevoked,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{"session_id": sessionID})
	}))
}

// BeginTOTPEnrollment starts replacing the account's TOTP factor.
func (s *Service) BeginTOTPEnrollment(ctx context.Context, actx app.AuthContext) (app.TOTPEnrollment, error) {
	if err := app.RequireFreshMFA(actx, s.now()); err != nil {
		return app.TOTPEnrollment{}, err
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return app.TOTPEnrollment{}, mapStoreError(err)
	}
	now := s.now()
	var result app.TOTPEnrollment
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		token, challenge, err := s.createMFAChallenge(ctx, repos, actx.User.ID, "",
			domain.MFAPurposeEnroll, secret, actx.Session.BoundOrigin, now)
		if err != nil {
			return err
		}
		result = app.TOTPEnrollment{
			EnrollmentID: token,
			Secret:       secret,
			OTPAuthURI:   auth.OTPAuthURI(s.cfg.Issuer, actx.User.Username, secret),
			ExpiresAt:    challenge.ExpiresAt,
		}
		return nil
	})
	if err != nil {
		return app.TOTPEnrollment{}, mapStoreError(err)
	}
	return result, nil
}

// ConfirmTOTP activates a pending TOTP secret.
func (s *Service) ConfirmTOTP(ctx context.Context, actx app.AuthContext, enrollmentID, code string) error {
	if enrollmentID == "" {
		return app.NewAuthError(app.AuthCodeValidationFailed, "the enrollment is required")
	}
	var failureErr error
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		now := s.now()
		challenge, err := repos.Auth().GetMFAChallengeByHash(ctx, auth.Digest(enrollmentID))
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return app.NewAuthError(app.AuthCodeNotFound, "the enrollment was not found")
			}
			return err
		}
		if challenge.UserID != actx.User.ID || challenge.Purpose != domain.MFAPurposeEnroll ||
			challenge.ConsumedAt != nil || !challengeCurrent(challenge, now) ||
			challenge.Attempts >= s.cfg.MFAChallengeMaxAttempts ||
			!auth.Equal(challenge.BoundOrigin, actx.Session.BoundOrigin) {
			failureErr = mfaInvalid()
			return nil
		}
		if _, ok := auth.VerifyTOTP(challenge.PendingTOTPSecret, code, now); !ok {
			if err := repos.Auth().IncrementMFAAttempts(ctx, challenge.ID); err != nil {
				return err
			}
			failureErr = mfaInvalid()
			return nil
		}
		if err := repos.Auth().ConsumeMFAChallenge(ctx, challenge.ID, now); err != nil {
			if errors.Is(err, persistence.ErrConflict) {
				failureErr = mfaInvalid()
				return nil
			}
			return err
		}
		if err := repos.Auth().UpsertTOTP(ctx, persistence.TOTPFactor{
			UserID: actx.User.ID, Secret: challenge.PendingTOTPSecret,
			ConfirmedAt: &now, CreatedAt: now,
		}); err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionMfaEnrolled,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent, nil)
	})
	if err != nil {
		return mapStoreError(err)
	}
	if failureErr != nil {
		return failureErr
	}
	return nil
}

// RegenerateRecoveryCodes replaces every recovery code.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, actx app.AuthContext) (app.RecoveryCodesResult, error) {
	if err := app.RequireFreshMFA(actx, s.now()); err != nil {
		return app.RecoveryCodesResult{}, err
	}
	codes, digests, err := auth.NewRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		return app.RecoveryCodesResult{}, mapStoreError(err)
	}
	now := s.now()
	var result app.RecoveryCodesResult
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		records := make([]persistence.RecoveryCode, 0, len(digests))
		for _, digest := range digests {
			records = append(records, persistence.RecoveryCode{
				ID: newID(), UserID: actx.User.ID, CodeHash: digest, CreatedAt: now,
			})
		}
		if err := repos.Auth().ReplaceRecoveryCodes(ctx, actx.User.ID, records); err != nil {
			return err
		}
		if err := s.appendAudit(ctx, repos, &actx, domain.AuditActionRecoveryCodesGenerated,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{"count": len(codes)}); err != nil {
			return err
		}
		result = app.RecoveryCodesResult{Codes: codes, Remaining: len(codes)}
		return nil
	})
	if err != nil {
		return app.RecoveryCodesResult{}, mapStoreError(err)
	}
	return result, nil
}
