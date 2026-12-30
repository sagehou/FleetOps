package authsvc

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"golang.org/x/oauth2"
)

const idempotencyCreateProvider = "POST /api/v1/oidc-providers"

const oidcTransactionTTL = 10 * time.Minute

var providerSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,63}$`)

type providerReplay struct {
	ProviderID string `json:"provider_id"`
}

func oidcFailed(detail string) *app.AuthError {
	return &app.AuthError{Code: app.AuthCodeOIDCFailed, Status: 401, Detail: detail}
}

// ListEnabledProviders is the public login-page list.
func (s *Service) ListEnabledProviders(ctx context.Context) ([]app.OIDCProviderSummary, error) {
	providers, err := s.store.Auth().ListEnabledOIDCProviders(ctx)
	if err != nil {
		return nil, mapStoreError(err)
	}
	summaries := make([]app.OIDCProviderSummary, 0, len(providers))
	for _, provider := range providers {
		summaries = append(summaries, app.OIDCProviderSummary{ID: provider.ID, DisplayName: provider.DisplayName})
	}
	return summaries, nil
}

// BeginAuthorization starts an Authorization Code + PKCE transaction.
//
// When the caller already holds a session it is a link flow: the account password is re-entered
// immediately beforehand and the transaction is bound to that account. Matching email is never
// consulted.
func (s *Service) BeginAuthorization(
	ctx context.Context,
	origin, providerID, redirectAfter, plain, sourceIP string,
	actx *app.AuthContext,
) (app.OIDCAuthorization, error) {
	normalizedOrigin, err := normalizeOrigin(origin)
	if err != nil {
		return app.OIDCAuthorization{}, app.NewAuthError(app.AuthCodeValidationFailed, "the request origin is not valid")
	}
	keys := []string{"oidc:" + strings.TrimSpace(sourceIP)}
	if allowed, wait := s.allowRate(keys...); !allowed {
		return app.OIDCAuthorization{}, &app.AuthError{
			Code: app.AuthCodeRateLimited, Status: 429,
			Detail: "too many attempts", RetryAfter: wait,
		}
	}
	if err := domain.ValidateRedirectAfter(redirectAfter); err != nil {
		return app.OIDCAuthorization{}, fieldError("redirect_after", err)
	}
	provider, err := s.store.Auth().GetOIDCProvider(ctx, providerID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return app.OIDCAuthorization{}, app.NewAuthError(app.AuthCodeNotFound, "the provider was not found")
		}
		return app.OIDCAuthorization{}, mapStoreError(err)
	}
	if !provider.Enabled {
		return app.OIDCAuthorization{}, app.NewAuthError(app.AuthCodeNotFound, "the provider is not enabled")
	}
	if err := auth.ValidateProviderURL(provider.Issuer, s.cfg.OIDC.AllowInsecureHTTP); err != nil {
		return app.OIDCAuthorization{}, oidcFailed("the provider is misconfigured")
	}
	if err := auth.ValidateProviderURL(provider.RedirectURI, s.cfg.OIDC.AllowInsecureHTTP); err != nil {
		return app.OIDCAuthorization{}, oidcFailed("the provider redirect URI is misconfigured")
	}

	mode := "login"
	userID := ""
	if actx != nil {
		// Linking is explicit: the account credential is verified immediately before the redirect.
		if strings.TrimSpace(plain) == "" {
			return app.OIDCAuthorization{}, app.NewAuthError(app.AuthCodeStepUpRequired, "the account credential is required to link an identity")
		}
		credential, err := s.store.Auth().GetCredential(ctx, actx.User.ID)
		if err != nil {
			return app.OIDCAuthorization{}, mapStoreError(err)
		}
		matches, _, verifyErr := s.hasher.Verify(credential.Hash, plain)
		if verifyErr != nil {
			return app.OIDCAuthorization{}, mapStoreError(verifyErr)
		}
		if !matches {
			return app.OIDCAuthorization{}, unauthenticated()
		}
		mode = "link"
		userID = actx.User.ID
	}

	discovery, err := s.cfg.OIDC.Discover(ctx, provider.Issuer)
	if err != nil {
		s.logger.Warn("oidc discovery failed", "provider_id", provider.ID)
		return app.OIDCAuthorization{}, oidcFailed("the provider could not be reached")
	}
	state, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		return app.OIDCAuthorization{}, mapStoreError(err)
	}
	nonce, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		return app.OIDCAuthorization{}, mapStoreError(err)
	}
	verifier, challenge, err := auth.NewPKCE()
	if err != nil {
		return app.OIDCAuthorization{}, mapStoreError(err)
	}
	now := s.now()
	transaction := persistence.OIDCTransaction{
		StateHash:     auth.Digest(state),
		ProviderID:    provider.ID,
		Nonce:         nonce,
		CodeVerifier:  verifier,
		RedirectURI:   provider.RedirectURI,
		RedirectAfter: redirectAfter,
		Mode:          mode,
		UserID:        userID,
		CreatedAt:     now,
		ExpiresAt:     now.Add(oidcTransactionTTL),
		BoundOrigin:   normalizedOrigin,
	}
	// Discovery can overlap an administrative change. Serialize the final
	// configuration check and insertion with provider updates, without
	// holding the writer during discovery. Timestamps alone can collide.
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		current, err := repos.Auth().GetOIDCProvider(ctx, provider.ID)
		if errors.Is(err, persistence.ErrNotFound) {
			return oidcFailed("the provider is not available")
		}
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(current, provider) {
			return oidcFailed("the provider configuration changed")
		}
		return repos.Auth().InsertOIDCTransaction(ctx, transaction)
	})
	if err != nil {
		return app.OIDCAuthorization{}, mapStoreError(err)
	}
	if _, cleanupErr := s.store.Auth().DeleteExpiredOIDCTransactions(ctx, now); cleanupErr != nil {
		s.logger.Warn("expired OIDC transaction cleanup failed", "provider_id", provider.ID)
	}
	endpoint := oauth2.Endpoint{AuthURL: discovery.AuthorizationEndpoint, TokenURL: discovery.TokenEndpoint}
	url := auth.AuthorizationURL(endpoint, provider.ClientID, provider.RedirectURI,
		providerScopes(provider), state, nonce, challenge)
	return app.OIDCAuthorization{AuthorizationURL: url, ExpiresAt: transaction.ExpiresAt}, nil
}

// CompleteAuthorization verifies the callback and either creates a session or links an identity.
func (s *Service) CompleteAuthorization(
	ctx context.Context,
	origin, code, state, sourceIP string,
) (app.OIDCCallbackResult, error) {
	normalizedOrigin, err := normalizeOrigin(origin)
	if err != nil {
		return app.OIDCCallbackResult{}, app.NewAuthError(app.AuthCodeValidationFailed, "the request origin is not valid")
	}
	keys := []string{"oidc-callback:" + strings.TrimSpace(sourceIP)}
	if allowed, wait := s.allowRate(keys...); !allowed {
		return app.OIDCCallbackResult{}, &app.AuthError{
			Code: app.AuthCodeRateLimited, Status: 429,
			Detail: "too many attempts", RetryAfter: wait,
		}
	}
	if strings.TrimSpace(code) == "" || strings.TrimSpace(state) == "" {
		return app.OIDCCallbackResult{}, oidcFailed("the authorization response is incomplete")
	}
	now := s.now()
	transaction, err := s.store.Auth().GetOIDCTransaction(ctx, auth.Digest(state))
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			s.failRate(keys...)
			return app.OIDCCallbackResult{}, oidcFailed("the authorization transaction is not valid")
		}
		return app.OIDCCallbackResult{}, mapStoreError(err)
	}
	if transaction.ConsumedAt != nil || !now.Before(transaction.ExpiresAt) ||
		!auth.Equal(transaction.BoundOrigin, normalizedOrigin) {
		s.failRate(keys...)
		return app.OIDCCallbackResult{}, oidcFailed("the authorization transaction is not valid")
	}
	provider, err := s.store.Auth().GetOIDCProvider(ctx, transaction.ProviderID)
	if err != nil || !provider.Enabled {
		s.failRate(keys...)
		return app.OIDCCallbackResult{}, oidcFailed("the provider is not available")
	}
	if transaction.RedirectURI != provider.RedirectURI {
		s.failRate(keys...)
		return app.OIDCCallbackResult{}, oidcFailed("the redirect URI does not match the provider configuration")
	}
	secret, err := auth.ReadSecretFile(provider.ClientSecretRef)
	if err != nil {
		s.logger.Warn("oidc client secret unavailable", "provider_id", provider.ID)
		s.failRate(keys...)
		return app.OIDCCallbackResult{}, oidcFailed("the provider is misconfigured")
	}
	claims, err := s.cfg.OIDC.ExchangeAndVerify(ctx, provider.Issuer, provider.ClientID, secret,
		provider.RedirectURI, providerScopes(provider), code, transaction.CodeVerifier, transaction.Nonce)
	if err == nil {
		if bindingErr := domain.ValidateOIDCIssuerBinding(claims.Issuer, claims.Subject); bindingErr != nil {
			err = bindingErr
		}
	}
	if err != nil {
		s.logger.Warn("oidc token verification failed", "provider_id", provider.ID)
		_ = s.store.Auth().ConsumeOIDCTransaction(ctx, transaction.StateHash, now)
		s.failRate(keys...)
		return app.OIDCCallbackResult{}, oidcFailed("the provider response could not be verified")
	}
	trustedMFA := provider.TrustIDPMFA && claims.HasMFA()
	var result app.OIDCCallbackResult
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		// Token exchange and writer contention both consume the state lifetime.
		// A provider edit removes pending states in the same write transaction
		// as the edit, so consumption also fences out stale provider decisions.
		now := s.now()
		if !now.Before(transaction.ExpiresAt) {
			return oidcFailed("the authorization transaction is not valid")
		}
		if err := repos.Auth().ConsumeOIDCTransaction(ctx, transaction.StateHash, now); err != nil {
			if errors.Is(err, persistence.ErrConflict) {
				return oidcFailed("the authorization transaction is no longer valid")
			}
			return err
		}
		if transaction.Mode == "link" {
			user, err := s.loadUser(ctx, repos, transaction.UserID)
			if err != nil || !user.IsActive() {
				return oidcFailed("the account is not active")
			}
			existing, err := repos.Auth().GetOIDCIdentity(ctx, provider.ID, claims.Issuer, claims.Subject)
			switch {
			case err == nil && existing.UserID != user.ID:
				return app.NewAuthError(app.AuthCodeConflict, "this identity is already linked to another account")
			case err == nil:
			case errors.Is(err, persistence.ErrNotFound):
				if err := repos.Auth().InsertOIDCIdentity(ctx, persistence.OIDCIdentity{
					ID: newID(), ProviderID: provider.ID, Issuer: claims.Issuer,
					Subject: claims.Subject, UserID: user.ID, LinkedAt: now,
				}); err != nil {
					return err
				}
			default:
				return err
			}
			if err := s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionOIDCLinked,
				domain.AuditOutcomeSuccess, domain.TransportWeb, sourceIP, "",
				map[string]any{"provider_id": provider.ID, "subject_digest": auth.Digest(claims.Subject)}); err != nil {
				return err
			}
			result = app.OIDCCallbackResult{Linked: true, RedirectAfter: transaction.RedirectAfter}
			return nil
		}

		identity, err := repos.Auth().GetOIDCIdentity(ctx, provider.ID, claims.Issuer, claims.Subject)
		switch {
		case err == nil:
		case errors.Is(err, persistence.ErrNotFound):
			if !provider.AutoProvision || !allowlisted(provider.Allowlist, claims.Issuer, claims.Subject) {
				if err := s.appendAudit(ctx, repos, nil, domain.AuditActionOIDCLoginFailed,
					domain.AuditOutcomeDenied, domain.TransportWeb, sourceIP, "",
					map[string]any{"provider_id": provider.ID, "reason": "identity_not_linked"}); err != nil {
					return err
				}
				return oidcFailed("no FleetOps account is linked to this identity")
			}
			created, err := s.provisionOIDCUser(ctx, repos, provider, claims, now)
			if err != nil {
				return err
			}
			identity = persistence.OIDCIdentity{
				ID: newID(), ProviderID: provider.ID, Issuer: claims.Issuer,
				Subject: claims.Subject, UserID: created.ID, LinkedAt: now,
			}
			if err := repos.Auth().InsertOIDCIdentity(ctx, identity); err != nil {
				return err
			}
			if err := s.appendAudit(ctx, repos, &app.AuthContext{User: created}, domain.AuditActionOIDCLinked,
				domain.AuditOutcomeSuccess, domain.TransportWeb, sourceIP, "",
				map[string]any{"provider_id": provider.ID, "provisioned": true}); err != nil {
				return err
			}
		default:
			return err
		}

		user, err := s.loadUser(ctx, repos, identity.UserID)
		if err != nil {
			return err
		}
		if !user.IsActive() {
			return oidcFailed("the account is not active")
		}
		// Provider trust can satisfy login, but cannot enroll a local factor.
		if trustedMFA && user.MFAEnrolled {
			// Login trust proves neither a local method nor when MFA occurred.
			session, token, csrf, err := s.issueSession(ctx, repos, user, normalizedOrigin,
				sourceIP, "", "", time.Time{}, now)
			if err != nil {
				return err
			}
			if err := repos.Auth().TouchLastLogin(ctx, user.ID, now); err != nil {
				return err
			}
			if err := s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionOIDCLoginSucceeded,
				domain.AuditOutcomeSuccess, domain.TransportWeb, sourceIP, "",
				map[string]any{"provider_id": provider.ID, "mfa": "idp_trusted"}); err != nil {
				return err
			}
			sessionResultValue := sessionResult(user, session, csrf, token)
			result = app.OIDCCallbackResult{Session: &sessionResultValue, RedirectAfter: transaction.RedirectAfter}
			return nil
		}
		if !user.MFAEnrolled {
			// The identity is verified but the account has no local factor yet. Offer first-factor
			// enrollment rather than rolling the transaction back, so allowlisted provisioning or an
			// administrator reset does not leave the account unable to complete sign-in.
			secret, secretErr := auth.NewTOTPSecret()
			if secretErr != nil {
				return secretErr
			}
			challengeToken, challenge, challengeErr := s.createMFAChallenge(ctx, repos, user.ID, identity.ID,
				domain.MFAPurposeEnroll, secret, normalizedOrigin, now)
			if challengeErr != nil {
				return challengeErr
			}
			if err := s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionMfaChallengeCreated,
				domain.AuditOutcomeSuccess, domain.TransportWeb, sourceIP, "",
				map[string]any{"provider_id": provider.ID, "next_step": "mfa_enroll"}); err != nil {
				return err
			}
			result = app.OIDCCallbackResult{
				MFAPending: &app.LoginResult{
					ChallengeID: challengeToken,
					NextStep:    app.MFANextStepEnroll,
					Methods:     []domain.MFAMethod{domain.MFAMethodTOTP},
					TOTPSecret:  secret,
					OTPAuthURI:  auth.OTPAuthURI(s.cfg.Issuer, user.Username, secret),
					ExpiresAt:   challenge.ExpiresAt,
				},
				RedirectAfter: transaction.RedirectAfter,
			}
			return nil
		}
		challengeToken, challenge, err := s.createMFAChallenge(ctx, repos, user.ID, identity.ID,
			domain.MFAPurposeLogin, "", normalizedOrigin, now)
		if err != nil {
			return err
		}
		methods := []domain.MFAMethod{domain.MFAMethodTOTP}
		if remaining, countErr := repos.Auth().CountUnusedRecoveryCodes(ctx, user.ID); countErr == nil && remaining > 0 {
			methods = append(methods, domain.MFAMethodRecoveryCode)
		}
		result = app.OIDCCallbackResult{
			MFAPending: &app.LoginResult{
				ChallengeID: challengeToken,
				NextStep:    app.MFANextStepVerify,
				Methods:     methods,
				ExpiresAt:   challenge.ExpiresAt,
			},
			RedirectAfter: transaction.RedirectAfter,
		}
		return nil
	})
	if err != nil {
		s.failRate(keys...)
		return app.OIDCCallbackResult{}, mapStoreError(err)
	}
	s.succeedRate(keys...)
	return result, nil
}

// provisionOIDCUser creates an allowlisted external account with the lowest role.
func (s *Service) provisionOIDCUser(
	ctx context.Context,
	repos persistence.Repositories,
	provider persistence.OIDCProvider,
	claims auth.OIDCClaims,
	now time.Time,
) (domain.User, error) {
	username := "oidc-" + provider.Slug + "-" + strings.ToLower(auth.Digest(claims.Subject)[:8])
	display := strings.TrimSpace(claims.Name)
	if display == "" {
		display = strings.TrimSpace(claims.PreferredUsername)
	}
	if display == "" {
		display = username
	}
	if len(display) > 128 {
		display = display[:128]
	}
	email := ""
	if claims.EmailVerified {
		email = claims.Email
	}
	// The account has no known credential: an administrator must reset it before native login.
	// Native authentication as an instance capability is always available; this account simply has
	// no usable local credential until an explicit reset.
	unusable, err := auth.NewToken(32)
	if err != nil {
		return domain.User{}, err
	}
	hash, err := s.hasher.Hash(unusable)
	if err != nil {
		return domain.User{}, err
	}
	userID := newID()
	if err := repos.Auth().CreateAccount(ctx, persistence.AccountRecord{
		User: persistence.UserAccount{
			ID: userID, Username: username, DisplayName: display, Email: email,
			Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now,
		},
		Credential: persistence.Credential{UserID: userID, Hash: hash, ChangedAt: now},
		Role:       domain.RoleViewer,
		Scopes:     []domain.ResourceScope{domain.InstanceScope()},
	}); err != nil {
		return domain.User{}, err
	}
	user, err := s.loadUser(ctx, repos, userID)
	if err != nil {
		return domain.User{}, err
	}
	if err := s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionUserCreated,
		domain.AuditOutcomeSuccess, domain.TransportWeb, "", "",
		map[string]any{"user_id": userID, "role": string(user.Role), "source": "oidc_auto_provision"}); err != nil {
		return domain.User{}, err
	}
	return user, nil
}

func allowlisted(allowlist []string, issuer, subject string) bool {
	key := issuer + "|" + subject
	for _, entry := range allowlist {
		if auth.Equal(strings.TrimSpace(entry), key) {
			return true
		}
	}
	return false
}

func providerScopes(provider persistence.OIDCProvider) []string {
	scopes := provider.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	hasOpenID := false
	for _, scope := range scopes {
		if scope == "openid" {
			hasOpenID = true
		}
	}
	if !hasOpenID {
		scopes = append(scopes, "openid")
	}
	return scopes
}

// requireOIDCManage enforces both the permission and the instance scope. Provider configuration
// is a global object, so a node-scoped administrator cannot change it even though the role holds
// the permission.
func requireOIDCManage(actx app.AuthContext) error {
	if err := app.RequirePermission(actx, domain.PermissionOIDCManage); err != nil {
		return err
	}
	if !domain.HasInstanceScope(actx.Scopes()) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "provider configuration requires instance scope")
	}
	return nil
}

// ListProviders is the administrator view.
func (s *Service) ListProviders(ctx context.Context, actx app.AuthContext) ([]app.OIDCProvider, error) {
	if err := requireOIDCManage(actx); err != nil {
		return nil, err
	}
	providers, err := s.store.Auth().ListOIDCProviders(ctx)
	if err != nil {
		return nil, mapStoreError(err)
	}
	result := make([]app.OIDCProvider, 0, len(providers))
	for _, provider := range providers {
		result = append(result, oidcProviderView(provider))
	}
	return result, nil
}

// CreateProvider adds a disabled provider.
func (s *Service) CreateProvider(ctx context.Context, actx app.AuthContext, input app.OIDCProviderInput) (app.OIDCProvider, error) {
	if err := requireOIDCManage(actx); err != nil {
		return app.OIDCProvider{}, err
	}
	if err := app.RequireFreshMFA(actx, s.now()); err != nil {
		return app.OIDCProvider{}, err
	}
	normalized, err := s.normalizeProviderInput(input)
	if err != nil {
		return app.OIDCProvider{}, err
	}
	var keyHash string
	if strings.TrimSpace(input.IdempotencyKey) != "" {
		if len(input.RequestHash) != 64 {
			return app.OIDCProvider{}, app.NewAuthError(app.AuthCodeValidationFailed, "an idempotent create requires a request digest")
		}
		keyHash = auth.Digest(input.IdempotencyKey)
		record, err := s.store.Auth().GetIdempotency(ctx, actx.User.ID, idempotencyCreateProvider, keyHash)
		if err == nil {
			if record.BodyHash != input.RequestHash {
				return app.OIDCProvider{}, app.NewAuthError(app.AuthCodeConflict, "the idempotency key was used with a different body")
			}
			var replay providerReplay
			if err := json.Unmarshal([]byte(record.Response), &replay); err != nil {
				return app.OIDCProvider{}, mapStoreError(err)
			}
			provider, err := s.store.Auth().GetOIDCProvider(ctx, replay.ProviderID)
			if err != nil {
				return app.OIDCProvider{}, mapStoreError(err)
			}
			return oidcProviderView(provider), nil
		}
		if !errors.Is(err, persistence.ErrNotFound) {
			return app.OIDCProvider{}, mapStoreError(err)
		}
	}
	now := s.now()
	provider := persistence.OIDCProvider{
		ID:              newID(),
		Slug:            normalized.Slug,
		DisplayName:     normalized.DisplayName,
		Issuer:          normalized.Issuer,
		ClientID:        normalized.ClientID,
		ClientSecretRef: normalized.ClientSecretRef,
		Scopes:          normalized.Scopes,
		RedirectURI:     normalized.RedirectURI,
		Enabled:         normalized.Enabled,
		TrustIDPMFA:     normalized.TrustIDPMFA,
		AutoProvision:   normalized.AutoProvision,
		Allowlist:       normalized.Allowlist,
		CreatedAt:       now,
		UpdatedAt:       now,
		CreatedBy:       actx.User.ID,
	}
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Auth().InsertOIDCProvider(ctx, provider); err != nil {
			return err
		}
		if err := s.appendAudit(ctx, repos, &actx, domain.AuditActionOIDCProviderCreated,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{"provider_id": provider.ID, "issuer": provider.Issuer}); err != nil {
			return err
		}
		if keyHash != "" {
			payload, marshalErr := json.Marshal(providerReplay{ProviderID: provider.ID})
			if marshalErr != nil {
				return marshalErr
			}
			return repos.Auth().PutIdempotency(ctx, persistence.IdempotencyRecord{
				UserID: actx.User.ID, Endpoint: idempotencyCreateProvider, KeyHash: keyHash,
				BodyHash: input.RequestHash, CreatedAt: now, StatusCode: 201, Response: string(payload),
			})
		}
		return nil
	})
	if err != nil {
		return app.OIDCProvider{}, mapStoreError(err)
	}
	return oidcProviderView(provider), nil
}

// UpdateProvider updates a provider. The issuer is immutable.
func (s *Service) UpdateProvider(
	ctx context.Context,
	actx app.AuthContext,
	providerID string,
	input app.OIDCProviderInput,
) (app.OIDCProvider, error) {
	if err := requireOIDCManage(actx); err != nil {
		return app.OIDCProvider{}, err
	}
	if err := app.RequireFreshMFA(actx, s.now()); err != nil {
		return app.OIDCProvider{}, err
	}
	existing, err := s.store.Auth().GetOIDCProvider(ctx, providerID)
	if err != nil {
		return app.OIDCProvider{}, mapStoreError(err)
	}
	normalized, err := s.normalizeProviderInput(input)
	if err != nil {
		return app.OIDCProvider{}, err
	}
	if normalized.Issuer != existing.Issuer {
		return app.OIDCProvider{}, app.NewAuthError(app.AuthCodeConflict,
			"the issuer is immutable after creation")
	}
	now := s.now()
	updated := existing
	updated.DisplayName = normalized.DisplayName
	updated.ClientID = normalized.ClientID
	updated.ClientSecretRef = normalized.ClientSecretRef
	updated.Scopes = normalized.Scopes
	updated.RedirectURI = normalized.RedirectURI
	updated.Enabled = normalized.Enabled
	updated.TrustIDPMFA = normalized.TrustIDPMFA
	updated.AutoProvision = normalized.AutoProvision
	updated.Allowlist = normalized.Allowlist
	updated.UpdatedAt = now
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Auth().UpdateOIDCProvider(ctx, updated); err != nil {
			return err
		}
		if !updated.Enabled {
			if _, err := repos.Auth().DeleteExpiredOIDCTransactions(ctx, now); err != nil {
				return err
			}
		}
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionOIDCProviderUpdated,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{"provider_id": updated.ID, "enabled": updated.Enabled})
	})
	if err != nil {
		return app.OIDCProvider{}, mapStoreError(err)
	}
	return oidcProviderView(updated), nil
}

// DeleteProvider removes a configuration only when nothing is linked to it.
func (s *Service) DeleteProvider(ctx context.Context, actx app.AuthContext, providerID string) error {
	if err := requireOIDCManage(actx); err != nil {
		return err
	}
	if err := app.RequireFreshMFA(actx, s.now()); err != nil {
		return err
	}
	return mapStoreError(s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		count, err := repos.Auth().CountOIDCIdentitiesForProvider(ctx, providerID)
		if err != nil {
			return err
		}
		if count > 0 {
			return app.NewAuthError(app.AuthCodeConflict,
				"the provider still has linked identities; unlink them first")
		}
		if err := repos.Auth().DeleteOIDCProvider(ctx, providerID); err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionOIDCProviderDeleted,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{"provider_id": providerID})
	}))
}

// TestProvider runs discovery and endpoint validation without exposing the secret.
func (s *Service) TestProvider(ctx context.Context, actx app.AuthContext, providerID string) (app.OIDCProviderTestResult, error) {
	if err := requireOIDCManage(actx); err != nil {
		return app.OIDCProviderTestResult{}, err
	}
	provider, err := s.store.Auth().GetOIDCProvider(ctx, providerID)
	if err != nil {
		return app.OIDCProviderTestResult{}, mapStoreError(err)
	}
	result := app.OIDCProviderTestResult{Issuer: provider.Issuer}
	if _, err := auth.ReadSecretFile(provider.ClientSecretRef); err != nil {
		result.Detail = "the client secret file is missing or unsafe"
		return result, s.auditProviderTest(ctx, actx, provider, result)
	}
	discovery, err := s.cfg.OIDC.Discover(ctx, provider.Issuer)
	if err != nil {
		result.Detail = "openid discovery failed"
		return result, s.auditProviderTest(ctx, actx, provider, result)
	}
	result.AuthorizationEndpointValid = discovery.AuthorizationEndpoint != ""
	result.TokenEndpointValid = discovery.TokenEndpoint != ""
	result.JWKSURIValid = discovery.JWKSURI != ""
	result.OK = result.AuthorizationEndpointValid && result.TokenEndpointValid && result.JWKSURIValid
	if result.OK {
		result.Detail = "discovery and endpoints are valid"
	} else {
		result.Detail = "a required discovery endpoint is missing"
	}
	return result, s.auditProviderTest(ctx, actx, provider, result)
}

func (s *Service) auditProviderTest(
	ctx context.Context,
	actx app.AuthContext,
	provider persistence.OIDCProvider,
	result app.OIDCProviderTestResult,
) error {
	outcome := domain.AuditOutcomeFailure
	if result.OK {
		outcome = domain.AuditOutcomeSuccess
	}
	return mapStoreError(s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionOIDCProviderTested,
			outcome, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{"provider_id": provider.ID, "ok": result.OK})
	}))
}

// ListLinkedIdentities returns the caller's external bindings.
func (s *Service) ListLinkedIdentities(ctx context.Context, actx app.AuthContext) ([]app.LinkedIdentity, error) {
	identities, err := s.store.Auth().ListOIDCIdentities(ctx, actx.User.ID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	providers, err := s.store.Auth().ListOIDCProviders(ctx)
	if err != nil {
		return nil, mapStoreError(err)
	}
	names := make(map[string]string, len(providers))
	for _, provider := range providers {
		names[provider.ID] = provider.DisplayName
	}
	result := make([]app.LinkedIdentity, 0, len(identities))
	for _, identity := range identities {
		result = append(result, app.LinkedIdentity{
			ID:                  identity.ID,
			ProviderID:          identity.ProviderID,
			ProviderDisplayName: names[identity.ProviderID],
			Issuer:              identity.Issuer,
			Subject:             identity.Subject,
			LinkedAt:            identity.LinkedAt,
		})
	}
	return result, nil
}

// UnlinkIdentity removes one binding from the caller's account.
func (s *Service) UnlinkIdentity(ctx context.Context, actx app.AuthContext, identityID string) error {
	if err := app.RequireFreshMFA(actx, s.now()); err != nil {
		return err
	}
	identities, err := s.store.Auth().ListOIDCIdentities(ctx, actx.User.ID)
	if err != nil {
		return mapStoreError(err)
	}
	found := false
	for _, identity := range identities {
		if identity.ID == identityID {
			found = true
			break
		}
	}
	if !found {
		return app.NewAuthError(app.AuthCodeNotFound, "the linked identity was not found")
	}
	return mapStoreError(s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Auth().DeleteOIDCIdentity(ctx, identityID); err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionOIDCUnlinked,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{"identity_id": identityID})
	}))
}

// normalizeProviderInput validates provider configuration and fills defaults.
func (s *Service) normalizeProviderInput(input app.OIDCProviderInput) (app.OIDCProviderInput, error) {
	normalized := input
	normalized.Slug = strings.TrimSpace(input.Slug)
	normalized.DisplayName = strings.TrimSpace(input.DisplayName)
	normalized.Issuer = strings.TrimRight(strings.TrimSpace(input.Issuer), "/")
	normalized.ClientID = strings.TrimSpace(input.ClientID)
	normalized.ClientSecretRef = strings.TrimSpace(input.ClientSecretRef)
	normalized.RedirectURI = strings.TrimSpace(input.RedirectURI)
	if !providerSlugPattern.MatchString(normalized.Slug) {
		return app.OIDCProviderInput{}, fieldError("slug", errors.New("the slug must be 2-64 lowercase letters, digits or hyphens"))
	}
	if normalized.DisplayName == "" || len(normalized.DisplayName) > 128 {
		return app.OIDCProviderInput{}, fieldError("display_name", errors.New("a display name of at most 128 characters is required"))
	}
	if err := auth.ValidateProviderURL(normalized.Issuer, s.cfg.OIDC.AllowInsecureHTTP); err != nil {
		return app.OIDCProviderInput{}, fieldError("issuer", err)
	}
	if normalized.ClientID == "" || len(normalized.ClientID) > 256 {
		return app.OIDCProviderInput{}, fieldError("client_id", errors.New("a client id is required"))
	}
	if normalized.ClientSecretRef == "" || len(normalized.ClientSecretRef) > 512 {
		return app.OIDCProviderInput{}, fieldError("client_secret_ref", errors.New("a client secret reference is required"))
	}
	if err := auth.ValidateProviderURL(normalized.RedirectURI, s.cfg.OIDC.AllowInsecureHTTP); err != nil {
		return app.OIDCProviderInput{}, fieldError("redirect_uri", err)
	}
	if len(normalized.Scopes) == 0 {
		normalized.Scopes = []string{"openid", "profile", "email"}
	}
	for _, scope := range normalized.Scopes {
		if strings.TrimSpace(scope) == "" || strings.ContainsAny(scope, " \r\n") {
			return app.OIDCProviderInput{}, fieldError("scopes", errors.New("scopes must be non-empty tokens"))
		}
	}
	for _, entry := range normalized.Allowlist {
		if strings.TrimSpace(entry) == "" || !strings.Contains(entry, "|") {
			return app.OIDCProviderInput{}, fieldError("allowlist", errors.New("allowlist entries must be issuer|subject"))
		}
	}
	if normalized.AutoProvision && len(normalized.Allowlist) == 0 {
		return app.OIDCProviderInput{}, fieldError("allowlist", errors.New("auto-provisioning requires an explicit allowlist"))
	}
	return normalized, nil
}

func oidcProviderView(provider persistence.OIDCProvider) app.OIDCProvider {
	return app.OIDCProvider{
		ID:              provider.ID,
		Slug:            provider.Slug,
		DisplayName:     provider.DisplayName,
		Issuer:          provider.Issuer,
		ClientID:        provider.ClientID,
		ClientSecretRef: provider.ClientSecretRef,
		Scopes:          provider.Scopes,
		RedirectURI:     provider.RedirectURI,
		Enabled:         provider.Enabled,
		TrustIDPMFA:     provider.TrustIDPMFA,
		AutoProvision:   provider.AutoProvision,
		Allowlist:       provider.Allowlist,
		CreatedAt:       provider.CreatedAt,
		UpdatedAt:       provider.UpdatedAt,
	}
}
