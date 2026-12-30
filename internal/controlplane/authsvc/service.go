// Package authsvc implements the human authentication application services.
//
// It owns the decisions that must be identical for REST, Web and CLI: password verification,
// mandatory MFA, session lifetime and revocation, account administration and optional OIDC. The
// adapters in internal/controlplane/httpapi translate a request into these calls and never decide
// authorization themselves.
package authsvc

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Config configures the authentication service.
type Config struct {
	// SessionPolicy is required; the zero value fails construction rather than creating
	// immortal sessions.
	SessionPolicy domain.SessionPolicy
	// SetupChallengeTTL bounds the first-owner wizard step.
	SetupChallengeTTL time.Duration
	// MFAChallengeTTL bounds a second-factor step.
	MFAChallengeTTL time.Duration
	// MFAChallengeMaxAttempts bounds guesses against one challenge.
	MFAChallengeMaxAttempts int
	// Issuer is the label shown in authenticator applications.
	Issuer string
	// Clock is injectable for deterministic tests.
	Clock domain.Clock
	// Hasher is injectable for a test that needs a cheap hash.
	Hasher auth.PasswordHasher
	// Limiter is injectable for deterministic backoff tests.
	Limiter *auth.Limiter
	// OIDC performs discovery and token verification.
	OIDC auth.OIDCClient
	// Logger receives operational lines. It never receives a credential, token or claim.
	Logger *slog.Logger
	// Audit records authentication events inside the caller's transaction. The zero value
	// uses the chained persistence writer directly; production wiring injects the audit
	// application service so checkpoint policy and redaction are shared with every module.
	Audit AuditRecorder
	// ChangeGrantsTx atomically stops tasks that lose their last authorization.
	ChangeGrantsTx persistence.GrantChangeTx
	// RevokeUserTasksTx stages task changes with the account mutation. Its
	// notification is valid only for the transaction attempt that commits.
	RevokeUserTasksTx func(context.Context, persistence.Repositories, domain.UserID, domain.Timestamp) (int, func(), error)
}

// AuditRecorder appends one audit event inside an existing write transaction.
//
// The persistence repository is passed rather than a store so the event commits with the
// authentication state change. The concrete controlplane audit service implements this
// method in addition to app.AuditService.
type AuditRecorder interface {
	RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error)
}

// repositoryAuditRecorder is the fail-safe default: it still uses the chained repository,
// only without the application-level checkpoint hook.
type repositoryAuditRecorder struct{}

func (repositoryAuditRecorder) RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	return repos.Audit().AppendAuditEvent(ctx, event)
}

// Service implements app.SetupService, app.AuthService and app.OIDCService.
type Service struct {
	store   persistence.Store
	cfg     Config
	hasher  auth.PasswordHasher
	limiter *auth.Limiter
	logger  *slog.Logger
	audit   AuditRecorder

	dummyOnce sync.Once
	dummyHash string
}

var (
	_ app.SetupService = (*Service)(nil)
	_ app.AuthService  = (*Service)(nil)
	_ app.OIDCService  = (*Service)(nil)
)

// New builds the service.
func New(store persistence.Store, cfg Config) (*Service, error) {
	if store == nil {
		return nil, errors.New("authsvc: store is required")
	}
	if cfg.SessionPolicy.Idle == 0 && cfg.SessionPolicy.Absolute == 0 {
		cfg.SessionPolicy = domain.DefaultSessionPolicy()
	}
	if err := cfg.SessionPolicy.Validate(); err != nil {
		return nil, fmt.Errorf("authsvc: session policy: %w", err)
	}
	if cfg.SetupChallengeTTL <= 0 {
		cfg.SetupChallengeTTL = 10 * time.Minute
	}
	if cfg.MFAChallengeTTL <= 0 {
		cfg.MFAChallengeTTL = 5 * time.Minute
	}
	if cfg.MFAChallengeMaxAttempts <= 0 {
		cfg.MFAChallengeMaxAttempts = 5
	}
	if strings.TrimSpace(cfg.Issuer) == "" {
		cfg.Issuer = "FleetOps"
	}
	if cfg.Clock == nil {
		cfg.Clock = domain.SystemClock{}
	}
	cfg.Hasher = withHasherDefaults(cfg.Hasher)
	if cfg.Limiter == nil {
		cfg.Limiter = auth.NewLimiter(auth.DefaultLimitPolicy(), func() time.Time {
			return cfg.Clock.Now()
		})
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Audit == nil {
		cfg.Audit = repositoryAuditRecorder{}
	}
	return &Service{
		store:   store,
		cfg:     cfg,
		hasher:  cfg.Hasher,
		limiter: cfg.Limiter,
		logger:  cfg.Logger,
		audit:   cfg.Audit,
	}, nil
}

// withHasherDefaults fills an injected hasher's zero fields with production parameters.
func withHasherDefaults(hasher auth.PasswordHasher) auth.PasswordHasher {
	defaults := auth.NewPasswordHasher()
	if hasher.Memory == 0 {
		hasher.Memory = defaults.Memory
	}
	if hasher.Time == 0 {
		hasher.Time = defaults.Time
	}
	if hasher.Threads == 0 {
		hasher.Threads = defaults.Threads
	}
	if hasher.KeyLen == 0 {
		hasher.KeyLen = defaults.KeyLen
	}
	if hasher.SaltLen == 0 {
		hasher.SaltLen = defaults.SaltLen
	}
	if hasher.Rand == nil {
		hasher.Rand = defaults.Rand
	}
	return hasher
}

func (s *Service) now() time.Time {
	return s.cfg.Clock.Now().UTC()
}

func newID() string { return uuid.NewString() }

// normalizeOrigin validates and canonicalizes a browser origin. Sessions are bound to it, so an
// invalid value is an error rather than an empty binding.
func normalizeOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("origin is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("origin is not a valid URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errors.New("origin must be http or https")
	}
	if parsed.Host == "" {
		return "", errors.New("origin must include a host")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("origin must be scheme and host only")
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

// instance returns the singleton state, creating it on first run.
func (s *Service) instance(ctx context.Context, repos persistence.Repositories) (persistence.AuthInstanceState, error) {
	state, err := repos.Auth().GetInstance(ctx)
	if err == nil {
		return state, nil
	}
	if !errors.Is(err, persistence.ErrNotFound) {
		return persistence.AuthInstanceState{}, err
	}
	created := persistence.AuthInstanceState{
		InstanceID: newID(),
		CreatedAt:  s.now(),
	}
	if insertErr := repos.Auth().InsertInstance(ctx, created); insertErr != nil {
		// Another process may have won the race; re-read before treating it as a failure.
		current, readErr := repos.Auth().GetInstance(ctx)
		if readErr != nil {
			return persistence.AuthInstanceState{}, insertErr
		}
		return current, nil
	}
	return created, nil
}

// SetupState returns the first-run state, creating the instance row when needed.
func (s *Service) SetupState(ctx context.Context) (domain.InstanceState, error) {
	state, err := s.instance(ctx, s.store)
	if err != nil {
		return domain.InstanceState{}, mapStoreError(err)
	}
	result := domain.InstanceState{
		InstanceID:          state.InstanceID,
		SetupCompletedAt:    state.SetupCompletedAt,
		SetupTokenCreatedAt: state.SetupTokenCreatedAt,
		CreatedAt:           state.CreatedAt,
		SetupTokenDigest:    state.SetupTokenHash,
	}
	return result, nil
}

// RotateSetupToken issues a fresh one-time setup token while setup is still open.
//
// The plaintext is returned to the caller exactly once. The control-plane bootstrap writes it to a
// 0600 file in the data volume; this method never writes or logs it.
func (s *Service) RotateSetupToken(ctx context.Context) (string, error) {
	now := s.now()
	var token string
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		state, stateErr := s.instance(ctx, repos)
		if stateErr != nil {
			return stateErr
		}
		if !state.SetupRequired() {
			return app.NewAuthError(app.AuthCodeSetupClosed, "setup is already complete")
		}
		var tokenErr error
		token, tokenErr = auth.NewToken(auth.TokenBytes)
		if tokenErr != nil {
			return tokenErr
		}
		return repos.Auth().UpdateSetupToken(ctx, auth.Digest(token), now)
	})
	if err != nil {
		return "", mapStoreError(err)
	}
	return token, nil
}

// loadUser reads the authorization-relevant account projection inside the caller's view.
func (s *Service) loadUser(ctx context.Context, repos persistence.Repositories, userID string) (domain.User, error) {
	user, err := readUserAuthority(ctx, repos, userID)
	if err != nil {
		return domain.User{}, err
	}
	if credential, credErr := repos.Auth().GetCredential(ctx, userID); credErr == nil {
		user.LastLoginAt = credential.LastLoginAt
	} else if !errors.Is(credErr, persistence.ErrNotFound) {
		return domain.User{}, credErr
	}
	if factor, factorErr := repos.Auth().GetTOTP(ctx, userID); factorErr == nil {
		user.MFAEnrolled = factor.ConfirmedAt != nil
	} else if !errors.Is(factorErr, persistence.ErrNotFound) {
		return domain.User{}, factorErr
	}
	if err := user.Validate(); err != nil {
		return domain.User{}, fmt.Errorf("stored account is invalid: %w", err)
	}
	return user, nil
}

// CurrentUserGrants resolves an authenticated principal in the caller's
// transaction without fetching credentials, factors or session secrets.
func CurrentUserGrants(ctx context.Context, repos persistence.Repositories, id domain.UserID) (app.Actor, error) {
	user, err := readUserAuthority(ctx, repos, id)
	if errors.Is(err, persistence.ErrNotFound) || (err == nil && user.Status != domain.UserStatusActive) {
		return app.Actor{}, app.NewAuthError(app.AuthCodePermissionDenied, "the account is unavailable")
	}
	if err != nil {
		return app.Actor{}, err
	}
	scopes, err := resolveEffectiveScopes(ctx, repos, user.Scopes)
	if err != nil {
		return app.Actor{}, err
	}
	return app.AuthContext{User: user, EffectiveScopes: scopes}.Actor(domain.TransportInternal), nil
}

func readUserAuthority(ctx context.Context, repos persistence.Repositories, userID domain.UserID) (domain.User, error) {
	account, err := repos.Users().GetUser(ctx, userID)
	if err != nil {
		return domain.User{}, err
	}
	authorization, err := repos.Auth().GetAuthorization(ctx, userID)
	if err != nil {
		return domain.User{}, err
	}
	customRoles, err := repos.RBAC().ListUserCustomRoles(ctx, userID)
	if err != nil {
		return domain.User{}, err
	}
	permissions := domain.PermissionsForRole(authorization.Role)
	customRoleIDs := make([]domain.CustomRoleID, 0, len(customRoles))
	for _, role := range customRoles {
		customRoleIDs = append(customRoleIDs, role.ID)
		permissions = append(permissions, role.Permissions...)
	}
	user := domain.User{
		ID:          account.ID,
		Username:    account.Username,
		DisplayName: account.DisplayName,
		Email:       account.Email,
		Role:        authorization.Role,
		Scopes:      authorization.Scopes,
		Permissions: domain.UnionPermissions(permissions),
		CustomRoles: customRoleIDs,
		Status:      domain.UserStatusActive,
		CreatedAt:   account.CreatedAt,
		UpdatedAt:   account.UpdatedAt,
	}
	if account.Status != persistence.UserStatusActive {
		user.Status = domain.UserStatusDisabled
	}
	return user, nil
}

// resolveEffectiveScopes expands a stored scope list into the set authorization uses.
//
// A node-group grant covers the group and every descendant, so one parent-group entry becomes
// the concrete group ids a node can carry. An instance grant collapses the set: a narrower
// sibling scope adds nothing. A deleted group contributes nothing rather than failing the whole
// login, because the account's other grants remain valid; a storage error still fails closed.
func resolveEffectiveScopes(ctx context.Context, repos persistence.Repositories, scopes []domain.ResourceScope) ([]domain.ResourceScope, error) {
	if len(scopes) == 0 {
		return []domain.ResourceScope{}, nil
	}
	if domain.HasInstanceScope(scopes) {
		return []domain.ResourceScope{domain.InstanceScope()}, nil
	}
	seen := make(map[domain.ResourceScope]struct{}, len(scopes))
	resolved := make([]domain.ResourceScope, 0, len(scopes))
	add := func(scope domain.ResourceScope) {
		if _, exists := seen[scope]; exists {
			return
		}
		seen[scope] = struct{}{}
		resolved = append(resolved, scope)
	}
	for _, scope := range scopes {
		if scope.Type != contract.ScopeTypeNodeGroup {
			add(scope)
			continue
		}
		descendants, err := repos.NodeGroups().ListDescendantGroupIDs(ctx, scope.ID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				continue
			}
			return nil, err
		}
		for _, groupID := range descendants {
			add(domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: groupID})
		}
	}
	sort.Slice(resolved, func(i, j int) bool {
		if resolved[i].Type != resolved[j].Type {
			return resolved[i].Type < resolved[j].Type
		}
		return resolved[i].ID < resolved[j].ID
	})
	return resolved, nil
}

// issueSession inserts a new server-side session and returns it with its plaintext token and CSRF
// token. The plaintext token never leaves the adapter and is stored only as a digest.
func (s *Service) issueSession(
	ctx context.Context,
	repos persistence.Repositories,
	user domain.User,
	origin, sourceIP, userAgent string,
	method domain.MFAMethod,
	mfaAt time.Time,
	now time.Time,
) (persistence.SessionRecord, string, string, error) {
	token, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		return persistence.SessionRecord{}, "", "", err
	}
	csrfSecret, err := auth.NewCSRFSecret()
	if err != nil {
		return persistence.SessionRecord{}, "", "", err
	}
	idle, absolute := s.cfg.SessionPolicy.Lifetimes(user.Role)
	record := persistence.SessionRecord{
		ID:                newID(),
		UserID:            user.ID,
		TokenHash:         auth.Digest(token),
		CSRFSecret:        csrfSecret,
		CreatedAt:         now,
		LastSeenAt:        now,
		MFAAt:             mfaAt,
		MFAMethod:         method,
		IdleExpiresAt:     now.Add(idle),
		AbsoluteExpiresAt: now.Add(absolute),
		BoundOrigin:       origin,
		UserAgent:         truncate(userAgent, 256),
		SourceIPHash:      auth.Digest(sourceIP),
	}
	state, err := s.instance(ctx, repos)
	if err != nil {
		return persistence.SessionRecord{}, "", "", err
	}
	record.InstanceID = state.InstanceID
	if err := repos.Auth().InsertSession(ctx, record); err != nil {
		return persistence.SessionRecord{}, "", "", err
	}
	return record, token, auth.CSRFToken(csrfSecret, record.ID), nil
}

func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

// appendAudit records one auth event inside the caller's transaction.
func (s *Service) appendAudit(
	ctx context.Context,
	repos persistence.Repositories,
	actx *app.AuthContext,
	action string,
	outcome domain.AuditOutcome,
	transport domain.TransportKind,
	sourceIP, userAgent string,
	detail map[string]any,
) error {
	now := s.now()
	actor := domain.AuditActor{
		Principal: domain.Principal{Kind: domain.PrincipalKindService, ID: "auth"},
	}
	var target []domain.ResourceScope
	if actx != nil {
		actor.Principal = domain.Principal{Kind: domain.PrincipalKindUser, ID: actx.User.ID, DisplayName: actx.User.Username}
		actor.PrincipalKind = domain.PrincipalKindUser
		target = actx.User.Scopes
	}
	if detail == nil {
		detail = map[string]any{}
	}
	event := domain.AuditEvent{
		ID:          newID(),
		OccurredAt:  now,
		RecordedAt:  now,
		Action:      action,
		Outcome:     outcome,
		Actor:       actor,
		Target:      target,
		Transport:   transport,
		SourceIP:    sourceIP,
		UserAgent:   truncate(userAgent, 256),
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: detail,
	}
	_, err := s.audit.RecordTx(ctx, repos, event)
	return err
}

// mapStoreError translates storage failures into safe application errors.
func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "the requested record was not found")
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the request conflicts with existing state")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the request could not be stored")
	case errors.Is(err, persistence.ErrBusy), errors.Is(err, persistence.ErrDiskFull):
		return &app.AuthError{Code: app.AuthCodeInternal, Status: 503, Detail: "storage is temporarily unavailable", RetryAfter: time.Second}
	default:
		var authErr *app.AuthError
		if errors.As(err, &authErr) {
			return authErr
		}
		return app.NewAuthError(app.AuthCodeInternal, "an internal error occurred")
	}
}

// rateKeys returns the account and address keys checked for a credential attempt.
func rateKeys(account, sourceIP string) (string, string) {
	return "account:" + strings.ToLower(strings.TrimSpace(account)), "address:" + strings.TrimSpace(sourceIP)
}

// allowRate reports whether both keys may attempt, and the longer remaining wait.
func (s *Service) allowRate(keys ...string) (bool, time.Duration) {
	var wait time.Duration
	allowed := true
	for _, key := range keys {
		ok, retry := s.limiter.Allow(key)
		if !ok {
			allowed = false
			if retry > wait {
				wait = retry
			}
		}
	}
	return allowed, wait
}

func (s *Service) failRate(keys ...string) {
	for _, key := range keys {
		s.limiter.Fail(key)
	}
}

func (s *Service) succeedRate(keys ...string) {
	for _, key := range keys {
		s.limiter.Succeed(key)
	}
}

// dummyVerify spends the same Argon2id work as a real verification so an unknown account is not
// distinguishable by response time.
func (s *Service) dummyVerify(plain string) {
	s.dummyOnce.Do(func() {
		hash, err := s.hasher.Hash("unused-account-" + newID())
		if err != nil {
			return
		}
		s.dummyHash = hash
	})
	if s.dummyHash != "" {
		_, _, _ = s.hasher.Verify(s.dummyHash, plain)
	}
}

// sessionResult assembles the adapter-facing result.
func sessionResult(user domain.User, record persistence.SessionRecord, csrf, token string) app.SessionResult {
	return app.SessionResult{
		User:         user,
		Session:      record.Domain(),
		CSRFToken:    csrf,
		SessionToken: token,
	}
}

// paginateUsers applies the shared cursor contract to the account list.
func paginateUsers(items []domain.User, page app.PageRequest) (app.ListResult[domain.User], error) {
	limit := page.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	start := 0
	if page.Cursor != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(page.Cursor)
		if err != nil {
			return app.ListResult[domain.User]{}, app.NewAuthError(app.AuthCodeValidationFailed, "the pagination cursor is invalid")
		}
		cursor := string(decoded)
		found := false
		for index, user := range items {
			if user.Username == cursor {
				start = index + 1
				found = true
				break
			}
		}
		if !found {
			return app.ListResult[domain.User]{}, app.NewAuthError(app.AuthCodeValidationFailed, "the pagination cursor is invalid")
		}
	}
	if start >= len(items) {
		return app.ListResult[domain.User]{Page: app.Page{Limit: limit}}, nil
	}
	end := start + limit
	hasMore := end < len(items)
	if end > len(items) {
		end = len(items)
	}
	result := app.ListResult[domain.User]{
		Items: items[start:end],
		Page:  app.Page{Limit: limit, HasMore: hasMore},
	}
	if hasMore && len(result.Items) > 0 {
		result.Page.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(result.Items[len(result.Items)-1].Username))
	}
	return result, nil
}
