package app

import (
	"context"
	"errors"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Authentication application services.
//
// REST, Web and CLI are adapters: they translate a request into one call here and never decide
// whether a session is valid, whether MFA is fresh or whether a role may administer an account.
// The store, the clock, the random source and the rate limiter are injected so tests can be
// deterministic without weakening production behaviour.

// Stable authentication error codes. They are the same values the OpenAPI ErrorCode enum
// publishes; adapters map them to HTTP status without inspecting a detail string.
const (
	AuthCodeValidationFailed       = "validation_failed"
	AuthCodeIdempotencyKeyRequired = "idempotency_key_required"
	AuthCodeUnauthenticated        = "unauthenticated"
	AuthCodePermissionDenied       = "permission_denied"
	AuthCodeNotFound               = "not_found"
	AuthCodeConflict               = "conflict"
	AuthCodeIdempotencyConflict    = "idempotency_conflict"
	AuthCodeRateLimited            = "rate_limited"
	AuthCodeMFAInvalid             = "mfa_invalid"
	AuthCodeMFARequired            = "mfa_required"
	AuthCodeSessionExpired         = "session_expired"
	AuthCodeStepUpRequired         = "step_up_required"
	AuthCodeSetupRequired          = "setup_required"
	AuthCodeSetupClosed            = "setup_closed"
	AuthCodeOIDCFailed             = "oidc_failed"
	AuthCodeInvalidClient          = "invalid_client"
	AuthCodeInvalidGrant           = "invalid_grant"
	AuthCodeUnsupportedGrantType   = "unsupported_grant_type"
	AuthCodeUnsupportedMediaType   = "unsupported_media_type"
	AuthCodePayloadTooLarge        = "payload_too_large"
	AuthCodeDependencyUnavailable  = "dependency_unavailable"
	AuthCodeInternal               = "internal_error"
	// Task Engine codes (#20). They mirror the frozen ErrorCode enum; a task failure must be
	// reported with the same value every adapter publishes, not with an invented string.
	AuthCodeStateTransitionRejected = "state_transition_rejected"
	AuthCodeTaskNotCancellable      = "task_not_cancellable"
	AuthCodeTaskUnknownOutcome      = "task_unknown_outcome"
	AuthCodePlanFingerprintMismatch = "plan_fingerprint_mismatch"
	AuthCodePlanNotExecutable       = "plan_not_executable"
	AuthCodeApprovalExpired         = "approval_expired"
	AuthCodePreconditionFailed      = "precondition_failed"
)

// AuthError is a safe, stable failure.
//
// Detail is an English operator message: it never contains a credential and never distinguishes
// "unknown user" from "wrong password". Field names the rejected input property for field-level
// validation, so a client can localize from a stable value.
type AuthError struct {
	Code   string
	Status int
	Detail string
	Field  string
	// InvalidParamCode is the stable `InvalidParam.code` for Field. An empty value keeps the
	// historical `invalid_format` default so existing field errors do not change.
	InvalidParamCode string
	RetryAfter       time.Duration
	// Cause preserves the typed reason (for example a Skill source sentinel) for server-side
	// errors.Is checks. It is never rendered or serialized to a client.
	Cause error
}

// Error implements error without exposing anything beyond the stable detail.
func (e *AuthError) Error() string {
	if e.Detail != "" {
		return e.Detail
	}
	return e.Code
}

// Unwrap exposes the typed cause to errors.Is while keeping Error() free of internal detail.
func (e *AuthError) Unwrap() error { return e.Cause }

// NewAuthError builds an AuthError with the status implied by the stable code.
func NewAuthError(code, detail string) *AuthError {
	return &AuthError{Code: code, Status: authStatusFor(code), Detail: detail}
}

func authStatusFor(code string) int {
	switch code {
	case AuthCodeValidationFailed:
		return 422
	case AuthCodeIdempotencyKeyRequired:
		return 400
	case AuthCodeUnauthenticated, AuthCodeMFAInvalid, AuthCodeMFARequired, AuthCodeSessionExpired:
		return 401
	case AuthCodePermissionDenied, AuthCodeStepUpRequired:
		return 403
	case AuthCodeNotFound:
		return 404
	case AuthCodeConflict, AuthCodeIdempotencyConflict, AuthCodeSetupRequired, AuthCodeSetupClosed:
		return 409
	case AuthCodeRateLimited:
		return 429
	case AuthCodeOIDCFailed, AuthCodeInvalidClient:
		return 401
	case AuthCodeInvalidGrant, AuthCodeUnsupportedGrantType:
		return 400
	case AuthCodeUnsupportedMediaType:
		return 415
	case AuthCodePayloadTooLarge:
		return 413
	case AuthCodeDependencyUnavailable:
		return 503
	case AuthCodeStateTransitionRejected, AuthCodeTaskNotCancellable, AuthCodeTaskUnknownOutcome,
		AuthCodePlanFingerprintMismatch, AuthCodePlanNotExecutable, AuthCodeApprovalExpired,
		AuthCodePreconditionFailed:
		return 409
	default:
		return 500
	}
}

// AsAuthError unwraps an AuthError from an error chain.
func AsAuthError(err error) (*AuthError, bool) {
	var target *AuthError
	if errors.As(err, &target) {
		return target, true
	}
	return nil, false
}

// AuthContext is a validated session plus the account it belongs to.
//
// CSRFSecret is server-side material used to derive the per-session CSRF token. It is never
// serialized and never placed in a response body.
type AuthContext struct {
	User    domain.User
	Session domain.Session
	// EffectiveScopes is the authenticated account's resource scope after nested node-group
	// expansion. The User value keeps the stored grants for display and audit; authorization
	// uses this resolved set so a parent-group grant covers descendants without exposing the
	// expansion as part of the account record.
	EffectiveScopes []domain.ResourceScope
	CSRFSecret      string
}

// Scopes returns the effective authorization scopes, falling back to the stored user scopes
// for a context assembled by a test or a pre-#31 caller.
func (a AuthContext) Scopes() []domain.ResourceScope {
	if a.EffectiveScopes != nil {
		return a.EffectiveScopes
	}
	return a.User.Scopes
}

// Actor converts the context into the shared authorization input.
//
// The permission set is populated even when it is empty: a non-nil empty slice is the
// fail-closed answer for a resolved account, not permission to fall back to a role.
func (a AuthContext) Actor(transport domain.TransportKind) Actor {
	permissions := a.User.Permissions
	if permissions == nil {
		permissions = domain.PermissionsForRole(a.User.Role)
	}
	return Actor{
		Principal: domain.Principal{
			Kind:        domain.PrincipalKindUser,
			ID:          a.User.ID,
			DisplayName: a.User.Username,
		},
		Role:        a.User.Role,
		Permissions: permissions,
		Scopes:      a.Scopes(),
		Transport:   transport,
	}
}

// SetupStatus is the public first-run state.
type SetupStatus struct {
	SetupRequired bool
	Initialized   bool
}

// SetupBeginInput is the first wizard step.
type SetupBeginInput struct {
	SetupToken  string
	Username    string
	DisplayName string
	Email       string
	Password    string
	Origin      string
	SourceIP    string
	UserAgent   string
}

// SetupBeginResult carries the one-time TOTP material.
type SetupBeginResult struct {
	SetupID    string
	TOTPSecret string
	OTPAuthURI string
	ExpiresAt  domain.Timestamp
}

// SetupCompleteInput confirms enrollment and atomically creates the owner.
type SetupCompleteInput struct {
	SetupID   string
	Binding   string
	Code      string
	Origin    string
	SourceIP  string
	UserAgent string
}

// SetupCompleteResult is the completed initialization.
type SetupCompleteResult struct {
	User                   domain.User
	RecoveryCodes          []string
	RecoveryCodesRemaining int
}

// LoginInput is a native credential submission.
type LoginInput struct {
	Username  string
	Email     string
	Password  string
	Origin    string
	SourceIP  string
	UserAgent string
}

// MFANextStep is what the client must do after a correct password.
type MFANextStep string

// Login outcomes.
const (
	MFANextStepVerify MFANextStep = "mfa_verify"
	MFANextStepEnroll MFANextStep = "mfa_enroll"
)

// LoginResult is the mandatory second-factor challenge.
type LoginResult struct {
	ChallengeID string
	NextStep    MFANextStep
	Methods     []domain.MFAMethod
	TOTPSecret  string
	OTPAuthURI  string
	ExpiresAt   domain.Timestamp
}

// VerifyMFAInput presents a second factor.
type VerifyMFAInput struct {
	ChallengeID string
	Binding     string
	Method      domain.MFAMethod
	Code        string
	Origin      string
	SourceIP    string
	UserAgent   string
}

// CompleteEnrollmentInput confirms the first TOTP factor for an account that has none yet.
type CompleteEnrollmentInput struct {
	ChallengeID string
	Binding     string
	Code        string
	Origin      string
	SourceIP    string
	UserAgent   string
}

// SessionResult is a freshly created or rotated session.
//
// SessionToken is the plaintext cookie value. It is returned to the HTTP adapter only, is never
// written to a response body and is stored as a digest.
type SessionResult struct {
	User              domain.User
	Session           domain.Session
	CSRFToken         string
	SessionToken      string
	RecoveryCodes     []string
	RecoveryRemaining int
}

// SessionView is one row of the caller's session list.
type SessionView struct {
	Session domain.Session
	Current bool
}

// TOTPEnrollment is a pending factor for an authenticated account.
type TOTPEnrollment struct {
	EnrollmentID string
	Secret       string
	OTPAuthURI   string
	ExpiresAt    domain.Timestamp
}

// RecoveryCodesResult is a regenerated one-time set.
type RecoveryCodesResult struct {
	Codes     []string
	Remaining int
}

// UserCreateInput is an administrator-created account.
type UserCreateInput struct {
	Username          string
	DisplayName       string
	Email             string
	Role              domain.Role
	TemporaryPassword string
	Scopes            []domain.ResourceScope
	IdempotencyKey    string
	RequestHash       string
}

// CreatedUser is the created account plus a one-time generated password.
type CreatedUser struct {
	User              domain.User
	TemporaryPassword string
	Replayed          bool
}

// UserPatchInput changes role or lifecycle state.
type UserPatchInput struct {
	Status *domain.UserStatus
	Role   *domain.Role
}

// ResetCredentialsResult reports a completed administrator reset.
type ResetCredentialsResult struct {
	User            domain.User
	RevokedSessions int
	Replayed        bool
}

// LinkedIdentity is one external identity bound to an account.
type LinkedIdentity struct {
	ID                  string
	ProviderID          string
	ProviderDisplayName string
	Issuer              string
	Subject             string
	LinkedAt            domain.Timestamp
}

// OIDCProviderSummary is the public login-page entry.
type OIDCProviderSummary struct {
	ID          string
	DisplayName string
}

// OIDCProvider is the administrator view of a provider.
type OIDCProvider struct {
	ID              string
	Slug            string
	DisplayName     string
	Issuer          string
	ClientID        string
	ClientSecretRef string
	Scopes          []string
	RedirectURI     string
	Enabled         bool
	TrustIDPMFA     bool
	AutoProvision   bool
	Allowlist       []string
	CreatedAt       domain.Timestamp
	UpdatedAt       domain.Timestamp
}

// OIDCProviderInput adds or updates a provider.
type OIDCProviderInput struct {
	Slug            string
	DisplayName     string
	Issuer          string
	ClientID        string
	ClientSecretRef string
	Scopes          []string
	RedirectURI     string
	Enabled         bool
	TrustIDPMFA     bool
	AutoProvision   bool
	Allowlist       []string
	IdempotencyKey  string
	RequestHash     string
}

// OIDCProviderTestResult is a secret-free discovery report.
type OIDCProviderTestResult struct {
	OK                         bool
	Issuer                     string
	AuthorizationEndpointValid bool
	TokenEndpointValid         bool
	JWKSURIValid               bool
	Detail                     string
}

// OIDCAuthorization is a started transaction.
type OIDCAuthorization struct {
	AuthorizationURL string
	ExpiresAt        domain.Timestamp
}

// OIDCCallbackResult is the outcome of a browser callback.
//
// Session is set on a successful login. MFAPending is set when the provider did not assert a
// trusted second factor and the local account still has to present its own: the browser is sent to
// the MFA page. Linked is true when the callback completed an explicit link for a session.
type OIDCCallbackResult struct {
	Session       *SessionResult
	MFAPending    *LoginResult
	Linked        bool
	RedirectAfter string
}

// SetupService owns first-run initialization.
type SetupService interface {
	// Status is unauthenticated-safe.
	Status(ctx context.Context) (SetupStatus, error)
	// Begin validates the local setup token and returns TOTP material. It creates no user.
	Begin(ctx context.Context, input SetupBeginInput) (SetupBeginResult, error)
	// Complete atomically creates the first owner, consumes the token and closes setup.
	Complete(ctx context.Context, input SetupCompleteInput) (SetupCompleteResult, error)
}

// AuthService owns native authentication, sessions, MFA and account administration.
type AuthService interface {
	// Authenticate resolves a cookie token and enforces revocation, expiry and origin binding.
	Authenticate(ctx context.Context, token, origin string) (AuthContext, error)
	// CSRFToken derives the token the client must echo on mutations.
	CSRFToken(ctx context.Context, actx AuthContext) string
	// CheckCSRF compares the submitted token in constant time.
	CheckCSRF(ctx context.Context, actx AuthContext, submitted string) error

	Login(ctx context.Context, input LoginInput) (LoginResult, error)
	VerifyMFA(ctx context.Context, input VerifyMFAInput) (SessionResult, error)
	CompleteEnrollment(ctx context.Context, input CompleteEnrollmentInput) (SessionResult, error)
	CurrentSession(ctx context.Context, actx AuthContext) (SessionResult, error)
	Logout(ctx context.Context, actx AuthContext) error
	ChangePassword(ctx context.Context, actx AuthContext, current, replacement string) (SessionResult, error)

	ListSessions(ctx context.Context, actx AuthContext) ([]SessionView, error)
	RevokeSession(ctx context.Context, actx AuthContext, sessionID string) error

	BeginTOTPEnrollment(ctx context.Context, actx AuthContext) (TOTPEnrollment, error)
	ConfirmTOTP(ctx context.Context, actx AuthContext, enrollmentID, code string) error
	RegenerateRecoveryCodes(ctx context.Context, actx AuthContext) (RecoveryCodesResult, error)

	ListUsers(ctx context.Context, actx AuthContext, page PageRequest) (ListResult[domain.User], error)
	CreateUser(ctx context.Context, actx AuthContext, input UserCreateInput) (CreatedUser, error)
	UserScopes(ctx context.Context, actx AuthContext, id domain.UserID) (UserScopeSnapshot, error)
	ReplaceUserScopes(ctx context.Context, actx AuthContext, id domain.UserID, scopes []domain.ResourceScope, expected int64, key string) (IdempotentResult[UserScopeSnapshot], error)
	UpdateUser(ctx context.Context, actx AuthContext, userID domain.UserID, patch UserPatchInput) (domain.User, error)
	ResetUserCredentials(ctx context.Context, actx AuthContext, userID domain.UserID, temporaryPassword, reason string) (ResetCredentialsResult, error)

	ListLinkedIdentities(ctx context.Context, actx AuthContext) ([]LinkedIdentity, error)
	UnlinkIdentity(ctx context.Context, actx AuthContext, identityID string) error
}

// OIDCService owns optional external providers.
type OIDCService interface {
	ListEnabledProviders(ctx context.Context) ([]OIDCProviderSummary, error)
	BeginAuthorization(ctx context.Context, origin, providerID, redirectAfter, plain, sourceIP string, actx *AuthContext) (OIDCAuthorization, error)
	CompleteAuthorization(ctx context.Context, origin, code, state, sourceIP string) (OIDCCallbackResult, error)

	ListProviders(ctx context.Context, actx AuthContext) ([]OIDCProvider, error)
	CreateProvider(ctx context.Context, actx AuthContext, input OIDCProviderInput) (OIDCProvider, error)
	UpdateProvider(ctx context.Context, actx AuthContext, providerID string, input OIDCProviderInput) (OIDCProvider, error)
	DeleteProvider(ctx context.Context, actx AuthContext, providerID string) error
	TestProvider(ctx context.Context, actx AuthContext, providerID string) (OIDCProviderTestResult, error)
}

// RequirePermission enforces a role permission, returning the stable permission_denied error.
func RequirePermission(actx AuthContext, permission domain.Permission) error {
	if !actx.User.Can(permission) {
		return NewAuthError(AuthCodePermissionDenied, "the account does not hold the required permission")
	}
	return nil
}

// RequireFreshMFA enforces recent MFA evidence for sensitive operations.
func RequireFreshMFA(actx AuthContext, now domain.Timestamp) error {
	// Legacy sessions may carry a callback timestamp without a verified method.
	method := actx.Session.MFAMethod
	if (method != domain.MFAMethodTOTP && method != domain.MFAMethodRecoveryCode) ||
		!domain.HasFreshMFA(actx.Session, now) {
		return NewAuthError(AuthCodeStepUpRequired, "fresh MFA evidence is required for this operation")
	}
	return nil
}

// SessionExpired marks a session that existed but can no longer be used.
func SessionExpired(detail string) *AuthError {
	return &AuthError{Code: AuthCodeSessionExpired, Status: 401, Detail: detail}
}
