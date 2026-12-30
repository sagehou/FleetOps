package persistence

import (
	"context"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Authentication persistence.
//
// Issue #8 owns these tables and this repository. They are additive to the #4 base schema: the
// `users` row stays the identity anchor, and credentials, factors, sessions and external bindings
// live in separate tables so a profile or directory update can never name a credential column.
//
// Every read that decides whether a request is authenticated goes to storage. There is no cached
// session or permission set, so revocation takes effect on the next request by construction.

// AuthInstanceState is the singleton instance row.
type AuthInstanceState struct {
	InstanceID          string
	SetupCompletedAt    *time.Time
	SetupTokenHash      string
	SetupTokenCreatedAt *time.Time
	CreatedAt           time.Time
}

// SetupRequired reports whether the first owner has not been created yet.
func (s AuthInstanceState) SetupRequired() bool { return s.SetupCompletedAt == nil }

// SetupChallenge is a pending first-owner wizard step. It never creates a user on its own.
type SetupChallenge struct {
	ID           string
	TokenHash    string
	Username     string
	DisplayName  string
	Email        string
	PasswordHash string
	TOTPSecret   string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	ConsumedAt   *time.Time
	Attempts     int
	BoundOrigin  string
}

// Credential is the Argon2id hash of one account.
type Credential struct {
	UserID      string
	Hash        string
	ChangedAt   time.Time
	LastLoginAt *time.Time
}

// Authorization is the role and resource scopes of one account.
type Authorization struct {
	Role   domain.Role
	Scopes []domain.ResourceScope
}

// AccountRecord is the atomic creation input for the first owner or an administrator-created user.
type AccountRecord struct {
	User       UserAccount
	Credential Credential
	Role       domain.Role
	Scopes     []domain.ResourceScope
}

// SessionRecord is one server-side session. TokenHash is the only form of the token stored.
type SessionRecord struct {
	ID                string
	UserID            string
	TokenHash         string
	CSRFSecret        string
	CreatedAt         time.Time
	LastSeenAt        time.Time
	MFAAt             time.Time
	MFAMethod         domain.MFAMethod
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
	RevokedAt         *time.Time
	RevokeReason      string
	BoundOrigin       string
	InstanceID        string
	UserAgent         string
	SourceIPHash      string
}

// Domain converts a stored session into the domain value.
func (r SessionRecord) Domain() domain.Session {
	return domain.Session{
		ID:                r.ID,
		UserID:            r.UserID,
		CreatedAt:         r.CreatedAt,
		LastSeenAt:        r.LastSeenAt,
		MFAAt:             r.MFAAt,
		MFAMethod:         r.MFAMethod,
		IdleExpiresAt:     r.IdleExpiresAt,
		AbsoluteExpiresAt: r.AbsoluteExpiresAt,
		RevokedAt:         r.RevokedAt,
		RevokeReason:      r.RevokeReason,
		BoundOrigin:       r.BoundOrigin,
		InstanceID:        r.InstanceID,
		UserAgent:         r.UserAgent,
	}
}

// MFAChallenge is a single-use second-factor challenge.
type MFAChallenge struct {
	OIDCIdentityID    string // Empty for locally initiated challenges.
	ID                string
	TokenHash         string
	UserID            string
	Purpose           domain.MFAChallengePurpose
	PendingTOTPSecret string
	CreatedAt         time.Time
	ExpiresAt         time.Time
	ConsumedAt        *time.Time
	Attempts          int
	BoundOrigin       string
}

// TOTPFactor is one account's TOTP secret and replay state.
type TOTPFactor struct {
	UserID       string
	Secret       string
	ConfirmedAt  *time.Time
	LastUsedStep int64
	CreatedAt    time.Time
}

// RecoveryCode is one hashed single-use code.
type RecoveryCode struct {
	ID        string
	UserID    string
	CodeHash  string
	CreatedAt time.Time
	UsedAt    *time.Time
}

// OIDCProvider is the stored provider configuration. The client secret itself is absent: only the
// reference to the mounted secret is stored.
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
	CreatedAt       time.Time
	UpdatedAt       time.Time
	CreatedBy       string
}

// OIDCIdentity is one external binding. Its key is (provider, issuer, subject).
type OIDCIdentity struct {
	ID         string
	ProviderID string
	Issuer     string
	Subject    string
	UserID     string
	LinkedAt   time.Time
}

// OIDCTransaction is a server-side Authorization Code + PKCE transaction.
type OIDCTransaction struct {
	StateHash     string
	ProviderID    string
	Nonce         string
	CodeVerifier  string
	RedirectURI   string
	RedirectAfter string
	Mode          string
	UserID        string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	ConsumedAt    *time.Time
	BoundOrigin   string
}

// IdempotencyRecord stores the first response for a create operation.
type IdempotencyRecord struct {
	UserID     string
	Endpoint   string
	KeyHash    string
	BodyHash   string
	CreatedAt  time.Time
	StatusCode int
	Response   string
}

// AuthRepository is the storage surface for native authentication and optional OIDC.
type AuthRepository interface {
	// Instance and first-run setup.
	GetInstance(ctx context.Context) (AuthInstanceState, error)
	InsertInstance(ctx context.Context, state AuthInstanceState) error
	UpdateSetupToken(ctx context.Context, hash string, at time.Time) error
	MarkSetupComplete(ctx context.Context, at time.Time) error
	InsertSetupChallenge(ctx context.Context, challenge SetupChallenge) error
	GetSetupChallengeByHash(ctx context.Context, tokenHash string) (SetupChallenge, error)
	IncrementSetupAttempts(ctx context.Context, id string) error
	DeleteSetupChallenge(ctx context.Context, id string) error

	// Accounts, credentials and roles.
	CreateAccount(ctx context.Context, account AccountRecord) error
	GetCredential(ctx context.Context, userID string) (Credential, error)
	UpsertCredential(ctx context.Context, credential Credential) error
	GetAuthorization(ctx context.Context, userID string) (Authorization, error)
	SetRole(ctx context.Context, userID string, role domain.Role, grantedBy string, at time.Time) error
	SetScopes(ctx context.Context, userID string, scopes []domain.ResourceScope) error
	TouchLastLogin(ctx context.Context, userID string, at time.Time) error
	CountActiveOwners(ctx context.Context) (int, error)

	// TOTP and recovery codes.
	GetTOTP(ctx context.Context, userID string) (TOTPFactor, error)
	UpsertTOTP(ctx context.Context, factor TOTPFactor) error
	DeleteTOTP(ctx context.Context, userID string) error
	SetTOTPLastStep(ctx context.Context, userID string, step int64) error
	// AdvanceTOTPStep records a used step only when it is strictly newer, which is what makes a
	// TOTP code single use even when two challenges are open at once.
	AdvanceTOTPStep(ctx context.Context, userID string, step int64) (bool, error)
	ReplaceRecoveryCodes(ctx context.Context, userID string, codes []RecoveryCode) error
	CountUnusedRecoveryCodes(ctx context.Context, userID string) (int, error)
	ConsumeRecoveryCode(ctx context.Context, userID, codeHash string, at time.Time) (bool, error)
	DeleteRecoveryCodes(ctx context.Context, userID string) error

	// Sessions.
	InsertSession(ctx context.Context, session SessionRecord) error
	GetSessionByHash(ctx context.Context, tokenHash string) (SessionRecord, error)
	GetSessionByID(ctx context.Context, id string) (SessionRecord, error)
	TouchSession(ctx context.Context, id string, lastSeen, idleExpiresAt time.Time) error
	RevokeSession(ctx context.Context, id, reason string, at time.Time) error
	RevokeUserSessions(ctx context.Context, userID, reason string, at time.Time) (int, error)
	ListSessions(ctx context.Context, userID string) ([]SessionRecord, error)
	DeleteExpiredSessions(ctx context.Context, now time.Time) (int, error)

	// MFA challenges.
	InsertMFAChallenge(ctx context.Context, challenge MFAChallenge) error
	GetMFAChallengeByHash(ctx context.Context, tokenHash string) (MFAChallenge, error)
	ConsumeMFAChallenge(ctx context.Context, id string, at time.Time) error
	IncrementMFAAttempts(ctx context.Context, id string) error
	DeleteMFAChallenge(ctx context.Context, id string) error

	// OIDC providers and identities.
	ListOIDCProviders(ctx context.Context) ([]OIDCProvider, error)
	ListEnabledOIDCProviders(ctx context.Context) ([]OIDCProvider, error)
	GetOIDCProvider(ctx context.Context, id string) (OIDCProvider, error)
	GetOIDCProviderBySlug(ctx context.Context, slug string) (OIDCProvider, error)
	InsertOIDCProvider(ctx context.Context, provider OIDCProvider) error
	// UpdateOIDCProvider atomically invalidates pending authorizations for that provider.
	UpdateOIDCProvider(ctx context.Context, provider OIDCProvider) error
	DeleteOIDCProvider(ctx context.Context, id string) error
	CountOIDCIdentitiesForProvider(ctx context.Context, providerID string) (int, error)
	ListOIDCIdentities(ctx context.Context, userID string) ([]OIDCIdentity, error)
	GetOIDCIdentity(ctx context.Context, providerID, issuer, subject string) (OIDCIdentity, error)
	InsertOIDCIdentity(ctx context.Context, identity OIDCIdentity) error
	DeleteOIDCIdentity(ctx context.Context, id string) error

	// OIDC transactions.
	InsertOIDCTransaction(ctx context.Context, transaction OIDCTransaction) error
	GetOIDCTransaction(ctx context.Context, stateHash string) (OIDCTransaction, error)
	ConsumeOIDCTransaction(ctx context.Context, stateHash string, at time.Time) error
	DeleteExpiredOIDCTransactions(ctx context.Context, now time.Time) (int, error)

	// Create idempotency.
	GetIdempotency(ctx context.Context, userID, endpoint, keyHash string) (IdempotencyRecord, error)
	PutIdempotency(ctx context.Context, record IdempotencyRecord) error
}
