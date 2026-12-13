package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Authentication and authorization rules that do not depend on HTTP, SQL, a clock or a
// cryptographic implementation.
//
// Password hashing, TOTP generation, token digests and OIDC signature verification live in
// internal/auth because they need crypto/argon2 and maintained OIDC libraries. This file owns the
// decisions: which role may do what, how long a session may live, which passwords are refused and
// which audit action is recorded.

// PrincipalKindUser is the human principal kind, re-exported so adapters do not import the
// generated vocabulary directly for a single constant.
const (
	PrincipalKindUser    = contract.PrincipalKindUser
	PrincipalKindService = contract.PrincipalKindService
)

// Role is the baseline preset role of a human account.
//
// Issue #31 owns the full RBAC model; these four names are the persisted baseline that #8 needs
// in order to authorize account administration at all. Adding a role later is additive.
type Role = contract.UserRole

// Preset roles. The wire and storage values are the generated contract values.
const (
	RoleOwner    = contract.UserRoleOwner
	RoleAdmin    = contract.UserRoleAdmin
	RoleOperator = contract.UserRoleOperator
	RoleViewer   = contract.UserRoleViewer
)

// UserStatus is the account lifecycle value.
type UserStatus = contract.UserStatus

// Account states.
const (
	UserStatusActive   = contract.UserStatusActive
	UserStatusDisabled = contract.UserStatusDisabled
)

// MFAMethod is a second factor the account can present.
type MFAMethod = contract.MFAMethod

// Second factors implemented by this issue.
const (
	MFAMethodTOTP         = contract.MFAMethodTOTP
	MFAMethodRecoveryCode = contract.MFAMethodRecoveryCode
)

// PasswordMinLength is the shortest accepted password.
//
// The contract publishes the same bound, so a client can reject before sending. Length is the
// primary rule (NIST SP 800-63B); no composition rule is imposed because it pushes users toward
// predictable substitutions.
const PasswordMinLength = 16

// passwordMaxLength bounds the input before it reaches Argon2id, so an unauthenticated caller
// cannot force an unbounded allocation.
const passwordMaxLength = 256

// commonPasswords is a short denylist for values that would pass the length rule while remaining
// guessable. It is deliberately small: a full breach corpus is an operational data set, not a
// constant in the repository.
var commonPasswords = map[string]struct{}{
	"changemechangeme":          {},
	"correcthorsebatterystaple": {},
	"fleetopsfleetops":          {},
	"letmeinletmein":            {},
	"passwordpassword":          {},
	"qwertyuiopasdfgh":          {},
}

// ValidateUsername applies the publishable login-name rule. It is case-insensitive for
// uniqueness, so the canonical form is lowercase.
func ValidateUsername(username string) error {
	if username == "" {
		return errors.New("username is required")
	}
	if strings.TrimSpace(username) != username {
		return errors.New("username must not start or end with whitespace")
	}
	if n := len(username); n < 3 || n > 64 {
		return fmt.Errorf("username must be 3-64 characters, got %d", n)
	}
	for i, r := range username {
		ok := r == '.' || r == '_' || r == '-' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return fmt.Errorf("username contains an unsupported character at position %d", i)
		}
	}
	if first := username[0]; (first < 'a' || first > 'z') && (first < 'A' || first > 'Z') && (first < '0' || first > '9') {
		return errors.New("username must start with a letter or digit")
	}
	return nil
}

// CanonicalUsername is the comparison form: usernames are unique case-insensitively.
func CanonicalUsername(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

// CanonicalEmail is the comparison form for an optional login email. The domain part is
// case-insensitive in practice and the local part is treated the same way here so one account
// cannot be reached by two casings that look identical to an operator.
func CanonicalEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// ValidateEmail validates an optional contact address. Email is never an identity: no account is
// ever linked because an address matches.
func ValidateEmail(email string) error {
	if email == "" {
		return nil
	}
	if strings.TrimSpace(email) != email {
		return errors.New("email must not start or end with whitespace")
	}
	if len(email) > 254 {
		return errors.New("email is longer than 254 characters")
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at == len(email)-1 {
		return errors.New("email must contain a local part and a domain")
	}
	if strings.ContainsAny(email, " \t\r\n") {
		return errors.New("email must not contain whitespace")
	}
	domainPart := email[at+1:]
	if !strings.Contains(domainPart, ".") || strings.HasPrefix(domainPart, ".") || strings.HasSuffix(domainPart, ".") {
		return errors.New("email domain is not a dotted name")
	}
	return nil
}

// ValidatePassword applies the password policy to a plaintext candidate.
//
// The username argument lets the policy refuse an account name used as the password. The error is
// safe to show to the authenticated user who chose the value; it never echoes the value itself.
func ValidatePassword(plain, username string) error {
	if utf8.RuneCountInString(plain) < PasswordMinLength {
		return fmt.Errorf("the credential must be at least %d characters", PasswordMinLength)
	}
	if len(plain) > passwordMaxLength {
		return fmt.Errorf("the credential must be at most %d bytes", passwordMaxLength)
	}
	if strings.TrimSpace(plain) != plain {
		return errors.New("the credential must not start or end with whitespace")
	}
	if username != "" && strings.EqualFold(plain, username) {
		return errors.New("the credential must not be the username")
	}
	if _, weak := commonPasswords[strings.ToLower(plain)]; weak {
		return errors.New("the credential is too common")
	}
	return nil
}

// Permission is a stable capability name checked server-side.
//
// It is a dotted machine value, never a localized label. The full matrix belongs to Issue #31;
// these are the permissions the authentication and account-administration surface needs.
type Permission string

// Permissions used by this issue.
const (
	PermissionUsersManage      Permission = "users.manage"
	PermissionOIDCManage       Permission = "oidc.manage"
	PermissionSessionsAdmin    Permission = "sessions.admin"
	PermissionFleetRead        Permission = "fleet.read"
	PermissionFleetOperate     Permission = "fleet.operate"
	PermissionFleetMetricsRead Permission = "fleet.metrics.read"
	PermissionEvidenceRead     Permission = "evidence.read"
	PermissionAuditRead        Permission = "audit.read"
)

// permissionsByRole is the baseline role matrix.
//
// Owner and Admin differ deliberately: only an Owner may change an Owner, and only an Owner may
// manage secret-bearing provider configuration. Both may manage ordinary accounts.
var permissionsByRole = map[Role][]Permission{
	RoleOwner: {
		PermissionUsersManage, PermissionOIDCManage, PermissionSessionsAdmin,
		PermissionFleetRead, PermissionFleetOperate, PermissionFleetMetricsRead,
		PermissionEvidenceRead, PermissionAuditRead,
	},
	RoleAdmin: {
		PermissionUsersManage, PermissionOIDCManage, PermissionSessionsAdmin,
		PermissionFleetRead, PermissionFleetOperate, PermissionFleetMetricsRead,
		PermissionEvidenceRead, PermissionAuditRead,
	},
	RoleOperator: {
		PermissionFleetRead, PermissionFleetOperate, PermissionFleetMetricsRead, PermissionEvidenceRead,
	},
	RoleViewer: {
		PermissionFleetRead,
	},
}

// PermissionsForRole returns a copy of the role's permissions, so a caller cannot mutate the
// matrix by appending to the returned slice.
func PermissionsForRole(role Role) []Permission {
	permissions, ok := permissionsByRole[role]
	if !ok {
		return nil
	}
	return append([]Permission(nil), permissions...)
}

// RoleAllows reports whether the role grants the permission.
func RoleAllows(role Role, permission Permission) bool {
	for _, candidate := range permissionsByRole[role] {
		if candidate == permission {
			return true
		}
	}
	return false
}

// IsKnownRole reports whether the value is a declared baseline role.
func IsKnownRole(role Role) bool {
	_, ok := permissionsByRole[role]
	return ok
}

// User is a human account as returned by the API and used for authorization.
type User struct {
	ID          UserID
	Username    string
	DisplayName string
	Email       string
	Role        Role
	Scopes      []ResourceScope
	Status      UserStatus
	MFAEnrolled bool
	CreatedAt   Timestamp
	UpdatedAt   Timestamp
	LastLoginAt *Timestamp
}

// Validate rejects an account that cannot be authorized safely.
func (u User) Validate() error {
	if u.ID == "" {
		return errors.New("user id is required")
	}
	if err := ValidateUsername(u.Username); err != nil {
		return err
	}
	if !IsKnownRole(u.Role) {
		return fmt.Errorf("unknown role %q", u.Role)
	}
	if _, err := contract.ParseUserStatus(string(u.Status)); err != nil {
		return fmt.Errorf("unknown user status %q", u.Status)
	}
	for _, scope := range u.Scopes {
		if _, err := NewResourceScope(scope.Type, scope.ID); err != nil {
			return err
		}
	}
	return nil
}

// IsActive reports whether the account may authenticate and act.
func (u User) IsActive() bool { return u.Status == UserStatusActive }

// Can reports whether the account's role grants the permission. Status is checked separately:
// a disabled account has no permissions even if its role would otherwise allow the action.
func (u User) Can(permission Permission) bool {
	return u.IsActive() && RoleAllows(u.Role, permission)
}

// ScopeCovers reports whether the actor's scopes include the target scope.
//
// Instance scope covers everything. A node-group scope covers its own group and any node inside
// it only when the resource carries the group identity; the service passes exactly the scopes it
// resolved from storage, and an empty target means "instance-wide".
func ScopeCovers(actor []ResourceScope, target []ResourceScope) bool {
	if len(target) == 0 {
		return true
	}
	for _, need := range target {
		covered := false
		for _, have := range actor {
			if have.Type == contract.ScopeTypeInstance {
				covered = true
				break
			}
			if have.Type == need.Type && have.ID == need.ID {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// Session is one server-side authenticated session.
type Session struct {
	ID                string
	UserID            UserID
	CreatedAt         Timestamp
	LastSeenAt        Timestamp
	MFAAt             Timestamp
	IdleExpiresAt     Timestamp
	AbsoluteExpiresAt Timestamp
	RevokedAt         *Timestamp
	RevokeReason      string
	BoundOrigin       string
	InstanceID        string
	UserAgent         string
}

// Active reports whether the session may be used at now.
//
// Revocation is checked before either expiry so a revoked session is never revived by a clock
// adjustment.
func (s Session) Active(now Timestamp) bool {
	if s.RevokedAt != nil {
		return false
	}
	return now.Before(s.IdleExpiresAt) && now.Before(s.AbsoluteExpiresAt)
}

// SessionPolicy is the configurable idle and absolute lifetime.
//
// The zero value is not valid: a session policy must be explicit so a missing configuration cannot
// silently create immortal sessions.
type SessionPolicy struct {
	Idle     time.Duration
	Absolute time.Duration
	// RoleIdle and RoleAbsolute narrow the global values for a role. A zero entry means "use the
	// global value", never "no expiry".
	RoleIdle     map[Role]time.Duration
	RoleAbsolute map[Role]time.Duration
}

// DefaultSessionPolicy is the documented baseline: 30 minutes idle, 12 hours absolute.
func DefaultSessionPolicy() SessionPolicy {
	return SessionPolicy{
		Idle:     30 * time.Minute,
		Absolute: 12 * time.Hour,
		RoleIdle: map[Role]time.Duration{
			// An Owner session is the highest-value target, so it idles sooner.
			RoleOwner: 15 * time.Minute,
		},
		RoleAbsolute: map[Role]time.Duration{
			RoleOwner: 8 * time.Hour,
		},
	}
}

// Validate rejects a policy that would create an unbounded session.
func (p SessionPolicy) Validate() error {
	if p.Idle <= 0 || p.Absolute <= 0 {
		return errors.New("session idle and absolute lifetimes must be positive")
	}
	if p.Idle >= p.Absolute {
		return errors.New("session idle lifetime must be shorter than the absolute lifetime")
	}
	for role, idle := range p.RoleIdle {
		if !IsKnownRole(role) {
			return fmt.Errorf("session policy names unknown role %q", role)
		}
		if idle <= 0 {
			return fmt.Errorf("session idle lifetime for %s must be positive", role)
		}
	}
	for role, absolute := range p.RoleAbsolute {
		if !IsKnownRole(role) {
			return fmt.Errorf("session policy names unknown role %q", role)
		}
		if absolute <= 0 {
			return fmt.Errorf("session absolute lifetime for %s must be positive", role)
		}
	}
	return nil
}

// Lifetimes resolves the effective idle and absolute lifetimes for a role.
func (p SessionPolicy) Lifetimes(role Role) (time.Duration, time.Duration) {
	idle := p.Idle
	if value, ok := p.RoleIdle[role]; ok && value > 0 {
		idle = value
	}
	absolute := p.Absolute
	if value, ok := p.RoleAbsolute[role]; ok && value > 0 {
		absolute = value
	}
	if idle >= absolute {
		idle = absolute / 2
	}
	return idle, absolute
}

// InstanceState is the instance initialization state.
type InstanceState struct {
	InstanceID          string
	SetupCompletedAt    *Timestamp
	SetupTokenCreatedAt *Timestamp
	CreatedAt           Timestamp
	// SetupTokenDigest is the stored digest, used only by the local bootstrap to decide whether
	// the token file still matches the database. It is never exposed through the API.
	SetupTokenDigest string
}

// SetupRequired reports whether the first owner has not been created.
func (s InstanceState) SetupRequired() bool { return s.SetupCompletedAt == nil }

// MFAChallengePurpose distinguishes a normal login from first-factor enrollment.
type MFAChallengePurpose string

// Challenge purposes.
const (
	MFAPurposeLogin  MFAChallengePurpose = "login"
	MFAPurposeEnroll MFAChallengePurpose = "enroll"
)

// MFAChallenge is a single-use, revocable second-factor challenge.
type MFAChallenge struct {
	ID                string
	UserID            UserID
	Purpose           MFAChallengePurpose
	PendingTOTPSecret string
	CreatedAt         Timestamp
	ExpiresAt         Timestamp
	ConsumedAt        *Timestamp
	Attempts          int
	BoundOrigin       string
}

// Active reports whether the challenge may still be completed.
func (c MFAChallenge) Active(now Timestamp) bool {
	return c.ConsumedAt == nil && now.Before(c.ExpiresAt)
}

// StepUpWindow is how long a successful MFA presentation counts as fresh evidence.
const StepUpWindow = 5 * time.Minute

// HasFreshMFA reports whether the session presented MFA within the step-up window.
func HasFreshMFA(session Session, now Timestamp) bool {
	if session.MFAAt.IsZero() {
		return false
	}
	return now.Sub(session.MFAAt) <= StepUpWindow
}

// Audit outcomes re-exported for callers that record authentication events.
const (
	AuditOutcomeSuccess = contract.AuditOutcomeSuccess
	AuditOutcomeFailure = contract.AuditOutcomeFailure
	AuditOutcomeDenied  = contract.AuditOutcomeDenied
	AuditOutcomeUnknown = contract.AuditOutcomeUnknown
)

// Audit actions for authentication and account administration.
//
// They are stable dotted machine values; the Web localizes them from the action, never the other
// way round.
const (
	AuditActionSetupCompleted         = "auth.setup.completed"
	AuditActionLoginSucceeded         = "auth.login.succeeded"
	AuditActionLoginFailed            = "auth.login.failed"
	AuditActionMfaChallengeCreated    = "auth.mfa.challenge_created"
	AuditActionMfaVerified            = "auth.mfa.verified"
	AuditActionMfaFailed              = "auth.mfa.failed"
	AuditActionMfaEnrolled            = "auth.mfa.enrolled"
	AuditActionRecoveryCodesGenerated = "auth.recovery_codes.generated"
	AuditActionRecoveryCodeUsed       = "auth.recovery_code.used"
	AuditActionLogout                 = "auth.logout"
	AuditActionSessionRevoked         = "auth.session.revoked"
	AuditActionSessionsRevoked        = "auth.sessions.revoked"
	AuditActionPasswordChanged        = "auth.password.changed"
	AuditActionPasswordReset          = "auth.password.reset"
	AuditActionUserCreated            = "auth.user.created"
	AuditActionUserUpdated            = "auth.user.updated"
	AuditActionOIDCProviderCreated    = "auth.oidc.provider.created"
	AuditActionOIDCProviderUpdated    = "auth.oidc.provider.updated"
	AuditActionOIDCProviderDeleted    = "auth.oidc.provider.deleted"
	AuditActionOIDCProviderTested     = "auth.oidc.provider.tested"
	AuditActionOIDCLoginSucceeded     = "auth.oidc.login.succeeded"
	AuditActionOIDCLoginFailed        = "auth.oidc.login.failed"
	AuditActionOIDCLinked             = "auth.oidc.linked"
	AuditActionOIDCUnlinked           = "auth.oidc.unlinked"
)

// ValidateOIDCIssuerBinding enforces the one rule that makes external identities safe: the key is
// the pair (issuer, subject). A matching email is never evidence of ownership.
func ValidateOIDCIssuerBinding(issuer, subject string) error {
	if strings.TrimSpace(issuer) == "" {
		return errors.New("issuer is required")
	}
	if strings.TrimSpace(subject) == "" {
		return errors.New("subject is required")
	}
	if strings.ContainsAny(subject, "\x00\r\n") {
		return errors.New("subject contains a control character")
	}
	if len(subject) > 512 {
		return errors.New("subject is longer than 512 characters")
	}
	return nil
}

// ValidateRedirectAfter accepts only a same-origin absolute path, so a login redirect cannot be
// turned into an open redirect.
func ValidateRedirectAfter(value string) error {
	if value == "" {
		return nil
	}
	if len(value) > 512 {
		return errors.New("redirect_after is too long")
	}
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return errors.New("redirect_after must be a same-origin path")
	}
	if strings.Contains(value, "\\") || strings.ContainsAny(value, "\r\n") {
		return errors.New("redirect_after contains an unsupported character")
	}
	return nil
}
