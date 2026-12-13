package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// CredentialKind is the declared MCP Agent credential kind (Issue #37).
//
// A credential is the durable identity object an AI Agent presents to the MCP endpoint. The
// secret material is deliberately absent: the Control Plane stores a SHA-256 digest and a
// non-secret fingerprint, and resolves the current Agent identity and authorization on every
// request. A credential therefore never carries a permission snapshot of its own.
type CredentialKind string

// Declared credential kinds.
const (
	// CredentialKindStaticToken is a long-lived bearer token an operator issues and rotates
	// manually. Its plaintext is shown exactly once.
	CredentialKindStaticToken CredentialKind = "static_token"
	// CredentialKindOAuthClient is an OAuth 2.0 client-credentials client. The client secret
	// is exchanged for a short-lived opaque access token; the secret itself is never a bearer
	// token.
	CredentialKindOAuthClient CredentialKind = "oauth_client"
)

// IsKnown reports whether the kind is declared by the contract.
func (k CredentialKind) IsKnown() bool {
	switch k {
	case CredentialKindStaticToken, CredentialKindOAuthClient:
		return true
	default:
		return false
	}
}

// CredentialStatus is the persisted lifecycle state.
type CredentialStatus string

// Declared credential states. Revocation is terminal; expiry is derived from ExpiresAt so a
// credential does not need a background sweep to become unusable.
const (
	CredentialStatusActive  CredentialStatus = "active"
	CredentialStatusRevoked CredentialStatus = "revoked"
)

// IsKnown reports whether the status is declared by the contract.
func (s CredentialStatus) IsKnown() bool {
	switch s {
	case CredentialStatusActive, CredentialStatusRevoked:
		return true
	default:
		return false
	}
}

// CredentialSecretPurpose separates the three values that are hashed in the same table.
//
// A static token must never authenticate as a client secret or an access token, so the purpose
// is part of every lookup rather than an untrusted hint.
type CredentialSecretPurpose string

// Declared secret purposes.
const (
	CredentialSecretPurposeStaticToken  CredentialSecretPurpose = "static_token"
	CredentialSecretPurposeClientSecret CredentialSecretPurpose = "client_secret"
	CredentialSecretPurposeAccessToken  CredentialSecretPurpose = "access_token"
)

// IsKnown reports whether the purpose is declared by the contract.
func (p CredentialSecretPurpose) IsKnown() bool {
	switch p {
	case CredentialSecretPurposeStaticToken, CredentialSecretPurposeClientSecret, CredentialSecretPurposeAccessToken:
		return true
	default:
		return false
	}
}

// CredentialSecret is one hash-only secret row.
//
// Hash is the lowercase SHA-256 hex digest of the presented value; Fingerprint is a short
// digest prefix safe to display and audit. Neither field can be reversed into a usable token.
type CredentialSecret struct {
	Hash        string
	Fingerprint string
	Purpose     CredentialSecretPurpose
	CreatedAt   Timestamp
	// NotAfter bounds a rotated client secret's overlap window or an access token's lifetime.
	// Nil means the credential's own expiry is the only bound.
	NotAfter  *Timestamp
	RevokedAt *Timestamp
}

// UsableAt reports whether the secret may authenticate at the given instant.
func (s CredentialSecret) UsableAt(now Timestamp) bool {
	if s.RevokedAt != nil {
		return false
	}
	if !s.Purpose.IsKnown() {
		return false
	}
	if !isSHA256Hex(s.Hash) {
		return false
	}
	if s.NotAfter != nil && !now.Before(*s.NotAfter) {
		return false
	}
	return true
}

// AgentCredential is the durable credential record. Secrets are hash-only rows attached to it.
type AgentCredential struct {
	ID       CredentialID
	AgentID  AgentIdentityID
	Kind     CredentialKind
	Name     string
	Status   CredentialStatus
	ClientID string
	// Issuer binds an OAuth client credential to the FleetOps issuer it was created for.
	// A token request must name the same issuer; a static token carries no issuer.
	Issuer string
	// ExpiresAt is nil for a permanent credential. A non-nil instant is exclusive: at that
	// instant the credential no longer authenticates.
	ExpiresAt *Timestamp
	CreatedBy UserID
	CreatedAt Timestamp
	UpdatedAt Timestamp
	RevokedAt *Timestamp
	// RevocationReason is a stable code, never free-form text.
	RevocationReason string
	// RemindedAt records the last expiry reminder so a sweeper does not repeat it.
	RemindedAt      *Timestamp
	SecretRotatedAt *Timestamp
	Secrets         []CredentialSecret
}

// ActiveAt reports whether the credential is active and unexpired at the given instant.
//
// Revocation is checked here rather than only at the token hash lookup so a credential whose
// secret rows are incomplete cannot be used by accident.
func (c AgentCredential) ActiveAt(now Timestamp) bool {
	if c.Status != CredentialStatusActive || c.RevokedAt != nil {
		return false
	}
	if c.Kind == "" || !c.Kind.IsKnown() {
		return false
	}
	if c.Kind == CredentialKindOAuthClient && (strings.TrimSpace(c.ClientID) == "" || strings.TrimSpace(c.Issuer) == "") {
		return false
	}
	if c.Kind == CredentialKindStaticToken && (c.ClientID != "" || c.Issuer != "") {
		return false
	}
	if c.ExpiresAt != nil && !now.Before(*c.ExpiresAt) {
		return false
	}
	return true
}

// ValidateAt rejects a credential record that could not have been produced by the service.
func (c AgentCredential) ValidateAt(now Timestamp) error {
	if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.AgentID) == "" {
		return errors.New("credential id and agent id are required")
	}
	if !c.Kind.IsKnown() {
		return fmt.Errorf("undeclared credential kind %q", c.Kind)
	}
	if !c.Status.IsKnown() {
		return fmt.Errorf("undeclared credential status %q", c.Status)
	}
	if err := validateCredentialName(c.Name); err != nil {
		return err
	}
	if c.Kind == CredentialKindOAuthClient {
		if strings.TrimSpace(c.ClientID) == "" || len(c.ClientID) > 128 {
			return errors.New("an OAuth client credential requires a client id")
		}
		if err := validateCredentialIssuer(c.Issuer); err != nil {
			return err
		}
	} else if c.ClientID != "" || c.Issuer != "" {
		return errors.New("a static token must not carry a client id or issuer")
	}
	if strings.TrimSpace(c.CreatedBy) == "" {
		return errors.New("credential creator is required")
	}
	if c.CreatedAt.IsZero() || c.UpdatedAt.IsZero() {
		return errors.New("credential timestamps are required")
	}
	if c.ExpiresAt != nil && !c.ExpiresAt.After(c.CreatedAt) {
		return errors.New("credential expiry must be after its creation")
	}
	if c.ExpiresAt != nil && !c.ExpiresAt.After(now) && c.Status == CredentialStatusActive {
		return errors.New("an active credential cannot already be expired")
	}
	if c.Status == CredentialStatusRevoked && c.RevokedAt == nil {
		return errors.New("a revoked credential requires a revocation instant")
	}
	if c.Status == CredentialStatusActive && c.RevokedAt != nil {
		return errors.New("an active credential must not carry a revocation instant")
	}
	if len(c.RevocationReason) > 256 {
		return errors.New("credential revocation reason is too long")
	}
	if len(c.Secrets) == 0 {
		return errors.New("a credential requires at least one secret")
	}
	for _, secret := range c.Secrets {
		if err := secret.Validate(); err != nil {
			return err
		}
		switch c.Kind {
		case CredentialKindStaticToken:
			if secret.Purpose != CredentialSecretPurposeStaticToken {
				return errors.New("a static token credential requires a static-token secret")
			}
		case CredentialKindOAuthClient:
			if secret.Purpose == CredentialSecretPurposeStaticToken {
				return errors.New("an OAuth client credential must not carry a static-token secret")
			}
		}
	}
	return nil
}

// Validate checks one secret row.
func (s CredentialSecret) Validate() error {
	if !isSHA256Hex(s.Hash) {
		return errors.New("credential secret hash must be lowercase SHA-256 hex")
	}
	if len(s.Fingerprint) < 8 || len(s.Fingerprint) > 64 {
		return errors.New("credential secret fingerprint is out of range")
	}
	if !s.Purpose.IsKnown() {
		return fmt.Errorf("undeclared credential secret purpose %q", s.Purpose)
	}
	if s.CreatedAt.IsZero() {
		return errors.New("credential secret creation instant is required")
	}
	if s.NotAfter != nil && !s.NotAfter.After(s.CreatedAt) {
		return errors.New("credential secret expiry must be after its creation")
	}
	return nil
}

// validateCredentialName bounds operator-facing labels. Control characters are refused because
// the label is rendered in the Web console and included in audit detail.
func validateCredentialName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > 128 {
		return errors.New("credential name must be between 1 and 128 characters")
	}
	for _, char := range trimmed {
		if char < 0x20 || char == 0x7f {
			return errors.New("credential name must not contain control characters")
		}
	}
	return nil
}

// validateCredentialIssuer bounds the issuer string. It is a stable instance identifier, not
// free-form prose: control characters and whitespace at either edge are refused.
func validateCredentialIssuer(issuer string) error {
	trimmed := strings.TrimSpace(issuer)
	if trimmed == "" || len(trimmed) > 256 || trimmed != issuer {
		return errors.New("credential issuer must be between 1 and 256 characters without surrounding whitespace")
	}
	for _, char := range trimmed {
		if char < 0x20 || char == 0x7f {
			return errors.New("credential issuer must not contain control characters")
		}
	}
	return nil
}

// isSHA256Hex reports whether value is a lowercase 64-character SHA-256 digest.
func isSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, char := range value {
		switch {
		case char >= '0' && char <= '9':
		case char >= 'a' && char <= 'f':
		default:
			return false
		}
	}
	return true
}

// CredentialExpiryDays are the preset lifetimes the contract publishes. A custom expiry or a
// permanent credential is expressed separately, never by inventing another preset.
var CredentialExpiryDays = []int{30, 90, 180, 365}

// CredentialExpiryFromDays returns the exclusive expiry instant for a preset lifetime.
func CredentialExpiryFromDays(days int, now Timestamp) (Timestamp, bool) {
	for _, candidate := range CredentialExpiryDays {
		if candidate == days {
			return now.Add(time.Duration(days) * 24 * time.Hour), true
		}
	}
	return Timestamp{}, false
}

// Audit actions owned by this surface. They are stable values: audit detail is queried and
// redacted by action prefix, so renaming one is a migration, not a refactor.
const (
	AuditActionCredentialCreated  = "mcp.credential.created"
	AuditActionCredentialRotated  = "mcp.credential.rotated"
	AuditActionCredentialRevoked  = "mcp.credential.revoked"
	AuditActionCredentialExpiring = "mcp.credential.expiring"
)
