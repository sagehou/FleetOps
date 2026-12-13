package app

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// CredentialService is the MCP Agent credential application surface (Issue #37).
//
// The service owns credential lifecycle and OAuth client-credentials exchange. It never returns
// a stored secret: a plaintext value is presented exactly once at creation or rotation, and the
// Control Plane keeps only a digest. Bearer authentication resolves the current Agent identity and
// authorization on every request, so a credential is never an authorization snapshot.
type CredentialService interface {
	// ListCredentials returns the credentials attached to one Agent. It never includes a
	// presented value.
	ListCredentials(ctx context.Context, actor Actor, agentID domain.AgentIdentityID) ([]domain.AgentCredential, error)
	// CreateCredential issues a static token or OAuth client. Secret is populated exactly once.
	CreateCredential(ctx context.Context, actor Actor, input CredentialCreateInput) (CredentialIssued, error)
	// RotateCredential replaces the active secret. A static token's old value stops
	// immediately; an OAuth client secret keeps a bounded overlap window.
	RotateCredential(ctx context.Context, actor Actor, agentID domain.AgentIdentityID, credentialID domain.CredentialID) (CredentialIssued, error)
	// RevokeCredential is terminal and effective on the next request.
	RevokeCredential(ctx context.Context, actor Actor, agentID domain.AgentIdentityID, credentialID domain.CredentialID, reason string) (domain.AgentCredential, error)
	// IssueClientCredentialsToken exchanges an OAuth client id and secret, bound to the named
	// issuer, for a short-lived opaque access token. The client id/secret are never accepted
	// as bearer tokens.
	IssueClientCredentialsToken(ctx context.Context, issuer, clientID, clientSecret string) (OAuthAccessToken, error)
	// RotateClientSecret is the client-authenticated rotation path. The current secret proves
	// possession, so an automation client can rotate itself without a human session.
	RotateClientSecret(ctx context.Context, issuer, clientID, clientSecret string) (CredentialIssued, error)
}

// CredentialCreateInput is a validated credential request. Exactly one expiry form is set:
// ExpiresInDays for a preset, ExpiresAt for a custom instant, or Permanent.
type CredentialCreateInput struct {
	AgentID domain.AgentIdentityID
	Kind    domain.CredentialKind
	Name    string
	// Issuer binds an OAuth client; an empty value uses the instance issuer. A static token
	// must not set it.
	Issuer        string
	ExpiresInDays int
	ExpiresAt     *domain.Timestamp
	Permanent     bool
}

// CredentialIssued is the one-time presentation of a newly created or rotated secret.
//
// PreviousSecretExpiresAt is set only for an OAuth client rotation; after that instant the old
// client secret no longer exchanges for an access token.
type CredentialIssued struct {
	Credential              domain.AgentCredential
	Secret                  string
	ClientID                string
	PreviousSecretExpiresAt *domain.Timestamp
}

// OAuthAccessToken is one client-credentials exchange result. It is an opaque bearer value: the
// response never carries a refresh token, a scope or the client secret.
type OAuthAccessToken struct {
	AccessToken string
	TokenType   string
	ExpiresIn   int
}
