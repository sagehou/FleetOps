package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// CredentialRepository stores MCP Agent credentials and hash-only secret rows (Issue #37).
//
// The repository never sees a plaintext credential. The service hashes a presented value and
// passes the digest; a read that finds a row returns only metadata, so a leaked database cannot
// be replayed against the endpoint.
//
// Every write method must run in the caller's transaction when the caller is also appending an
// audit event. The repository joins the active write transaction rather than opening a second one.
type CredentialRepository interface {
	// CreateCredential inserts the credential and its first secret atomically.
	CreateCredential(ctx context.Context, credential domain.AgentCredential) error
	// GetCredential returns one credential with its current and retained secret rows.
	GetCredential(ctx context.Context, id domain.CredentialID) (domain.AgentCredential, error)
	// GetCredentialByClientID resolves an OAuth client by its public client identifier.
	GetCredentialByClientID(ctx context.Context, clientID string) (domain.AgentCredential, error)
	// ListCredentials returns every credential for one Agent, newest first.
	ListCredentials(ctx context.Context, agentID domain.AgentIdentityID) ([]domain.AgentCredential, error)
	// FindSecret resolves a presented value by its SHA-256 digest. It returns the credential
	// that owns the secret so the caller can re-check its status and expiry. A revoked or
	// expired secret is not returned. The caller still resolves the Agent identity and its
	// current authorization; the row is not an authorization snapshot.
	FindSecret(ctx context.Context, hash string, now domain.Timestamp) (domain.CredentialSecret, domain.AgentCredential, error)
	// RotateSecret revokes every older secret, moves the current one into a bounded overlap when
	// previousNotAfter is non-nil, and inserts the new secret in one transaction.
	RotateSecret(ctx context.Context, id domain.CredentialID, rotation CredentialRotation) (domain.AgentCredential, error)
	// RevokeCredential marks the credential and every attached secret revoked in one transaction.
	RevokeCredential(ctx context.Context, id domain.CredentialID, reason string, now domain.Timestamp) (domain.AgentCredential, error)
	// InsertSecret adds one access-token row. It does not change the credential's update time:
	// issuing a short-lived token is not a credential lifecycle change.
	InsertSecret(ctx context.Context, id domain.CredentialID, secret domain.CredentialSecret) error
	// DeleteExpiredSecrets bounds the access-token row count. It returns the number removed.
	DeleteExpiredSecrets(ctx context.Context, before domain.Timestamp) (int64, error)
	// ListCredentialsDueForReminder returns active, expiring credentials whose reminder has not
	// been sent. The window is inclusive at the start and exclusive at the end.
	ListCredentialsDueForReminder(ctx context.Context, from, to domain.Timestamp) ([]domain.AgentCredential, error)
	// ListOAuthCredentialsDueForRotation returns active OAuth clients whose current secret was
	// created at or before before. The caller performs the rotation and overlap selection.
	ListOAuthCredentialsDueForRotation(ctx context.Context, now, before domain.Timestamp) ([]domain.AgentCredential, error)
	// MarkCredentialReminderSent records that a reminder was delivered.
	MarkCredentialReminderSent(ctx context.Context, id domain.CredentialID, at domain.Timestamp) error
}

// CredentialRotation is one atomic secret replacement.
type CredentialRotation struct {
	NewSecret domain.CredentialSecret
	// PreviousNotAfter is the end of the old secret's overlap window. Nil revokes the old
	// secret immediately, which is the static-token rule.
	PreviousNotAfter *domain.Timestamp
	// At is the lifecycle instant recorded on the credential and the retired secrets.
	At domain.Timestamp
}
