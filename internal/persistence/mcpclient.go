package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// MCPClientConfigRepository stores the MCP client configuration records owned by Issue #39.
//
// It stores metadata only. The generated client entry is rendered on read, and the credential is
// kept in the operator's keystore, so no column of this repository can leak a credential value or
// a plaintext client configuration.
type MCPClientConfigRepository interface {
	// ListMCPClientConfigs returns one owner's records ordered by alias.
	ListMCPClientConfigs(ctx context.Context, ownerID domain.UserID) ([]domain.MCPClientConfig, error)
	// GetMCPClientConfig returns one owner's record. A record of another owner is not visible,
	// so the caller cannot use this method to probe for another account's aliases.
	GetMCPClientConfig(ctx context.Context, ownerID domain.UserID, alias string) (domain.MCPClientConfig, error)
	// UpsertMCPClientConfig inserts or replaces the record identified by (owner, alias). The
	// caller supplies the identifier; a replacement keeps the original creation instant so the
	// record reads as an update rather than a new installation.
	UpsertMCPClientConfig(ctx context.Context, record domain.MCPClientConfig) error
	// DeleteMCPClientConfig removes one owner's record. A missing row is not an error.
	DeleteMCPClientConfig(ctx context.Context, ownerID domain.UserID, alias string) error
}
