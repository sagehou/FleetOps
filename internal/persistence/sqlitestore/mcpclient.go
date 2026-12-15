package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// mcpClientConfigRepo stores MCP client configuration records (#39).
//
// The repository stores metadata only: the generated entry is rendered on read and the credential
// lives in the operator's keystore, so no column can hold a credential value.
type mcpClientConfigRepo struct {
	r *repos
}

var _ persistence.MCPClientConfigRepository = (*mcpClientConfigRepo)(nil)

// ListMCPClientConfigs returns one owner's records ordered by alias.
func (m *mcpClientConfigRepo) ListMCPClientConfigs(ctx context.Context,
	ownerID domain.UserID) ([]domain.MCPClientConfig, error) {
	if ownerID == "" {
		return nil, fmt.Errorf("%w: an owner id is required", persistence.ErrInvalidRecord)
	}
	const query = `
SELECT id, owner_user_id, alias, profile, endpoint, auth_kind, credential_ref, scopes,
       contract_version, created_at, updated_at
  FROM mcp_client_configs
 WHERE owner_user_id = ?
 ORDER BY alias ASC`
	rows, err := m.r.read().QueryContext(ctx, query, ownerID)
	if err != nil {
		return nil, fmt.Errorf("list MCP client configs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	records := make([]domain.MCPClientConfig, 0)
	for rows.Next() {
		record, scanErr := scanMCPClientConfig(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list MCP client configs: %w", err)
	}
	return records, nil
}

// GetMCPClientConfig returns one owner's record.
func (m *mcpClientConfigRepo) GetMCPClientConfig(ctx context.Context,
	ownerID domain.UserID, alias string) (domain.MCPClientConfig, error) {
	if ownerID == "" || alias == "" {
		return domain.MCPClientConfig{}, fmt.Errorf("%w: an owner id and alias are required",
			persistence.ErrInvalidRecord)
	}
	const query = `
SELECT id, owner_user_id, alias, profile, endpoint, auth_kind, credential_ref, scopes,
       contract_version, created_at, updated_at
  FROM mcp_client_configs
 WHERE owner_user_id = ? AND alias = ?`
	record, err := scanMCPClientConfig(m.r.read().QueryRowContext(ctx, query, ownerID, alias))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.MCPClientConfig{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.MCPClientConfig{}, err
	}
	return record, nil
}

// UpsertMCPClientConfig inserts or replaces the record of one (owner, alias).
func (m *mcpClientConfigRepo) UpsertMCPClientConfig(ctx context.Context,
	record domain.MCPClientConfig) error {
	if record.ID == "" || record.OwnerUserID == "" || record.Alias == "" {
		return fmt.Errorf("%w: an id, owner and alias are required", persistence.ErrInvalidRecord)
	}
	scopes, err := marshalJSON(record.Scopes, "[]")
	if err != nil {
		return err
	}
	const statement = `
INSERT INTO mcp_client_configs (
    id, owner_user_id, alias, profile, endpoint, auth_kind, credential_ref, scopes,
    contract_version, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (owner_user_id, alias) DO UPDATE SET
    profile = excluded.profile,
    endpoint = excluded.endpoint,
    auth_kind = excluded.auth_kind,
    credential_ref = excluded.credential_ref,
    scopes = excluded.scopes,
    contract_version = excluded.contract_version,
    updated_at = excluded.updated_at`
	return m.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, execErr := tx.ExecContext(ctx, statement,
			record.ID,
			record.OwnerUserID,
			record.Alias,
			record.Profile,
			record.Endpoint,
			record.AuthKind,
			record.CredentialRef,
			scopes,
			record.ContractVersion,
			formatTime(record.CreatedAt),
			formatTime(record.UpdatedAt),
		)
		if execErr != nil {
			return fmt.Errorf("save MCP client config: %w", execErr)
		}
		return nil
	})
}

// DeleteMCPClientConfig removes one owner's record. A missing row is not an error.
func (m *mcpClientConfigRepo) DeleteMCPClientConfig(ctx context.Context,
	ownerID domain.UserID, alias string) error {
	if ownerID == "" || alias == "" {
		return fmt.Errorf("%w: an owner id and alias are required", persistence.ErrInvalidRecord)
	}
	const statement = `DELETE FROM mcp_client_configs WHERE owner_user_id = ? AND alias = ?`
	return m.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		if _, err := tx.ExecContext(ctx, statement, ownerID, alias); err != nil {
			return fmt.Errorf("delete MCP client config: %w", err)
		}
		return nil
	})
}

// scanMCPClientConfig reads one row.
func scanMCPClientConfig(row rowScanner) (domain.MCPClientConfig, error) {
	var (
		record    domain.MCPClientConfig
		rawScopes string
		createdAt string
		updatedAt string
	)
	err := row.Scan(
		&record.ID,
		&record.OwnerUserID,
		&record.Alias,
		&record.Profile,
		&record.Endpoint,
		&record.AuthKind,
		&record.CredentialRef,
		&rawScopes,
		&record.ContractVersion,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.MCPClientConfig{}, err
		}
		return domain.MCPClientConfig{}, fmt.Errorf("read MCP client config: %w", err)
	}
	if err := unmarshalJSON(rawScopes, &record.Scopes); err != nil {
		return domain.MCPClientConfig{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	created, err := parseTime(createdAt)
	if err != nil {
		return domain.MCPClientConfig{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	updated, err := parseTime(updatedAt)
	if err != nil {
		return domain.MCPClientConfig{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	record.CreatedAt = created
	record.UpdatedAt = updated
	return record, nil
}
