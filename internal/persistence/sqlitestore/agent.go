package sqlitestore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// agentRepo stores Agent identities and their capabilities.
//
// The identity row and its capability rows are written together: an identity without its grants
// would authenticate into an empty permission set, which is a confusing failure mode rather than a
// safe default.
type agentRepo struct {
	r *repos
}

var _ persistence.AgentRepository = (*agentRepo)(nil)

const agentColumns = `id, node_id, display_name, status, key_algorithm, public_key_fingerprint,
	public_key, key_created_at, rotation_due_at, agent_version, last_seen_at, revoked_at,
	revocation_reason, owning_user_id, created_at, updated_at`

// agentRow is the scanned identity tuple.
type agentRow struct {
	id               string
	nodeID           string
	displayName      string
	status           string
	keyAlgorithm     string
	fingerprint      string
	publicKey        string
	keyCreatedAt     string
	rotationDueAt    sql.NullString
	agentVersion     string
	lastSeenAt       sql.NullString
	revokedAt        sql.NullString
	revocationReason string
	owningUserID     string
	createdAt        string
	updatedAt        string
}

// scanAgent reads one identity row.
func scanAgent(row *sql.Row) (domain.AgentIdentity, error) {
	var scanned agentRow
	if err := row.Scan(&scanned.id, &scanned.nodeID, &scanned.displayName, &scanned.status,
		&scanned.keyAlgorithm, &scanned.fingerprint, &scanned.publicKey, &scanned.keyCreatedAt,
		&scanned.rotationDueAt, &scanned.agentVersion, &scanned.lastSeenAt, &scanned.revokedAt,
		&scanned.revocationReason, &scanned.owningUserID, &scanned.createdAt,
		&scanned.updatedAt); err != nil {
		return domain.AgentIdentity{}, err
	}
	return hydrateAgent(scanned)
}

// hydrateAgent rebuilds an identity through the domain hydrator.
func hydrateAgent(scanned agentRow) (domain.AgentIdentity, error) {
	identity, err := domain.HydrateAgentIdentity(scanned.id, domain.AgentIdentityStatus(scanned.status),
		scanned.nodeID, scanned.fingerprint, domain.AgentKeyAlgorithm(scanned.keyAlgorithm))
	if err != nil {
		return domain.AgentIdentity{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	identity.DisplayName = scanned.displayName
	identity.PublicKey = scanned.publicKey
	identity.AgentVersion = scanned.agentVersion
	identity.RevocationReason = scanned.revocationReason
	identity.OwningUserID = scanned.owningUserID
	keyCreated, err := parseTime(scanned.keyCreatedAt)
	if err != nil {
		return domain.AgentIdentity{}, err
	}
	created, err := parseTime(scanned.createdAt)
	if err != nil {
		return domain.AgentIdentity{}, err
	}
	updated, err := parseTime(scanned.updatedAt)
	if err != nil {
		return domain.AgentIdentity{}, err
	}
	rotationDue, err := parseTimePtr(scanned.rotationDueAt)
	if err != nil {
		return domain.AgentIdentity{}, err
	}
	lastSeen, err := parseTimePtr(scanned.lastSeenAt)
	if err != nil {
		return domain.AgentIdentity{}, err
	}
	revoked, err := parseTimePtr(scanned.revokedAt)
	if err != nil {
		return domain.AgentIdentity{}, err
	}
	identity.KeyCreatedAt = keyCreated
	identity.CreatedAt = created
	identity.UpdatedAt = updated
	identity.RotationDueAt = rotationDue
	identity.LastSeenAt = lastSeen
	identity.RevokedAt = revoked
	return *identity, nil
}

// CreateAgentIdentity inserts an identity and its capabilities atomically.
func (a *agentRepo) CreateAgentIdentity(ctx context.Context, identity domain.AgentIdentity, owningUserID domain.UserID) error {
	if identity.ID == "" || identity.NodeID == "" {
		return fmt.Errorf("%w: agent identity id and node id are required", persistence.ErrInvalidRecord)
	}
	if owningUserID == "" {
		return fmt.Errorf("%w: an agent identity requires its owning user", persistence.ErrInvalidRecord)
	}
	if !contract.AgentIdentityLifecycleIsKnown(identity.Status()) {
		return fmt.Errorf("%w: undeclared agent identity status %q", persistence.ErrInvalidRecord, identity.Status())
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		statement := `INSERT INTO agent_identities ` + agentInsertColumns() + `
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		if _, err := tx.ExecContext(ctx, statement, identity.ID, identity.NodeID, identity.DisplayName,
			string(identity.Status()), string(identity.KeyAlgorithm), identity.PublicKeyFingerprint,
			identity.PublicKey, formatTime(identity.KeyCreatedAt), formatTimePtr(identity.RotationDueAt),
			identity.AgentVersion, formatTimePtr(identity.LastSeenAt), formatTimePtr(identity.RevokedAt),
			identity.RevocationReason, owningUserID, formatTime(identity.CreatedAt),
			formatTime(identity.UpdatedAt)); err != nil {
			return err
		}
		// Record the active public key in the append-only history table. A keyed identity
		// without this row could not be verified by #30 after a rotation, so it is part of
		// the same insert transaction rather than a best-effort follow-up.
		if identity.PublicKey != "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO agent_identity_keys
				(agent_id, fingerprint, algorithm, public_key, status, created_at)
				VALUES (?, ?, ?, ?, 'active', ?)`, identity.ID, identity.PublicKeyFingerprint,
				string(identity.KeyAlgorithm), identity.PublicKey, formatTime(identity.CreatedAt)); err != nil {
				return err
			}
		}
		for _, capability := range identity.Capabilities {
			if err := insertCapability(ctx, tx, identity.ID, capability, identity.CreatedAt); err != nil {
				return err
			}
		}
		return nil
	})
}

// agentInsertColumns lists the insert target columns for agent_identities.
func agentInsertColumns() string {
	return `(id, node_id, display_name, status, key_algorithm, public_key_fingerprint,
		public_key, key_created_at, rotation_due_at, agent_version, last_seen_at, revoked_at,
		revocation_reason, owning_user_id, created_at, updated_at)`
}

// insertCapability writes one granted capability, including its scope and constraints.
//
// The scope and constraints are stored as JSON because their shape is a typed nested structure in
// the contract; flattening it into columns would create a second schema for the same data.
//
// Both are persisted rather than defaulted. A granted capability without its scope would widen to
// every resource the kind allows, and without its constraints would lose the limits the operator
// set - Issue #31 computes "the Agent never exceeds its owning user" from exactly these two values,
// so dropping them would make that check vacuous instead of failing it.
func insertCapability(ctx context.Context, tx dbTX, agentID domain.AgentIdentityID, capability domain.AgentCapability, at domain.Timestamp) error {
	if !isKnownCapabilityKind(capability.Kind) {
		return fmt.Errorf("%w: undeclared agent capability %q", persistence.ErrInvalidRecord, capability.Kind)
	}
	for _, scope := range capability.Scope {
		if !isKnownScopeType(scope.Type) {
			return fmt.Errorf("%w: undeclared resource scope type %q", persistence.ErrInvalidRecord, scope.Type)
		}
		if scope.Type != contract.ScopeTypeInstance && scope.ID == "" {
			return fmt.Errorf("%w: scope %q requires a resource identifier", persistence.ErrInvalidRecord, scope.Type)
		}
	}
	scopes, err := marshalJSON(capability.Scope, "[]")
	if err != nil {
		return err
	}
	constraints, err := marshalJSON(capability.Constraints, "{}")
	if err != nil {
		return err
	}
	statement := `INSERT INTO agent_capabilities (agent_id, kind, status, scopes, constraints, granted_at, updated_at)
		VALUES (?, ?, 'granted', ?, ?, ?, ?)`
	_, execErr := tx.ExecContext(ctx, statement, agentID, string(capability.Kind), scopes, constraints,
		formatTime(at), formatTime(at))
	return execErr
}

// isKnownScopeType reports whether a scope type is declared by the contract.
func isKnownScopeType(kind domain.ScopeType) bool {
	for _, candidate := range contract.ScopeTypeValues {
		if candidate == kind {
			return true
		}
	}
	return false
}

func isKnownCapabilityKind(kind domain.AgentCapabilityKind) bool {
	for _, candidate := range contract.AgentCapabilityKindValues {
		if candidate == kind {
			return true
		}
	}
	return false
}

// GetAgentIdentity returns one identity with its capabilities.
func (a *agentRepo) GetAgentIdentity(ctx context.Context, id domain.AgentIdentityID) (domain.AgentIdentity, error) {
	if id == "" {
		return domain.AgentIdentity{}, fmt.Errorf("%w: agent identity id is required", persistence.ErrInvalidRecord)
	}
	query := "SELECT " + agentColumns + " FROM agent_identities WHERE id = ?"
	identity, err := scanAgent(a.r.read().QueryRowContext(ctx, query, id))
	if err != nil {
		return domain.AgentIdentity{}, mapError(err)
	}
	capabilities, err := loadCapabilities(ctx, a.r.read(), id)
	if err != nil {
		return domain.AgentIdentity{}, err
	}
	identity.Capabilities = capabilities
	return identity, nil
}

// loadCapabilities reads the granted capabilities of one identity, with their scope and constraints.
func loadCapabilities(ctx context.Context, handle dbTX, id domain.AgentIdentityID) ([]domain.AgentCapability, error) {
	rows, err := handle.QueryContext(ctx,
		"SELECT kind, scopes, constraints FROM agent_capabilities WHERE agent_id = ? AND status = 'granted' ORDER BY kind", id)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	var capabilities []domain.AgentCapability
	for rows.Next() {
		var (
			kind      string
			scopesRaw string
			consRaw   string
		)
		if err := rows.Scan(&kind, &scopesRaw, &consRaw); err != nil {
			return nil, mapError(err)
		}
		if err := ensureKnown(isKnownCapabilityKind(domain.AgentCapabilityKind(kind)), "agent capability", kind); err != nil {
			return nil, err
		}
		capability := domain.AgentCapability{Kind: domain.AgentCapabilityKind(kind)}
		if err := decodeJSON(scopesRaw, "[]", &capability.Scope); err != nil {
			return nil, err
		}
		for _, scope := range capability.Scope {
			if err := ensureKnown(isKnownScopeType(scope.Type), "resource scope type", string(scope.Type)); err != nil {
				return nil, err
			}
		}
		if err := decodeJSON(consRaw, "{}", &capability.Constraints); err != nil {
			return nil, err
		}
		capabilities = append(capabilities, capability)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return capabilities, nil
}

// SetAgentCapabilities replaces the identity's capability grants atomically.
//
// The replacement is a delete followed by one insert per capability inside a single write
// transaction, so a reader never observes an identity with a partially applied grant set. A
// revoked capability is removed by the same write; there is no second source of truth.
func (a *agentRepo) SetAgentCapabilities(ctx context.Context, id domain.AgentIdentityID, capabilities []domain.AgentCapability, _ domain.UserID, now domain.Timestamp) error {
	if id == "" {
		return fmt.Errorf("%w: agent identity id is required", persistence.ErrInvalidRecord)
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM agent_capabilities WHERE agent_id = ?`, id); err != nil {
			return err
		}
		for _, capability := range capabilities {
			if err := insertCapability(ctx, tx, id, capability, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// UpdateAgentIdentity persists an identity's mutable fields.
func (a *agentRepo) UpdateAgentIdentity(ctx context.Context, identity domain.AgentIdentity) error {
	if identity.ID == "" {
		return fmt.Errorf("%w: agent identity id is required", persistence.ErrInvalidRecord)
	}
	if !contract.AgentIdentityLifecycleIsKnown(identity.Status()) {
		return fmt.Errorf("%w: undeclared agent identity status %q", persistence.ErrInvalidRecord, identity.Status())
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		statement := `UPDATE agent_identities SET display_name = ?, status = ?, key_algorithm = ?,
			public_key_fingerprint = ?, public_key = ?, rotation_due_at = ?, agent_version = ?,
			last_seen_at = ?, revoked_at = ?, revocation_reason = ?, updated_at = ? WHERE id = ?`
		result, err := tx.ExecContext(ctx, statement, identity.DisplayName, string(identity.Status()),
			string(identity.KeyAlgorithm), identity.PublicKeyFingerprint, identity.PublicKey,
			formatTimePtr(identity.RotationDueAt), identity.AgentVersion,
			formatTimePtr(identity.LastSeenAt), formatTimePtr(identity.RevokedAt),
			identity.RevocationReason, formatTime(identity.UpdatedAt), identity.ID)
		if err != nil {
			return err
		}
		return requireAffected(result, "agent identity", identity.ID)
	})
}

// HasActiveAgentForNode reports whether a node already has a non-revoked identity.
func (a *agentRepo) HasActiveAgentForNode(ctx context.Context, nodeID domain.NodeID) (bool, error) {
	if nodeID == "" {
		return false, fmt.Errorf("%w: node id is required", persistence.ErrInvalidRecord)
	}
	var count int
	err := a.r.read().QueryRowContext(ctx, `SELECT count(*) FROM agent_identities
		WHERE node_id = ? AND status <> 'revoked'`, nodeID).Scan(&count)
	if err != nil {
		return false, mapError(err)
	}
	return count > 0, nil
}

// RevokeAgentKeys marks every key of an identity that is not already revoked as revoked.
//
// A superseded key inside its overlap window is included: revocation is immediate and must not
// leave an old key able to verify a signature until its overlap expires.
func (a *agentRepo) RevokeAgentKeys(ctx context.Context, id domain.AgentIdentityID, now domain.Timestamp) error {
	if id == "" {
		return fmt.Errorf("%w: agent identity id is required", persistence.ErrInvalidRecord)
	}
	if now.IsZero() {
		now = a.r.store.clock.Now()
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `UPDATE agent_identity_keys
			SET status = 'revoked', revoked_at = ? WHERE agent_id = ? AND status <> 'revoked'`,
			formatTime(now), id)
		return err
	})
}

// RevokeAgentsForOwner revokes every identity owned by the account.
//
// Account deactivation is a system action, so it does not go through the identity state machine
// one row at a time: every non-revoked identity becomes revoked and every key is revoked in the
// same transaction. The number of identities changed is returned for the audit detail.
func (a *agentRepo) RevokeAgentsForOwner(ctx context.Context, ownerID domain.UserID, reason string, now domain.Timestamp) (int, error) {
	if ownerID == "" {
		return 0, fmt.Errorf("%w: owner user id is required", persistence.ErrInvalidRecord)
	}
	if now.IsZero() {
		now = a.r.store.clock.Now()
	}
	revoked := 0
	err := a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		if _, err := tx.ExecContext(ctx, `UPDATE agent_identity_keys
			SET status = 'revoked', revoked_at = ?
			WHERE status <> 'revoked' AND agent_id IN (
				SELECT id FROM agent_identities WHERE owning_user_id = ?
			)`, formatTime(now), ownerID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE agent_identities
			SET status = 'revoked', revoked_at = ?, updated_at = ?, revocation_reason = ?
			WHERE owning_user_id = ? AND status <> 'revoked'`,
			formatTime(now), formatTime(now), reason, ownerID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		revoked = int(count)
		return nil
	})
	return revoked, err
}

// ListAgentIdentityKeys returns the key history of one identity, oldest first.
func (a *agentRepo) ListAgentIdentityKeys(ctx context.Context, id domain.AgentIdentityID) ([]domain.AgentIdentityKey, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: agent identity id is required", persistence.ErrInvalidRecord)
	}
	rows, err := a.r.read().QueryContext(ctx, `SELECT fingerprint, algorithm, public_key, status,
			created_at, superseded_at, revoked_at, overlap_until
		FROM agent_identity_keys WHERE agent_id = ? ORDER BY created_at, fingerprint`, id)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	var keys []domain.AgentIdentityKey
	for rows.Next() {
		var (
			key          domain.AgentIdentityKey
			algorithm    string
			status       string
			createdAt    string
			supersededAt sql.NullString
			revokedAt    sql.NullString
			overlapUntil sql.NullString
		)
		if err := rows.Scan(&key.Fingerprint, &algorithm, &key.PublicKey, &status,
			&createdAt, &supersededAt, &revokedAt, &overlapUntil); err != nil {
			return nil, mapError(err)
		}
		key.AgentID = id
		key.Algorithm = domain.AgentKeyAlgorithm(algorithm)
		key.Status = domain.AgentKeyStatus(status)
		parsedCreated, parseErr := parseTime(createdAt)
		if parseErr != nil {
			return nil, parseErr
		}
		key.CreatedAt = parsedCreated
		if key.SupersededAt, parseErr = parseTimePtr(supersededAt); parseErr != nil {
			return nil, parseErr
		}
		if key.RevokedAt, parseErr = parseTimePtr(revokedAt); parseErr != nil {
			return nil, parseErr
		}
		if key.OverlapUntil, parseErr = parseTimePtr(overlapUntil); parseErr != nil {
			return nil, parseErr
		}
		if err := key.Validate(); err != nil {
			return nil, fmt.Errorf("%w: invalid agent key history: %w", persistence.ErrCorrupt, err)
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return keys, nil
}

// RotateAgentIdentityKey atomically supersedes the expected active key and inserts the new one.
//
// The compare-and-set on expectedFingerprint is the concurrency guard: two Agents or two
// operators racing the same rotation produce exactly one winner, and the loser sees a conflict
// instead of leaving two active keys in the history.
func (a *agentRepo) RotateAgentIdentityKey(ctx context.Context, id domain.AgentIdentityID,
	expectedFingerprint string, newKey domain.AgentIdentityKey, overlapUntil domain.Timestamp) error {
	if id == "" || expectedFingerprint == "" {
		return fmt.Errorf("%w: agent identity and expected key fingerprint are required", persistence.ErrInvalidRecord)
	}
	if newKey.AgentID != id || newKey.Status != domain.AgentKeyStatusActive || newKey.Fingerprint == "" {
		return fmt.Errorf("%w: a rotation requires a new active key for the same identity", persistence.ErrInvalidRecord)
	}
	if newKey.CreatedAt.IsZero() {
		newKey.CreatedAt = a.r.store.clock.Now()
	}
	if overlapUntil.IsZero() || !overlapUntil.After(newKey.CreatedAt) {
		return fmt.Errorf("%w: the overlap window must end after the new key is created", persistence.ErrInvalidRecord)
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `UPDATE agent_identity_keys
			SET status = 'superseded', superseded_at = ?, overlap_until = ?
			WHERE agent_id = ? AND fingerprint = ? AND status = 'active'`,
			formatTime(newKey.CreatedAt), formatTime(overlapUntil), id, expectedFingerprint)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fmt.Errorf("%w: the expected active key is no longer active", persistence.ErrConflict)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO agent_identity_keys
			(agent_id, fingerprint, algorithm, public_key, status, created_at, overlap_until)
			VALUES (?, ?, ?, ?, 'active', ?, NULL)`,
			id, newKey.Fingerprint, string(newKey.Algorithm), newKey.PublicKey, formatTime(newKey.CreatedAt))
		return err
	})
}

// ConsumeAuthorizationNonce records one nonce and reports whether it was new.
//
// The insert is the replay check. Expired rows for the same identity are pruned first, so the
// table stays bounded by the authorization window rather than growing with request volume.
func (a *agentRepo) ConsumeAuthorizationNonce(ctx context.Context, id domain.AgentIdentityID,
	nonce string, now, expiresAt domain.Timestamp) (bool, error) {
	if id == "" {
		return false, fmt.Errorf("%w: agent identity id is required", persistence.ErrInvalidRecord)
	}
	if len(nonce) < 16 || len(nonce) > 128 {
		return false, fmt.Errorf("%w: authorization nonce length is invalid", persistence.ErrInvalidRecord)
	}
	if now.IsZero() {
		now = a.r.store.clock.Now()
	}
	if expiresAt.IsZero() || !expiresAt.After(now) {
		return false, fmt.Errorf("%w: authorization nonce expiry is in the past", persistence.ErrInvalidRecord)
	}
	accepted := false
	err := a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM agent_authorization_nonces WHERE agent_id = ? AND expires_at <= ?`,
			id, formatTime(now)); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO agent_authorization_nonces
			(agent_id, nonce, expires_at, created_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (agent_id, nonce) DO NOTHING`,
			id, nonce, formatTime(expiresAt), formatTime(now))
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		accepted = affected == 1
		return nil
	})
	if err != nil {
		return false, mapError(err)
	}
	return accepted, nil
}

// ListAgentIdentities returns one page of identities.
func (a *agentRepo) ListAgentIdentities(ctx context.Context, filter persistence.AgentFilter, page persistence.Page) (persistence.AgentIdentityPage, error) {
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.AgentIdentityPage{}, err
	}
	query := strings.Builder{}
	query.WriteString("SELECT " + agentColumns + " FROM agent_identities WHERE 1 = 1")
	args := make([]any, 0, 6)
	if len(filter.Statuses) > 0 {
		query.WriteString(" AND status IN (" + placeholders(len(filter.Statuses)) + ")")
		for _, status := range filter.Statuses {
			if !contract.AgentIdentityLifecycleIsKnown(status) {
				return persistence.AgentIdentityPage{}, fmt.Errorf("%w: undeclared agent identity status %q", persistence.ErrInvalidRecord, status)
			}
			args = append(args, string(status))
		}
	}
	if filter.NodeID != nil {
		query.WriteString(" AND node_id = ?")
		args = append(args, *filter.NodeID)
	}
	if !filter.Unrestricted && (filter.Scoped || len(filter.AllowedNodeIDs) > 0 || len(filter.AllowedGroupIDs) > 0) {
		switch {
		case len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedGroupIDs) == 0:
			query.WriteString(" AND 0 = 1")
		default:
			query.WriteString(" AND (")
			if len(filter.AllowedNodeIDs) > 0 {
				query.WriteString("node_id IN (" + placeholders(len(filter.AllowedNodeIDs)) + ")")
				for _, nodeID := range filter.AllowedNodeIDs {
					args = append(args, nodeID)
				}
			}
			if len(filter.AllowedGroupIDs) > 0 {
				if len(filter.AllowedNodeIDs) > 0 {
					query.WriteString(" OR ")
				}
				query.WriteString("node_id IN (SELECT id FROM nodes WHERE node_group_id IN (" +
					placeholders(len(filter.AllowedGroupIDs)) + "))")
				for _, groupID := range filter.AllowedGroupIDs {
					args = append(args, groupID)
				}
			}
			query.WriteString(")")
		}
	}
	comparison, direction := orderDirection(page.Descending)
	if cursorKey != "" {
		query.WriteString(" AND id " + comparison + " ?")
		args = append(args, cursorKey)
	}
	query.WriteString(" ORDER BY id " + direction + " LIMIT ?")
	args = append(args, limit+1)

	rows, err := a.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.AgentIdentityPage{}, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]domain.AgentIdentity, 0, limit)
	for rows.Next() {
		var scanned agentRow
		if err := rows.Scan(&scanned.id, &scanned.nodeID, &scanned.displayName, &scanned.status,
			&scanned.keyAlgorithm, &scanned.fingerprint, &scanned.publicKey, &scanned.keyCreatedAt,
			&scanned.rotationDueAt, &scanned.agentVersion, &scanned.lastSeenAt, &scanned.revokedAt,
			&scanned.revocationReason, &scanned.owningUserID, &scanned.createdAt,
			&scanned.updatedAt); err != nil {
			return persistence.AgentIdentityPage{}, mapError(err)
		}
		identity, err := hydrateAgent(scanned)
		if err != nil {
			return persistence.AgentIdentityPage{}, err
		}
		items = append(items, identity)
	}
	if err := rows.Err(); err != nil {
		return persistence.AgentIdentityPage{}, mapError(err)
	}
	pageResult := persistence.AgentIdentityPage{Items: items}
	if len(items) > limit {
		pageResult.Items = items[:limit]
		pageResult.HasMore = true
		pageResult.NextCursor = encodeCursor(pageResult.Items[len(pageResult.Items)-1].ID)
	}
	return pageResult, nil
}

// CountAgentIdentitiesByStatus reports identity counts per state.
func (a *agentRepo) CountAgentIdentitiesByStatus(ctx context.Context) (map[domain.AgentIdentityStatus]int, error) {
	rows, err := a.r.read().QueryContext(ctx,
		"SELECT status, count(*) FROM agent_identities GROUP BY status")
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	counts := make(map[domain.AgentIdentityStatus]int, len(contract.AgentIdentityStatusValues))
	for rows.Next() {
		var (
			status string
			count  int
		)
		if err := rows.Scan(&status, &count); err != nil {
			return nil, mapError(err)
		}
		if err := ensureKnown(contract.AgentIdentityLifecycleIsKnown(domain.AgentIdentityStatus(status)), "agent identity status", status); err != nil {
			return nil, err
		}
		counts[domain.AgentIdentityStatus(status)] = count
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return counts, nil
}

// GetAgentKeyRotation returns the accepted rotation for one Idempotency-Key.
func (a *agentRepo) GetAgentKeyRotation(ctx context.Context, id domain.AgentIdentityID,
	idempotencyKey string) (domain.AgentKeyRotation, error) {
	if id == "" || idempotencyKey == "" {
		return domain.AgentKeyRotation{}, fmt.Errorf("%w: agent identity and idempotency key are required", persistence.ErrInvalidRecord)
	}
	var (
		rotation     domain.AgentKeyRotation
		overlapUntil string
		createdAt    string
	)
	err := a.r.read().QueryRowContext(ctx, `SELECT new_fingerprint, superseded_fingerprint,
			overlap_until, created_at FROM agent_key_rotations
		WHERE agent_id = ? AND idempotency_key = ?`, id, idempotencyKey).Scan(
		&rotation.NewFingerprint, &rotation.SupersededFingerprint, &overlapUntil, &createdAt)
	if err != nil {
		return domain.AgentKeyRotation{}, mapError(err)
	}
	rotation.AgentID = id
	rotation.IdempotencyKey = idempotencyKey
	parsed, err := parseTime(overlapUntil)
	if err != nil {
		return domain.AgentKeyRotation{}, err
	}
	rotation.OverlapUntil = parsed
	parsed, err = parseTime(createdAt)
	if err != nil {
		return domain.AgentKeyRotation{}, err
	}
	rotation.CreatedAt = parsed
	if err := rotation.Validate(); err != nil {
		return domain.AgentKeyRotation{}, fmt.Errorf("%w: invalid key rotation record: %w", persistence.ErrCorrupt, err)
	}
	return rotation, nil
}

// CreateAgentKeyRotation records an accepted rotation. The composite primary key is the
// concurrency guard for two requests that somehow reached the write path with the same key.
func (a *agentRepo) CreateAgentKeyRotation(ctx context.Context, rotation domain.AgentKeyRotation) error {
	if err := rotation.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO agent_key_rotations
			(agent_id, idempotency_key, new_fingerprint, superseded_fingerprint, overlap_until, created_at)
			VALUES (?, ?, ?, ?, ?, ?)`,
			rotation.AgentID, rotation.IdempotencyKey, rotation.NewFingerprint,
			rotation.SupersededFingerprint, formatTime(rotation.OverlapUntil), formatTime(rotation.CreatedAt))
		return err
	})
}
