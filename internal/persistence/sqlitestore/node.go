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

// nodeGroupRepo stores node grouping.
type nodeGroupRepo struct {
	r *repos
}

var _ persistence.NodeGroupRepository = (*nodeGroupRepo)(nil)

const nodeGroupColumns = `id, name, description, parent_group_id, status, created_at, updated_at`

// CreateNodeGroup inserts a group in its constructed lifecycle state.
func (g *nodeGroupRepo) CreateNodeGroup(ctx context.Context, group domain.NodeGroup) error {
	if group.ID == "" {
		return fmt.Errorf("%w: node group id is required", persistence.ErrInvalidRecord)
	}
	if !contract.NodeGroupLifecycleIsKnown(group.Status()) {
		return fmt.Errorf("%w: undeclared node group status %q", persistence.ErrInvalidRecord, group.Status())
	}
	return g.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		statement := "INSERT INTO node_groups " + groupInsertColumns() + " VALUES (?, ?, ?, ?, ?, ?, ?)"
		_, err := tx.ExecContext(ctx, statement, group.ID, group.Name, group.Description,
			nullableStringPtr(group.ParentGroupID), string(group.Status()),
			formatTime(group.CreatedAt), formatTime(group.UpdatedAt))
		return err
	})
}

// groupInsertColumns lists the insert target columns for node_groups.
func groupInsertColumns() string {
	return "(id, name, description, parent_group_id, status, created_at, updated_at)"
}

// nullableStringPtr renders an optional identifier column.
//
// It is generic over the string kind rather than taking *string, because the domain models a foreign
// key with a distinct named type (NodeGroupID, AgentIdentityID, ...). Converting at every call site
// would be noise, and accepting any interface would lose the compile-time check that the value is
// actually an identifier.
func nullableStringPtr[T ~string](value *T) any {
	if value == nil || *value == "" {
		return nil
	}
	return string(*value)
}

// GetNodeGroup returns one group.
func (g *nodeGroupRepo) GetNodeGroup(ctx context.Context, id domain.NodeGroupID) (domain.NodeGroup, error) {
	if id == "" {
		return domain.NodeGroup{}, fmt.Errorf("%w: node group id is required", persistence.ErrInvalidRecord)
	}
	query := "SELECT " + nodeGroupColumns + " FROM node_groups WHERE id = ?"
	row := g.r.read().QueryRowContext(ctx, query, id)
	group, err := scanNodeGroup(row)
	if err != nil {
		return domain.NodeGroup{}, mapError(err)
	}
	return group, nil
}

// scanNodeGroup reads one row and rehydrates it through the domain.
func scanNodeGroup(row *sql.Row) (domain.NodeGroup, error) {
	var (
		id            string
		name          string
		description   string
		parentGroupID sql.NullString
		status        string
		createdAt     string
		updatedAt     string
	)
	if err := row.Scan(&id, &name, &description, &parentGroupID, &status, &createdAt, &updatedAt); err != nil {
		return domain.NodeGroup{}, err
	}
	return hydrateNodeGroup(id, name, description, parentGroupID, status, createdAt, updatedAt)
}

// hydrateNodeGroup validates the stored status against the transition table.
func hydrateNodeGroup(id, name, description string, parentGroupID sql.NullString, status, createdAt, updatedAt string) (domain.NodeGroup, error) {
	group, err := domain.HydrateNodeGroup(id, domain.NodeGroupStatus(status), name)
	if err != nil {
		return domain.NodeGroup{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	group.Description = description
	if parentGroupID.Valid {
		parent := parentGroupID.String
		group.ParentGroupID = &parent
	}
	created, err := parseTime(createdAt)
	if err != nil {
		return domain.NodeGroup{}, err
	}
	updated, err := parseTime(updatedAt)
	if err != nil {
		return domain.NodeGroup{}, err
	}
	group.CreatedAt = created
	group.UpdatedAt = updated
	return *group, nil
}

// ListNodeGroups returns one page of groups ordered by name.
func (g *nodeGroupRepo) ListNodeGroups(ctx context.Context, filter persistence.NodeGroupFilter, page persistence.Page) (persistence.NodeGroupPage, error) {
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.NodeGroupPage{}, err
	}
	query := strings.Builder{}
	query.WriteString("SELECT " + nodeGroupColumns + `, lower(name),
		(SELECT count(*) FROM nodes WHERE node_group_id = node_groups.id)
		FROM node_groups WHERE 1 = 1`)
	args := make([]any, 0, 4)
	if !filter.Unrestricted && (filter.Scoped || len(filter.AllowedGroupIDs) > 0) {
		if len(filter.AllowedGroupIDs) == 0 {
			query.WriteString(" AND 0")
		} else {
			query.WriteString(" AND id IN (" + placeholders(len(filter.AllowedGroupIDs)) + ")")
			for _, id := range filter.AllowedGroupIDs {
				args = append(args, id)
			}
		}
	}
	if len(filter.Statuses) > 0 {
		query.WriteString(" AND status IN (" + placeholders(len(filter.Statuses)) + ")")
		for _, status := range filter.Statuses {
			if !contract.NodeGroupLifecycleIsKnown(status) {
				return persistence.NodeGroupPage{}, fmt.Errorf("%w: undeclared node group status %q", persistence.ErrInvalidRecord, status)
			}
			args = append(args, string(status))
		}
	}
	if trimmed := strings.TrimSpace(filter.Query); trimmed != "" {
		query.WriteString(" AND (name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\')")
		pattern := "%" + escapeLike(trimmed) + "%"
		args = append(args, pattern, pattern)
	}
	comparison, direction := orderDirection(page.Descending)
	if cursorKey != "" {
		// Keyset pagination on the (lower(name), id) ordering key: a stable page across concurrent
		// inserts, unlike OFFSET which shifts when a row is added before the cursor. The comparison
		// follows the sort direction, so a descending page continues from where it stopped.
		query.WriteString(" AND (lower(name), id) " + comparison + " (?, ?)")
		name, id, splitErr := splitCursorKey(cursorKey)
		if splitErr != nil {
			return persistence.NodeGroupPage{}, splitErr
		}
		args = append(args, name, id)
	}
	query.WriteString(" ORDER BY lower(name) " + direction + ", id " + direction + " LIMIT ?")
	args = append(args, limit+1)

	rows, err := g.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.NodeGroupPage{}, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]domain.NodeGroup, 0, limit)
	var boundary string
	for rows.Next() {
		var (
			id            string
			name          string
			description   string
			parentGroupID sql.NullString
			status        string
			createdAt     string
			updatedAt     string
		)
		var sortName string
		var members int
		if err := rows.Scan(&id, &name, &description, &parentGroupID, &status, &createdAt, &updatedAt, &sortName, &members); err != nil {
			return persistence.NodeGroupPage{}, mapError(err)
		}
		group, err := hydrateNodeGroup(id, name, description, parentGroupID, status, createdAt, updatedAt)
		if err != nil {
			return persistence.NodeGroupPage{}, err
		}
		group.MemberCount = members
		items = append(items, group)
		if len(items) == limit {
			// Use SQLite's own lower() result, including its non-ASCII behavior.
			boundary = joinCursorKey(sortName, id)
		}
	}
	if err := rows.Err(); err != nil {
		return persistence.NodeGroupPage{}, mapError(err)
	}
	pageResult := persistence.NodeGroupPage{Items: items}
	if len(items) > limit {
		pageResult.Items = items[:limit]
		pageResult.HasMore = true
		pageResult.NextCursor = encodeCursor(boundary)
	}
	return pageResult, nil
}

// UpdateNodeGroup persists a group's mutable fields.
//
// The lifecycle is written here too, but only after the domain produced it through ApplyTrigger:
// the stored status is re-validated, so a transition the table does not declare cannot be forced
// through SQL by a caller holding a hand-built value.
func (g *nodeGroupRepo) UpdateNodeGroup(ctx context.Context, group domain.NodeGroup) error {
	if group.ID == "" {
		return fmt.Errorf("%w: node group id is required", persistence.ErrInvalidRecord)
	}
	if !contract.NodeGroupLifecycleIsKnown(group.Status()) {
		return fmt.Errorf("%w: undeclared node group status %q", persistence.ErrInvalidRecord, group.Status())
	}
	return g.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		statement := `UPDATE node_groups SET name = ?, description = ?, parent_group_id = ?, status = ?, updated_at = ?
			WHERE id = ?`
		result, err := tx.ExecContext(ctx, statement, group.Name, group.Description,
			nullableStringPtr(group.ParentGroupID), string(group.Status()), formatTime(group.UpdatedAt), group.ID)
		if err != nil {
			return err
		}
		return requireAffected(result, "node group", group.ID)
	})
}

// ListDescendantGroupIDs expands a group to itself and every descendant.
//
// The caller uses the result to replace one parent-group grant with the concrete group ids a
// node can carry. A recursive CTE keeps the expansion inside SQLite, so a cycle in corrupted
// data surfaces as the query's own limit rather than an unbounded Go loop.
func (g *nodeGroupRepo) ListDescendantGroupIDs(ctx context.Context, id domain.NodeGroupID) ([]domain.NodeGroupID, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: node group id is required", persistence.ErrInvalidRecord)
	}
	rows, err := g.r.read().QueryContext(ctx, `
		WITH RECURSIVE descendants(id) AS (
			SELECT id FROM node_groups WHERE id = ?
			UNION
			SELECT child.id
			  FROM node_groups AS child
			  JOIN descendants AS parent ON child.parent_group_id = parent.id
		)
		SELECT id FROM descendants ORDER BY id`, id)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	var descendants []domain.NodeGroupID
	for rows.Next() {
		var groupID string
		if err := rows.Scan(&groupID); err != nil {
			return nil, mapError(err)
		}
		descendants = append(descendants, groupID)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	if len(descendants) == 0 {
		return nil, persistence.ErrNotFound
	}
	return descendants, nil
}

// CountMembers reports how many nodes reference the group.
func (g *nodeGroupRepo) CountMembers(ctx context.Context, id domain.NodeGroupID) (int, error) {
	var count int
	err := g.r.read().QueryRowContext(ctx, "SELECT count(*) FROM nodes WHERE node_group_id = ?", id).Scan(&count)
	if err != nil {
		return 0, mapError(err)
	}
	return count, nil
}

// nodeRepo stores nodes.
type nodeRepo struct {
	r *repos
}

var _ persistence.NodeRepository = (*nodeRepo)(nil)

const nodeColumns = `id, display_name, hostname, node_group_id, status, agent_registered, tags,
	platform_os, platform_os_version, platform_kernel, platform_arch, platform_machine_id_hash,
	platform_virtualization, clock_synchronized, clock_offset_seconds, clock_confidence,
	created_at, updated_at, last_heartbeat_at, retired_at`

// CreateNode inserts a node.
func (n *nodeRepo) CreateNode(ctx context.Context, node domain.Node) error {
	if node.ID == "" {
		return fmt.Errorf("%w: node id is required", persistence.ErrInvalidRecord)
	}
	if !contract.NodeLifecycleIsKnown(node.Status()) {
		return fmt.Errorf("%w: undeclared node status %q", persistence.ErrInvalidRecord, node.Status())
	}
	tags, err := encodeJSON(node.Tags, "[]")
	if err != nil {
		return err
	}
	agentRegistered := 0
	if node.AgentRegistered {
		agentRegistered = 1
	}
	clockSynchronized := 0
	if node.ClockSync.Synchronized {
		clockSynchronized = 1
	}
	return n.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		statement := `INSERT INTO nodes
			(id, display_name, hostname, node_group_id, status, agent_registered, tags,
			 platform_os, platform_os_version, platform_kernel, platform_arch, platform_machine_id_hash,
			 platform_virtualization, clock_synchronized, clock_offset_seconds, clock_confidence,
			 created_at, updated_at, retired_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		_, err := tx.ExecContext(ctx, statement, node.ID, node.DisplayName, node.Hostname,
			nullableStringPtr(node.NodeGroupID), string(node.Status()), agentRegistered, tags,
			node.Platform.OS, node.Platform.OSVersion, node.Platform.Kernel, node.Platform.Architecture,
			node.Platform.MachineIDHash, node.Platform.Virtualization, clockSynchronized,
			node.ClockSync.OffsetSeconds, node.ClockSync.Confidence,
			formatTime(node.CreatedAt), formatTime(node.UpdatedAt),
			formatTimePtr(node.RetiredAt))
		return err
	})
}

// GetNode returns one node.
func (n *nodeRepo) GetNode(ctx context.Context, id domain.NodeID) (domain.Node, error) {
	if id == "" {
		return domain.Node{}, fmt.Errorf("%w: node id is required", persistence.ErrInvalidRecord)
	}
	query := "SELECT " + nodeColumns + " FROM nodes WHERE id = ?"
	row := n.r.read().QueryRowContext(ctx, query, id)
	node, err := scanNode(row)
	if err != nil {
		return domain.Node{}, mapError(err)
	}
	return node, nil
}

// nodeRow is the scanned column tuple, shared by the single-row and list paths.
type nodeRow struct {
	id              string
	displayName     string
	hostname        string
	nodeGroupID     sql.NullString
	status          string
	agentRegistered int64
	tags            string
	platformOS      string
	platformOSVer   string
	platformKernel  string
	platformArch    string
	platformHash    string
	platformVirtual string
	clockSynced     int64
	clockOffset     float64
	clockConfidence string
	createdAt       string
	updatedAt       string
	lastHeartbeat   sql.NullString
	retiredAt       sql.NullString
}

// scanNode reads one node row.
func scanNode(row *sql.Row) (domain.Node, error) {
	var scanned nodeRow
	if err := row.Scan(&scanned.id, &scanned.displayName, &scanned.hostname, &scanned.nodeGroupID,
		&scanned.status, &scanned.agentRegistered, &scanned.tags, &scanned.platformOS,
		&scanned.platformOSVer, &scanned.platformKernel, &scanned.platformArch, &scanned.platformHash,
		&scanned.platformVirtual, &scanned.clockSynced, &scanned.clockOffset,
		&scanned.clockConfidence, &scanned.createdAt, &scanned.updatedAt,
		&scanned.lastHeartbeat, &scanned.retiredAt); err != nil {
		return domain.Node{}, err
	}
	return hydrateNode(scanned)
}

// hydrateNode rebuilds a node through the domain hydrator.
func hydrateNode(scanned nodeRow) (domain.Node, error) {
	node, err := domain.HydrateNode(scanned.id, domain.NodeStatus(scanned.status), scanned.displayName)
	if err != nil {
		return domain.Node{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	node.Hostname = scanned.hostname
	if scanned.nodeGroupID.Valid {
		groupID := scanned.nodeGroupID.String
		node.NodeGroupID = &groupID
	}
	node.AgentRegistered = scanned.agentRegistered != 0
	if err := decodeJSON(scanned.tags, "[]", &node.Tags); err != nil {
		return domain.Node{}, err
	}
	node.Platform = domain.PlatformInfo{
		OS:             scanned.platformOS,
		OSVersion:      scanned.platformOSVer,
		Kernel:         scanned.platformKernel,
		Architecture:   scanned.platformArch,
		MachineIDHash:  scanned.platformHash,
		Virtualization: scanned.platformVirtual,
	}
	node.ClockSync = domain.ClockSyncState{
		Synchronized:  scanned.clockSynced != 0,
		OffsetSeconds: scanned.clockOffset,
		Confidence:    scanned.clockConfidence,
	}
	created, err := parseTime(scanned.createdAt)
	if err != nil {
		return domain.Node{}, err
	}
	updated, err := parseTime(scanned.updatedAt)
	if err != nil {
		return domain.Node{}, err
	}
	lastHeartbeat, err := parseTimePtr(scanned.lastHeartbeat)
	if err != nil {
		return domain.Node{}, err
	}
	retired, err := parseTimePtr(scanned.retiredAt)
	if err != nil {
		return domain.Node{}, err
	}
	node.CreatedAt = created
	node.UpdatedAt = updated
	node.LastHeartbeatAt = lastHeartbeat
	node.RetiredAt = retired
	return *node, nil
}

// UpdateNode persists mutable metadata. The lifecycle is untouched.
func (n *nodeRepo) UpdateNode(ctx context.Context, node domain.Node) error {
	tags, err := encodeJSON(node.Tags, "[]")
	if err != nil {
		return err
	}
	agentRegistered := 0
	if node.AgentRegistered {
		agentRegistered = 1
	}
	clockSynchronized := 0
	if node.ClockSync.Synchronized {
		clockSynchronized = 1
	}
	return n.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		statement := `UPDATE nodes SET display_name = ?, hostname = ?, node_group_id = ?,
			agent_registered = ?, tags = ?, platform_os = ?, platform_os_version = ?,
			platform_kernel = ?, platform_arch = ?, platform_machine_id_hash = ?,
			platform_virtualization = ?, clock_synchronized = ?, clock_offset_seconds = ?,
			clock_confidence = ?, updated_at = ?
			WHERE id = ?`
		result, execErr := tx.ExecContext(ctx, statement, node.DisplayName, node.Hostname,
			nullableStringPtr(node.NodeGroupID), agentRegistered, tags, node.Platform.OS,
			node.Platform.OSVersion, node.Platform.Kernel, node.Platform.Architecture,
			node.Platform.MachineIDHash, node.Platform.Virtualization, clockSynchronized,
			node.ClockSync.OffsetSeconds, node.ClockSync.Confidence, formatTime(node.UpdatedAt), node.ID)
		if execErr != nil {
			return execErr
		}
		return requireAffected(result, "node", node.ID)
	})
}

// UpdateNodeStatus persists a lifecycle transition.
//
// Only status, updated_at and retired_at change, and the status is validated against the transition
// table's declared values. RetiredAt is written from the domain value, so the "retired exactly when
// retired_at is set" CHECK is satisfied by construction rather than by a special case here.
func (n *nodeRepo) UpdateNodeStatus(ctx context.Context, node domain.Node) error {
	if !contract.NodeLifecycleIsKnown(node.Status()) {
		return fmt.Errorf("%w: undeclared node status %q", persistence.ErrInvalidRecord, node.Status())
	}
	return n.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		statement := "UPDATE nodes SET status = ?, updated_at = ?, retired_at = ? WHERE id = ?"
		result, err := tx.ExecContext(ctx, statement, string(node.Status()),
			formatTime(node.UpdatedAt), formatTimePtr(node.RetiredAt), node.ID)
		if err != nil {
			return err
		}
		return requireAffected(result, "node", node.ID)
	})
}

// ListNodes returns one page of nodes.
func (n *nodeRepo) ListNodes(ctx context.Context, filter persistence.NodeFilter, page persistence.Page) (persistence.NodePage, error) {
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.NodePage{}, err
	}
	query := strings.Builder{}
	query.WriteString("SELECT " + nodeColumns + ", lower(display_name) FROM nodes WHERE 1 = 1")
	args := make([]any, 0, 6)
	if len(filter.Statuses) > 0 {
		query.WriteString(" AND status IN (" + placeholders(len(filter.Statuses)) + ")")
		for _, status := range filter.Statuses {
			if !contract.NodeLifecycleIsKnown(status) {
				return persistence.NodePage{}, fmt.Errorf("%w: undeclared node status %q", persistence.ErrInvalidRecord, status)
			}
			args = append(args, string(status))
		}
	}
	if filter.NodeGroupID != nil {
		query.WriteString(" AND node_group_id = ?")
		args = append(args, *filter.NodeGroupID)
	}
	if trimmed := strings.TrimSpace(filter.Query); trimmed != "" {
		query.WriteString(" AND (display_name LIKE ? ESCAPE '\\' OR hostname LIKE ? ESCAPE '\\')")
		pattern := "%" + escapeLike(trimmed) + "%"
		args = append(args, pattern, pattern)
	}
	if !filter.Unrestricted && (filter.Scoped || len(filter.AllowedNodeIDs) > 0 || len(filter.AllowedGroupIDs) > 0) {
		switch {
		case len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedGroupIDs) == 0:
			// A resolved caller with no node-visible scope gets no rows, not a 403 after a page
			// has already been read from the table.
			query.WriteString(" AND 0 = 1")
		default:
			query.WriteString(" AND (")
			if len(filter.AllowedNodeIDs) > 0 {
				query.WriteString("id IN (" + placeholders(len(filter.AllowedNodeIDs)) + ")")
				for _, nodeID := range filter.AllowedNodeIDs {
					args = append(args, nodeID)
				}
			}
			if len(filter.AllowedGroupIDs) > 0 {
				if len(filter.AllowedNodeIDs) > 0 {
					query.WriteString(" OR ")
				}
				query.WriteString("node_group_id IN (" + placeholders(len(filter.AllowedGroupIDs)) + ")")
				for _, groupID := range filter.AllowedGroupIDs {
					args = append(args, groupID)
				}
			}
			query.WriteString(")")
		}
	}
	comparison, direction := orderDirection(page.Descending)
	if cursorKey != "" {
		query.WriteString(" AND (lower(display_name), id) " + comparison + " (?, ?)")
		name, id, splitErr := splitCursorKey(cursorKey)
		if splitErr != nil {
			return persistence.NodePage{}, splitErr
		}
		args = append(args, name, id)
	}
	query.WriteString(" ORDER BY lower(display_name) " + direction + ", id " + direction + " LIMIT ?")
	args = append(args, limit+1)

	rows, err := n.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.NodePage{}, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]domain.Node, 0, limit)
	var boundary string
	for rows.Next() {
		var scanned nodeRow
		var sortName string
		if err := rows.Scan(&scanned.id, &scanned.displayName, &scanned.hostname, &scanned.nodeGroupID,
			&scanned.status, &scanned.agentRegistered, &scanned.tags, &scanned.platformOS,
			&scanned.platformOSVer, &scanned.platformKernel, &scanned.platformArch, &scanned.platformHash,
			&scanned.platformVirtual, &scanned.clockSynced, &scanned.clockOffset,
			&scanned.clockConfidence, &scanned.createdAt, &scanned.updatedAt,
			&scanned.lastHeartbeat, &scanned.retiredAt, &sortName); err != nil {
			return persistence.NodePage{}, mapError(err)
		}
		node, err := hydrateNode(scanned)
		if err != nil {
			return persistence.NodePage{}, err
		}
		items = append(items, node)
		if len(items) == limit {
			// Use SQLite's own lower() result, including its non-ASCII behavior.
			boundary = joinCursorKey(sortName, scanned.id)
		}
	}
	if err := rows.Err(); err != nil {
		return persistence.NodePage{}, mapError(err)
	}
	pageResult := persistence.NodePage{Items: items}
	if len(items) > limit {
		pageResult.Items = items[:limit]
		pageResult.HasMore = true
		pageResult.NextCursor = encodeCursor(boundary)
	}
	return pageResult, nil
}

// FindNodeCreateIdempotency returns the node and request hash stored for a create key.
func (n *nodeRepo) FindNodeCreateIdempotency(ctx context.Context, userID domain.UserID, key string) (persistence.NodeCreateIdempotency, error) {
	if userID == "" || key == "" {
		return persistence.NodeCreateIdempotency{}, fmt.Errorf("%w: user id and idempotency key are required", persistence.ErrInvalidRecord)
	}
	query := `SELECT user_id, idempotency_key, request_hash, node_id, created_at
		FROM node_create_idempotency WHERE user_id = ? AND idempotency_key = ?`
	var record persistence.NodeCreateIdempotency
	var createdAt string
	err := n.r.read().QueryRowContext(ctx, query, userID, key).Scan(&record.UserID,
		&record.Key, &record.RequestHash, &record.NodeID, &createdAt)
	if err != nil {
		return persistence.NodeCreateIdempotency{}, mapError(err)
	}
	record.CreatedAt, err = parseTime(createdAt)
	if err != nil {
		return persistence.NodeCreateIdempotency{}, err
	}
	return record, nil
}

// RecordNodeCreateIdempotency stores a create key.
func (n *nodeRepo) RecordNodeCreateIdempotency(ctx context.Context, record persistence.NodeCreateIdempotency) error {
	if record.UserID == "" || record.Key == "" || record.NodeID == "" {
		return fmt.Errorf("%w: user id, idempotency key and node id are required", persistence.ErrInvalidRecord)
	}
	if !isSHA256Hex(record.RequestHash) {
		return fmt.Errorf("%w: idempotency request hash must be a lowercase hex SHA-256", persistence.ErrInvalidRecord)
	}
	return n.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO node_create_idempotency
			(user_id, idempotency_key, request_hash, node_id, created_at) VALUES (?, ?, ?, ?, ?)`,
			record.UserID, record.Key, record.RequestHash, record.NodeID, formatTime(record.CreatedAt))
		return err
	})
}

// CountNodesByStatus reports node counts per state, for the dashboard and for health.
func (n *nodeRepo) CountNodesByStatus(ctx context.Context) (map[domain.NodeStatus]int, error) {
	rows, err := n.r.read().QueryContext(ctx, "SELECT status, count(*) FROM nodes GROUP BY status")
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	counts := make(map[domain.NodeStatus]int, len(contract.NodeStatusValues))
	for rows.Next() {
		var (
			status string
			count  int
		)
		if err := rows.Scan(&status, &count); err != nil {
			return nil, mapError(err)
		}
		if err := ensureKnown(contract.NodeLifecycleIsKnown(domain.NodeStatus(status)), "node status", status); err != nil {
			return nil, err
		}
		counts[domain.NodeStatus(status)] = count
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return counts, nil
}

// requireAffected turns a zero-row update into ErrNotFound.
func requireAffected(result sql.Result, kind, id string) error {
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("%w: %s %s", persistence.ErrNotFound, kind, id)
	}
	return nil
}

// placeholders renders a `?, ?, ?` list for an IN clause.
func placeholders(count int) string {
	if count <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?, ", count), ", ")
}

// escapeLike escapes the LIKE metacharacters so a search term cannot widen its own pattern.
func escapeLike(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return replacer.Replace(value)
}

// joinCursorKey combines the two ordering columns into one cursor payload.
func joinCursorKey(primary, secondary string) string {
	return primary + "\x00" + secondary
}

// splitCursorKey splits a cursor payload back into its columns.
func splitCursorKey(key string) (string, string, error) {
	parts := strings.SplitN(key, "\x00", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("%w: cursor is malformed", persistence.ErrEmptyPage)
	}
	return parts[0], parts[1], nil
}

// encodeJSON renders a value as a JSON text column, using fallback when the value is empty.
func encodeJSON(value any, fallback string) (string, error) {
	// encoding/json is deliberately not imported by internal/domain or internal/app; the storage
	// layer is an adapter and may serialize. It is imported here, once, through a helper so every
	// JSON column uses the same encoding.
	return marshalJSON(value, fallback)
}

// decodeJSON parses a stored JSON column.
func decodeJSON(raw, fallback string, target any) error {
	return unmarshalJSON(jsonObjectOrEmpty(raw, fallback), target)
}
