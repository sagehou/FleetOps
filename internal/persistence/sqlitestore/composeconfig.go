package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	agentcompose "github.com/sagehou/FleetOps/internal/agent/composeconfig"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// composeRepo implements the safe Compose snapshot and restore-plan projection owned by Issue #55.
//
// The table has no file-body column. The snapshot document is the safe projection that the Agent
// uploads; the local Compose file bodies never leave the node.
type composeRepo struct {
	r *repos
}

var _ persistence.ComposeConfigRepository = (*composeRepo)(nil)

// GetComposeSnapshot returns one safe snapshot.
func (c *composeRepo) GetComposeSnapshot(ctx context.Context, nodeID domain.NodeID,
	project, digest string) (agentcompose.Snapshot, error) {
	var raw string
	err := c.r.read().QueryRowContext(ctx, `
SELECT snapshot_json FROM compose_snapshot
WHERE node_id = ? AND project = ? AND digest = ?`,
		string(nodeID), project, digest).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return agentcompose.Snapshot{}, persistence.ErrNotFound
	}
	if err != nil {
		return agentcompose.Snapshot{}, fmt.Errorf("read Compose snapshot: %w", err)
	}
	var snapshot agentcompose.Snapshot
	if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
		return agentcompose.Snapshot{}, fmt.Errorf("%w: decode Compose snapshot: %v", persistence.ErrInvalidRecord, err)
	}
	if err := agentcompose.Verify(snapshot); err != nil {
		return agentcompose.Snapshot{}, fmt.Errorf("%w: stored Compose snapshot: %v", persistence.ErrInvalidRecord, err)
	}
	return snapshot, nil
}

// ListComposeSnapshots returns one scoped, newest-first history page.
func (c *composeRepo) ListComposeSnapshots(ctx context.Context,
	filter persistence.ComposeConfigFilter) ([]agentcompose.SnapshotMeta, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = persistence.DefaultPageLimit
	}
	if limit > 500 {
		limit = 500
	}
	query := strings.Builder{}
	query.WriteString(`SELECT snapshot_json FROM compose_snapshot WHERE 1 = 1`)
	args := make([]any, 0, 8)
	if filter.NodeID != "" {
		query.WriteString(" AND node_id = ?")
		args = append(args, string(filter.NodeID))
	}
	if filter.Project != "" {
		query.WriteString(" AND project = ?")
		args = append(args, filter.Project)
	}
	appendComposeScope(&query, &args, filter)
	query.WriteString(" ORDER BY captured_at DESC, digest DESC LIMIT ?")
	args = append(args, limit)
	rows, err := c.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("list Compose snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]agentcompose.SnapshotMeta, 0, limit)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan Compose snapshot: %w", err)
		}
		var snapshot agentcompose.Snapshot
		if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
			return nil, fmt.Errorf("%w: decode listed Compose snapshot: %v", persistence.ErrInvalidRecord, err)
		}
		items = append(items, snapshot.Meta())
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate Compose snapshots: %w", err)
	}
	return items, nil
}

// SaveComposeRestorePlan stores one immutable dry-run plan.
func (c *composeRepo) SaveComposeRestorePlan(ctx context.Context, plan agentcompose.RestorePlan) error {
	if strings.TrimSpace(plan.PlanID) == "" || strings.TrimSpace(plan.Fingerprint) == "" ||
		plan.PlanID != plan.Fingerprint || !plan.DryRun || plan.NodeID == "" || plan.Project == "" {
		return persistence.ErrInvalidRecord
	}
	encoded, err := json.Marshal(plan)
	if err != nil {
		return fmt.Errorf("encode Compose restore plan: %w", err)
	}
	return c.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, execErr := tx.ExecContext(ctx, `
INSERT INTO compose_restore_plan (
    plan_id, node_id, project, snapshot_digest, fingerprint, created_at, plan_json
) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (plan_id) DO NOTHING`,
			plan.PlanID, string(plan.NodeID), plan.Project, plan.SnapshotDigest, plan.Fingerprint,
			plan.CreatedAt.UTC().Format(time.RFC3339Nano), string(encoded))
		if execErr != nil {
			return fmt.Errorf("store Compose restore plan: %w", execErr)
		}
		return nil
	})
}

// GetComposeRestorePlan returns one stored plan.
func (c *composeRepo) GetComposeRestorePlan(ctx context.Context, planID string) (agentcompose.RestorePlan, error) {
	var raw string
	err := c.r.read().QueryRowContext(ctx,
		`SELECT plan_json FROM compose_restore_plan WHERE plan_id = ?`, planID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return agentcompose.RestorePlan{}, persistence.ErrNotFound
	}
	if err != nil {
		return agentcompose.RestorePlan{}, fmt.Errorf("read Compose restore plan: %w", err)
	}
	var plan agentcompose.RestorePlan
	if err := json.Unmarshal([]byte(raw), &plan); err != nil {
		return agentcompose.RestorePlan{}, fmt.Errorf("%w: decode Compose restore plan: %v", persistence.ErrInvalidRecord, err)
	}
	if plan.PlanID != planID || plan.Fingerprint != plan.PlanID || !plan.DryRun {
		return agentcompose.RestorePlan{}, persistence.ErrInvalidRecord
	}
	return plan, nil
}

// appendComposeScope adds the caller's node grant to the query.
func appendComposeScope(query *strings.Builder, args *[]any, filter persistence.ComposeConfigFilter) {
	if !filter.Scoped || filter.Unrestricted {
		return
	}
	clauses := make([]string, 0, 2)
	if len(filter.AllowedNodeIDs) > 0 {
		clauses = append(clauses, "node_id IN ("+placeholders(len(filter.AllowedNodeIDs))+")")
		for _, nodeID := range filter.AllowedNodeIDs {
			*args = append(*args, string(nodeID))
		}
	}
	if len(filter.AllowedNodeGroupIDs) > 0 {
		clauses = append(clauses,
			"node_id IN (SELECT id FROM nodes WHERE node_group_id IN ("+
				placeholders(len(filter.AllowedNodeGroupIDs))+"))")
		for _, groupID := range filter.AllowedNodeGroupIDs {
			*args = append(*args, string(groupID))
		}
	}
	if len(clauses) == 0 {
		query.WriteString(" AND 0 = 1")
		return
	}
	query.WriteString(" AND (" + strings.Join(clauses, " OR ") + ")")
}
