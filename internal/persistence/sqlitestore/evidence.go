package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// evidenceRepo implements the frozen evidence snapshot storage owned by Issue #44.
//
// The repository only creates and reads. Write-once is enforced twice: there is no update or delete
// method on this type, and migration 0028 installs BEFORE UPDATE/DELETE triggers so a direct
// statement fails too. A read re-verifies the stored content against the frozen digest before it
// hands a snapshot to a service, so altered rows surface as ErrCorrupt rather than as evidence.
type evidenceRepo struct {
	r *repos
}

var _ persistence.EvidenceRepository = (*evidenceRepo)(nil)

// Bounds for the list query. The service applies its own policy on top.
const (
	defaultEvidenceSnapshotLimit = 50
	maxEvidenceSnapshotLimit     = 200
)

// evidenceSnapshotColumns is the projection shared by every snapshot read.
//
// It is written unqualified: GetSnapshot and GetSnapshotForTask read one table, and the list query
// aliases that table as `s` so its correlated scope subquery cannot shadow the outer `id` column.
const evidenceSnapshotColumns = `
	id, task_id, plan_id, plan_fingerprint, scope, cutoff_at, collected_at,
	created_by_kind, created_by_id, created_by_agent_id,
	audit_first_sequence, audit_last_sequence, audit_event_count, audit_checkpoint_id,
	content_digest, item_count, conflict_count`

// CreateSnapshot stores one frozen snapshot and everything it claims in one transaction.
func (e *evidenceRepo) CreateSnapshot(ctx context.Context, snapshot domain.EvidenceSnapshot) error {
	// Re-verify before writing: an in-memory snapshot whose digest does not cover its content must
	// never reach storage, because a reader could not tell the difference afterwards.
	if err := snapshot.Verify(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if err := snapshot.ValidateScope(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if err := snapshot.ValidateCore(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	scope, err := marshalJSON(snapshot.Scope, "[")
	if err != nil {
		return fmt.Errorf("%w: encode evidence scope: %w", persistence.ErrInvalidRecord, err)
	}
	return e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO evidence_snapshots (
	id, task_id, plan_id, plan_fingerprint, scope, cutoff_at, collected_at,
	created_by_kind, created_by_id, created_by_agent_id,
	audit_first_sequence, audit_last_sequence, audit_event_count, audit_checkpoint_id,
	content_digest, item_count, conflict_count
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			snapshot.ID, snapshot.TaskID, nullStringPtr(snapshot.PlanID), snapshot.PlanFingerprint,
			scope, formatTime(snapshot.CutoffAt), formatTime(snapshot.CollectedAt),
			string(snapshot.CreatedBy.Kind), snapshot.CreatedBy.ID,
			nullStringPtr(snapshot.CreatedByAgentID),
			snapshot.AuditChain.FirstSequence, snapshot.AuditChain.LastSequence,
			snapshot.AuditChain.EventCount, snapshot.AuditChain.CheckpointID,
			snapshot.ContentDigest, len(snapshot.Items), len(snapshot.Conflicts),
		)
		if err != nil {
			return fmt.Errorf("create evidence snapshot: %w", err)
		}
		for _, nodeID := range snapshot.NodeIdentities() {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO evidence_snapshot_nodes (snapshot_id, node_id) VALUES (?, ?)`,
				snapshot.ID, nodeID); err != nil {
				return fmt.Errorf("create evidence snapshot node %q: %w", nodeID, err)
			}
		}
		for _, item := range snapshot.Items {
			if err := insertEvidenceItem(ctx, tx, snapshot.ID, item); err != nil {
				return err
			}
		}
		for index, missing := range snapshot.Missing {
			if err := insertEvidenceGap(ctx, tx, snapshot.ID, index, missing); err != nil {
				return err
			}
		}
		for index, conflict := range snapshot.Conflicts {
			if err := insertEvidenceConflict(ctx, tx, snapshot.ID, index, conflict); err != nil {
				return err
			}
		}
		return nil
	})
}

// insertEvidenceItem stores one item with its provenance and its kind-specific reference.
func insertEvidenceItem(ctx context.Context, tx dbTX, snapshotID domain.EvidenceSnapshotID,
	item domain.EvidenceItem) error {
	reference, err := marshalJSON(evidenceReferenceDocument(item), "{}")
	if err != nil {
		return fmt.Errorf("%w: encode evidence reference: %w", persistence.ErrInvalidRecord, err)
	}
	chain, err := marshalJSON(item.ProcessingChain, "[]")
	if err != nil {
		return fmt.Errorf("%w: encode evidence processing chain: %w", persistence.ErrInvalidRecord, err)
	}
	var (
		sourceTimeLocal, sourceTimeZone sql.NullString
		sourceTimeOffset                sql.NullInt64
		clockSyncSynchronized           sql.NullInt64
		clockSyncOffset                 sql.NullFloat64
		clockSyncConfidence             sql.NullString
	)
	if item.SourceTime != nil {
		sourceTimeLocal = sql.NullString{String: item.SourceTime.Local, Valid: true}
		sourceTimeZone = sql.NullString{String: item.SourceTime.Timezone, Valid: true}
		sourceTimeOffset = sql.NullInt64{Int64: int64(item.SourceTime.OffsetSeconds), Valid: true}
	}
	if item.ClockSync != nil {
		synchronized := int64(0)
		if item.ClockSync.Synchronized {
			synchronized = 1
		}
		clockSyncSynchronized = sql.NullInt64{Int64: synchronized, Valid: true}
		clockSyncOffset = sql.NullFloat64{Float64: item.ClockSync.OffsetSeconds, Valid: true}
		clockSyncConfidence = sql.NullString{String: item.ClockSync.Confidence, Valid: true}
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO evidence_items (
	snapshot_id, id, kind, source, source_id, collector, collected_at,
	source_time_local, source_time_zone, source_time_offset,
	clock_sync_synchronized, clock_sync_offset, clock_sync_confidence,
	content_digest, processing_chain, sensitivity, partial, gap_reason, gap_detail,
	subject_node_id, subject_resource_id, subject_task_id, subject_plan_id, subject_approval_id,
	reference
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		snapshotID, item.ID, string(item.Kind), string(item.Source), item.SourceID,
		item.Collector, formatTime(item.CollectedAt),
		sourceTimeLocal, sourceTimeZone, sourceTimeOffset,
		clockSyncSynchronized, clockSyncOffset, clockSyncConfidence,
		item.ContentDigest, chain, evidenceSensitivity(item.Sensitivity), boolToInt(item.Partial),
		string(item.GapReason), item.GapDetail,
		nullStringPtr(item.Subject.NodeID), nullStringPtr(item.Subject.ResourceID),
		nullStringPtr(item.Subject.TaskID), nullStringPtr(item.Subject.PlanID),
		nullStringPtr(item.Subject.ApprovalID), reference,
	)
	if err != nil {
		return fmt.Errorf("create evidence item %q: %w", item.ID, err)
	}
	return nil
}

// evidenceSensitivity renders the sensitivity column.
//
// An item that carries no sensitivity is classified `internal`, which is the column's default and
// the honest answer for evidence that is neither public nor secret. The alternative - storing an
// empty string - would fail the CHECK and make a valid snapshot unstorable.
func evidenceSensitivity(sensitivity domain.Sensitivity) string {
	if sensitivity == "" {
		return string(contract.SensitivityInternal)
	}
	return string(sensitivity)
}

// insertEvidenceGap stores one declared absence of optional evidence.
func insertEvidenceGap(ctx context.Context, tx dbTX, snapshotID domain.EvidenceSnapshotID,
	index int, missing domain.EvidenceMissingEvidence) error {
	_, err := tx.ExecContext(ctx, `
INSERT INTO evidence_missing (
	snapshot_id, order_index, kind, subject_node_id, subject_resource_id, subject_task_id,
	subject_plan_id, subject_approval_id, source, reason, recorded_at, detail
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		snapshotID, index, string(missing.Kind),
		nullStringPtr(missing.Subject.NodeID), nullStringPtr(missing.Subject.ResourceID),
		nullStringPtr(missing.Subject.TaskID), nullStringPtr(missing.Subject.PlanID),
		nullStringPtr(missing.Subject.ApprovalID),
		missing.Source, string(missing.Reason), formatTime(missing.RecordedAt), missing.Detail,
	)
	if err != nil {
		return fmt.Errorf("create declared evidence gap %q/%q: %w", missing.Kind, missing.Source, err)
	}
	return nil
}

// insertEvidenceConflict stores one retained disagreement.
func insertEvidenceConflict(ctx context.Context, tx dbTX, snapshotID domain.EvidenceSnapshotID,
	index int, conflict domain.EvidenceConflict) error {
	itemIDs, err := marshalJSON(conflict.ItemIDs, "[]")
	if err != nil {
		return fmt.Errorf("%w: encode conflict item ids: %w", persistence.ErrInvalidRecord, err)
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO evidence_conflicts (
	snapshot_id, order_index, kind, subject_node_id, subject_resource_id, subject_task_id,
	subject_plan_id, subject_approval_id, item_ids, detected_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		snapshotID, index, string(conflict.Kind),
		nullStringPtr(conflict.Subject.NodeID), nullStringPtr(conflict.Subject.ResourceID),
		nullStringPtr(conflict.Subject.TaskID), nullStringPtr(conflict.Subject.PlanID),
		nullStringPtr(conflict.Subject.ApprovalID),
		itemIDs, formatTime(conflict.DetectedAt),
	)
	if err != nil {
		return fmt.Errorf("create evidence conflict: %w", err)
	}
	return nil
}

// GetSnapshot returns one stored snapshot with everything it claims.
func (e *evidenceRepo) GetSnapshot(ctx context.Context,
	id domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error) {
	if strings.TrimSpace(id) == "" {
		return domain.EvidenceSnapshot{}, fmt.Errorf("%w: a snapshot id is required",
			persistence.ErrInvalidRecord)
	}
	snapshot, err := readEvidenceSnapshot(e.r.read().QueryRowContext(ctx,
		`SELECT`+evidenceSnapshotColumns+` FROM evidence_snapshots WHERE id = ?`, id))
	if err != nil {
		return domain.EvidenceSnapshot{}, err
	}
	if err := e.loadSnapshotContent(ctx, e.r.read(), &snapshot); err != nil {
		return domain.EvidenceSnapshot{}, err
	}
	// A snapshot is only returned after its stored rows reproduce the frozen digest. Storage is the
	// last place that can notice the difference between what was frozen and what is there now.
	if err := snapshot.Verify(); err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	if err := e.verifyNodeIndex(ctx, e.r.read(), snapshot); err != nil {
		return domain.EvidenceSnapshot{}, err
	}
	return snapshot, nil
}

// GetSnapshotForTask returns the newest snapshot of one task.
func (e *evidenceRepo) GetSnapshotForTask(ctx context.Context,
	taskID domain.TaskID) (domain.EvidenceSnapshot, error) {
	if strings.TrimSpace(taskID) == "" {
		return domain.EvidenceSnapshot{}, fmt.Errorf("%w: a task id is required",
			persistence.ErrInvalidRecord)
	}
	snapshot, err := readEvidenceSnapshot(e.r.read().QueryRowContext(ctx,
		`SELECT`+evidenceSnapshotColumns+` FROM evidence_snapshots
		  WHERE task_id = ? ORDER BY collected_at DESC, id DESC LIMIT 1`, taskID))
	if err != nil {
		return domain.EvidenceSnapshot{}, err
	}
	if err := e.loadSnapshotContent(ctx, e.r.read(), &snapshot); err != nil {
		return domain.EvidenceSnapshot{}, err
	}
	if err := snapshot.Verify(); err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	if err := e.verifyNodeIndex(ctx, e.r.read(), snapshot); err != nil {
		return domain.EvidenceSnapshot{}, err
	}
	return snapshot, nil
}

// CountSnapshots reports how many snapshots a task already has.
func (e *evidenceRepo) CountSnapshots(ctx context.Context, taskID domain.TaskID) (int, error) {
	var count int
	if err := e.r.read().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM evidence_snapshots WHERE task_id = ?`, taskID).Scan(&count); err != nil {
		return 0, fmt.Errorf("count evidence snapshots: %w", err)
	}
	return count, nil
}

// loadSnapshotContent attaches items, gaps and conflicts to one snapshot header.
func (e *evidenceRepo) loadSnapshotContent(ctx context.Context, reader dbTX,
	snapshot *domain.EvidenceSnapshot) error {
	items, err := readEvidenceItems(ctx, reader, snapshot.ID)
	if err != nil {
		return err
	}
	snapshot.Items = items
	missing, err := readEvidenceGaps(ctx, reader, snapshot.ID)
	if err != nil {
		return err
	}
	snapshot.Missing = missing
	conflicts, err := readEvidenceConflicts(ctx, reader, snapshot.ID)
	if err != nil {
		return err
	}
	snapshot.Conflicts = conflicts
	return nil
}

// readEvidenceSnapshot reads one snapshot header.
func readEvidenceSnapshot(row scanRow) (domain.EvidenceSnapshot, error) {
	var (
		snapshot         domain.EvidenceSnapshot
		planID           sql.NullString
		scope            string
		cutoffAt         string
		collectedAt      string
		createdByKind    string
		createdByAgentID sql.NullString
	)
	if err := row.Scan(
		&snapshot.ID, &snapshot.TaskID, &planID, &snapshot.PlanFingerprint, &scope,
		&cutoffAt, &collectedAt, &createdByKind, &snapshot.CreatedBy.ID, &createdByAgentID,
		&snapshot.AuditChain.FirstSequence, &snapshot.AuditChain.LastSequence,
		&snapshot.AuditChain.EventCount, &snapshot.AuditChain.CheckpointID,
		&snapshot.ContentDigest, new(int), new(int),
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.EvidenceSnapshot{}, persistence.ErrNotFound
		}
		return domain.EvidenceSnapshot{}, fmt.Errorf("read evidence snapshot: %w", err)
	}
	snapshot.CreatedBy.Kind = domain.PrincipalKind(createdByKind)
	if err := unmarshalJSON(scope, &snapshot.Scope); err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	var err error
	if snapshot.CutoffAt, err = parseTime(cutoffAt); err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	if snapshot.CollectedAt, err = parseTime(collectedAt); err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	// The identity types are aliases of string, so the column value assigns directly.
	snapshot.PlanID = stringPtr(planID)
	snapshot.CreatedByAgentID = stringPtr(createdByAgentID)
	return snapshot, nil
}

// readEvidenceItems loads every item of one snapshot in identity order.
func readEvidenceItems(ctx context.Context, reader dbTX,
	snapshotID domain.EvidenceSnapshotID) ([]domain.EvidenceItem, error) {
	rows, err := reader.QueryContext(ctx, `
SELECT id, kind, source, source_id, collector, collected_at,
       source_time_local, source_time_zone, source_time_offset,
       clock_sync_synchronized, clock_sync_offset, clock_sync_confidence,
       content_digest, processing_chain, sensitivity, partial, gap_reason, gap_detail,
       subject_node_id, subject_resource_id, subject_task_id, subject_plan_id, subject_approval_id,
       reference
  FROM evidence_items WHERE snapshot_id = ? ORDER BY id ASC`, snapshotID)
	if err != nil {
		return nil, fmt.Errorf("read evidence items: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.EvidenceItem, 0, 16)
	for rows.Next() {
		item, err := scanEvidenceItem(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate evidence items: %w", err)
	}
	return items, nil
}

// scanEvidenceItem reads one item row.
func scanEvidenceItem(row scanRow) (domain.EvidenceItem, error) {
	var (
		item                            domain.EvidenceItem
		kind, source, sensitivity       string
		collectedAt                     string
		sourceTimeLocal, sourceTimeZone sql.NullString
		sourceTimeOffset                sql.NullInt64
		clockSyncSynchronized           sql.NullInt64
		clockSyncOffset                 sql.NullFloat64
		clockSyncConfidence             sql.NullString
		processingChain, gapReason      string
		partial                         int
		nodeID, resourceID, taskID      sql.NullString
		planID, approvalID              sql.NullString
		reference                       string
	)
	if err := row.Scan(
		&item.ID, &kind, &source, &item.SourceID, &item.Collector, &collectedAt,
		&sourceTimeLocal, &sourceTimeZone, &sourceTimeOffset,
		&clockSyncSynchronized, &clockSyncOffset, &clockSyncConfidence,
		&item.ContentDigest, &processingChain, &sensitivity, &partial, &gapReason, &item.GapDetail,
		&nodeID, &resourceID, &taskID, &planID, &approvalID, &reference,
	); err != nil {
		return domain.EvidenceItem{}, fmt.Errorf("read evidence item: %w", err)
	}
	item.Kind = domain.EvidenceKind(kind)
	item.Source = domain.EvidenceSourceKind(source)
	item.Sensitivity = domain.Sensitivity(sensitivity)
	item.Partial = partial == 1
	item.GapReason = domain.EvidenceGapReason(gapReason)
	var err error
	if item.CollectedAt, err = parseTime(collectedAt); err != nil {
		return domain.EvidenceItem{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	if sourceTimeLocal.Valid || sourceTimeZone.Valid || sourceTimeOffset.Valid {
		item.SourceTime = &domain.EvidenceSourceTime{
			Local:         sourceTimeLocal.String,
			Timezone:      sourceTimeZone.String,
			OffsetSeconds: int(sourceTimeOffset.Int64),
		}
	}
	if clockSyncSynchronized.Valid {
		item.ClockSync = &domain.ClockSyncState{
			Synchronized:  clockSyncSynchronized.Int64 == 1,
			OffsetSeconds: clockSyncOffset.Float64,
			Confidence:    clockSyncConfidence.String,
		}
	}
	if err := unmarshalJSON(processingChain, &item.ProcessingChain); err != nil {
		return domain.EvidenceItem{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	item.Subject.NodeID = stringPtr(nodeID)
	item.Subject.ResourceID = stringPtr(resourceID)
	item.Subject.TaskID = stringPtr(taskID)
	item.Subject.PlanID = stringPtr(planID)
	item.Subject.ApprovalID = stringPtr(approvalID)
	decoded, err := decodeEvidenceReference(reference)
	if err != nil {
		return domain.EvidenceItem{}, err
	}
	item.NodeStatus = decoded.NodeStatus
	item.ConfigDrift = decoded.ConfigDrift
	item.Task = decoded.Task
	item.Approval = decoded.Approval
	item.AuditChain = decoded.AuditChain
	item.LogFragment = decoded.LogFragment
	item.Observation = decoded.Observation
	return item, nil
}

// readEvidenceGaps loads the declared absences of one snapshot.
func readEvidenceGaps(ctx context.Context, reader dbTX,
	snapshotID domain.EvidenceSnapshotID) ([]domain.EvidenceMissingEvidence, error) {
	rows, err := reader.QueryContext(ctx, `
SELECT kind, subject_node_id, subject_resource_id, subject_task_id, subject_plan_id,
       subject_approval_id, source, reason, recorded_at, detail
  FROM evidence_missing WHERE snapshot_id = ? ORDER BY order_index ASC`, snapshotID)
	if err != nil {
		return nil, fmt.Errorf("read declared evidence gaps: %w", err)
	}
	defer func() { _ = rows.Close() }()

	gaps := make([]domain.EvidenceMissingEvidence, 0, 4)
	for rows.Next() {
		var (
			missing                            domain.EvidenceMissingEvidence
			kind, reason, recordedAt           string
			nodeID, resourceID, taskID, planID sql.NullString
			approvalID                         sql.NullString
		)
		if err := rows.Scan(&kind, &nodeID, &resourceID, &taskID, &planID, &approvalID,
			&missing.Source, &reason, &recordedAt, &missing.Detail); err != nil {
			return nil, fmt.Errorf("read declared evidence gap: %w", err)
		}
		missing.Kind = domain.EvidenceKind(kind)
		missing.Reason = domain.EvidenceGapReason(reason)
		missing.Subject.NodeID = stringPtr(nodeID)
		missing.Subject.ResourceID = stringPtr(resourceID)
		missing.Subject.TaskID = stringPtr(taskID)
		missing.Subject.PlanID = stringPtr(planID)
		missing.Subject.ApprovalID = stringPtr(approvalID)
		if missing.RecordedAt, err = parseTime(recordedAt); err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		gaps = append(gaps, missing)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate declared evidence gaps: %w", err)
	}
	return gaps, nil
}

// readEvidenceConflicts loads the retained disagreements of one snapshot.
func readEvidenceConflicts(ctx context.Context, reader dbTX,
	snapshotID domain.EvidenceSnapshotID) ([]domain.EvidenceConflict, error) {
	rows, err := reader.QueryContext(ctx, `
SELECT kind, subject_node_id, subject_resource_id, subject_task_id, subject_plan_id,
       subject_approval_id, item_ids, detected_at
  FROM evidence_conflicts WHERE snapshot_id = ? ORDER BY order_index ASC`, snapshotID)
	if err != nil {
		return nil, fmt.Errorf("read evidence conflicts: %w", err)
	}
	defer func() { _ = rows.Close() }()

	conflicts := make([]domain.EvidenceConflict, 0, 4)
	for rows.Next() {
		var (
			conflict                   domain.EvidenceConflict
			kind, itemIDs, detectedAt  string
			nodeID, resourceID, taskID sql.NullString
			planID, approvalID         sql.NullString
		)
		if err := rows.Scan(&kind, &nodeID, &resourceID, &taskID, &planID, &approvalID,
			&itemIDs, &detectedAt); err != nil {
			return nil, fmt.Errorf("read evidence conflict: %w", err)
		}
		conflict.Kind = domain.EvidenceKind(kind)
		conflict.Subject.NodeID = stringPtr(nodeID)
		conflict.Subject.ResourceID = stringPtr(resourceID)
		conflict.Subject.TaskID = stringPtr(taskID)
		conflict.Subject.PlanID = stringPtr(planID)
		conflict.Subject.ApprovalID = stringPtr(approvalID)
		if err := unmarshalJSON(itemIDs, &conflict.ItemIDs); err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		if conflict.DetectedAt, err = parseTime(detectedAt); err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		conflicts = append(conflicts, conflict)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate evidence conflicts: %w", err)
	}
	return conflicts, nil
}

// ListSnapshots returns one scope-filtered cursor page.
func (e *evidenceRepo) ListSnapshots(ctx context.Context, filter persistence.EvidenceSnapshotFilter,
	page persistence.Page) (persistence.EvidenceSnapshotPage, error) {
	limit := page.Limit
	switch {
	case limit <= 0:
		limit = defaultEvidenceSnapshotLimit
	case limit > maxEvidenceSnapshotLimit:
		limit = maxEvidenceSnapshotLimit
	}
	var (
		query strings.Builder
		args  []any
	)
	query.WriteString(`SELECT` + evidenceSnapshotColumns + ` FROM evidence_snapshots s WHERE 1 = 1`)
	appendEvidenceFilters(&query, &args, filter)
	appendEvidenceScope(&query, &args, filter)
	if cursor, err := decodeEvidenceCursor(page.Cursor); err != nil {
		return persistence.EvidenceSnapshotPage{}, err
	} else if cursor != nil {
		// The cursor is (collected_at, id): an instant plus a tiebreaker, so a page is stable even
		// when several snapshots share the same collection instant.
		query.WriteString(" AND (s.collected_at < ? OR (s.collected_at = ? AND s.id < ?))")
		args = append(args, formatTime(cursor.instant), formatTime(cursor.instant), cursor.id)
	}
	query.WriteString(" ORDER BY s.collected_at DESC, s.id DESC LIMIT ?")
	args = append(args, limit+1)

	// Count the snapshots the grant only partly covers before reading a page: the caller has to be
	// able to tell "nothing else exists" from "part of this is not yours".
	partiallyVisible, err := e.countPartiallyVisible(ctx, filter)
	if err != nil {
		return persistence.EvidenceSnapshotPage{}, err
	}

	rows, err := e.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.EvidenceSnapshotPage{}, fmt.Errorf("list evidence snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := persistence.EvidenceSnapshotPage{
		Items:            make([]domain.EvidenceSnapshot, 0, limit),
		PartiallyVisible: partiallyVisible,
	}
	for rows.Next() {
		snapshot, err := scanEvidenceHeader(rows)
		if err != nil {
			return persistence.EvidenceSnapshotPage{}, err
		}
		result.Items = append(result.Items, snapshot)
	}
	if err := rows.Err(); err != nil {
		return persistence.EvidenceSnapshotPage{}, fmt.Errorf("iterate evidence snapshots: %w", err)
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		result.HasMore = true
		last := result.Items[len(result.Items)-1]
		result.NextCursor = encodeEvidenceCursor(last.CollectedAt, last.ID)
	}
	return result, nil
}

// verifyNodeIndex checks that the node index matches the nodes the snapshot actually references.
//
// evidence_snapshot_nodes exists so the list query can decide visibility without parsing item
// references. That only helps if the index and the rows agree: an index that omitted a node would
// let the list return a snapshot the single-snapshot read refuses, so a mismatch is reported as
// corruption rather than quietly preferred one way or the other.
func (e *evidenceRepo) verifyNodeIndex(ctx context.Context, reader dbTX,
	snapshot domain.EvidenceSnapshot) error {
	rows, err := reader.QueryContext(ctx,
		`SELECT node_id FROM evidence_snapshot_nodes WHERE snapshot_id = ? ORDER BY node_id ASC`,
		snapshot.ID)
	if err != nil {
		return fmt.Errorf("read evidence snapshot nodes: %w", err)
	}
	defer func() { _ = rows.Close() }()

	stored := make([]domain.NodeID, 0, 4)
	for rows.Next() {
		var nodeID string
		if err := rows.Scan(&nodeID); err != nil {
			return fmt.Errorf("scan evidence snapshot node: %w", err)
		}
		stored = append(stored, nodeID)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate evidence snapshot nodes: %w", err)
	}
	expected := snapshot.NodeIdentities()
	if len(stored) != len(expected) {
		return fmt.Errorf("%w: evidence snapshot %s indexes %d node(s) but references %d",
			persistence.ErrCorrupt, snapshot.ID, len(stored), len(expected))
	}
	for index := range expected {
		if stored[index] != expected[index] {
			return fmt.Errorf("%w: evidence snapshot %s node index disagrees at position %d",
				persistence.ErrCorrupt, snapshot.ID, index)
		}
	}
	return nil
}

// countPartiallyVisible counts the snapshots a scoped filter matched but cannot return in full.
//
// It is skipped for an unrestricted caller, who by definition cannot leave anything out.
func (e *evidenceRepo) countPartiallyVisible(ctx context.Context,
	filter persistence.EvidenceSnapshotFilter) (int, error) {
	if filter.Unrestricted {
		return 0, nil
	}
	if !filter.Scoped && len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedNodeGroupIDs) == 0 {
		return 0, nil
	}
	if len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedNodeGroupIDs) == 0 {
		return 0, nil
	}
	var (
		query strings.Builder
		args  []any
	)
	query.WriteString(`SELECT COUNT(*) FROM evidence_snapshots s WHERE 1 = 1`)
	appendEvidenceFilters(&query, &args, filter)
	appendPartiallyVisible(&query, &args, filter)
	var count int
	if err := e.r.read().QueryRowContext(ctx, query.String(), args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("count partially visible evidence snapshots: %w", err)
	}
	return count, nil
}

// scanEvidenceHeader reads one snapshot header from a list query.
func scanEvidenceHeader(row scanRow) (domain.EvidenceSnapshot, error) {
	var (
		snapshot         domain.EvidenceSnapshot
		planID           sql.NullString
		scope            string
		cutoffAt         string
		collectedAt      string
		createdByKind    string
		createdByAgentID sql.NullString
		itemCount        int
		conflictCount    int
	)
	if err := row.Scan(
		&snapshot.ID, &snapshot.TaskID, &planID, &snapshot.PlanFingerprint, &scope,
		&cutoffAt, &collectedAt, &createdByKind, &snapshot.CreatedBy.ID, &createdByAgentID,
		&snapshot.AuditChain.FirstSequence, &snapshot.AuditChain.LastSequence,
		&snapshot.AuditChain.EventCount, &snapshot.AuditChain.CheckpointID,
		&snapshot.ContentDigest, &itemCount, &conflictCount,
	); err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("read evidence snapshot header: %w", err)
	}
	snapshot.CreatedBy.Kind = domain.PrincipalKind(createdByKind)
	if err := unmarshalJSON(scope, &snapshot.Scope); err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	var err error
	if snapshot.CutoffAt, err = parseTime(cutoffAt); err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	if snapshot.CollectedAt, err = parseTime(collectedAt); err != nil {
		return domain.EvidenceSnapshot{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	// The identity types are aliases of string, so the column value assigns directly.
	snapshot.PlanID = stringPtr(planID)
	snapshot.CreatedByAgentID = stringPtr(createdByAgentID)
	return snapshot, nil
}

// appendEvidenceFilters renders the filters that are not part of the authorization decision.
func appendEvidenceFilters(query *strings.Builder, args *[]any,
	filter persistence.EvidenceSnapshotFilter) {
	if filter.TaskID != nil {
		query.WriteString(" AND s.task_id = ?")
		*args = append(*args, *filter.TaskID)
	}
	if filter.From != nil {
		query.WriteString(" AND s.collected_at >= ?")
		*args = append(*args, formatTime(*filter.From))
	}
	if filter.To != nil {
		query.WriteString(" AND s.collected_at <= ?")
		*args = append(*args, formatTime(*filter.To))
	}
}

// appendEvidenceScope applies the caller's node scope before a page is cut.
//
// The rule is all-or-nothing and deliberately *not* "any item matches": a snapshot is readable only
// when every node it references is inside the caller's grant. An EXISTS over matching items would
// return a snapshot that also holds out-of-scope evidence, which is exactly the leak a write-once
// snapshot cannot recover from.
//
// A scoped caller with no grant matches nothing rather than everything, and a snapshot that
// references no node at all is invisible to a node-scoped caller because there is nothing to
// authorize it against.
func appendEvidenceScope(query *strings.Builder, args *[]any,
	filter persistence.EvidenceSnapshotFilter) {
	if filter.Unrestricted {
		return
	}
	if !filter.Scoped && len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedNodeGroupIDs) == 0 {
		return
	}
	if len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedNodeGroupIDs) == 0 {
		query.WriteString(" AND 0 = 1")
		return
	}
	// The snapshot must reference at least one node ...
	query.WriteString(" AND EXISTS (SELECT 1 FROM evidence_snapshot_nodes n WHERE n.snapshot_id = s.id)")
	// ... and no referenced node may fall outside the grant.
	query.WriteString(" AND NOT EXISTS (SELECT 1 FROM evidence_snapshot_nodes n")
	query.WriteString(" WHERE n.snapshot_id = s.id")
	query.WriteString(" AND ")
	appendOutsideGrant(query, args, filter, "n.node_id")
	query.WriteString(")")
}

// appendPartiallyVisible matches snapshots the grant only partly covers.
//
// Such a snapshot must never be returned (see appendEvidenceScope), and a caller asking for a list
// that contains one must be refused rather than handed a silently narrower answer: an empty or
// short page would look like "there is nothing else", which is a different claim from "you may not
// see all of this".
func appendPartiallyVisible(query *strings.Builder, args *[]any,
	filter persistence.EvidenceSnapshotFilter) {
	query.WriteString(" AND EXISTS (SELECT 1 FROM evidence_snapshot_nodes n WHERE n.snapshot_id = s.id AND ")
	appendInsideGrant(query, args, filter, "n.node_id")
	query.WriteString(")")
	query.WriteString(" AND EXISTS (SELECT 1 FROM evidence_snapshot_nodes n WHERE n.snapshot_id = s.id AND ")
	appendOutsideGrant(query, args, filter, "n.node_id")
	query.WriteString(")")
}

// appendInsideGrant renders "column is inside the caller's grant".
func appendInsideGrant(query *strings.Builder, args *[]any,
	filter persistence.EvidenceSnapshotFilter, column string) {
	query.WriteString("(")
	appendGrantPredicate(query, args, filter, column)
	query.WriteString(")")
}

// appendOutsideGrant renders "column is outside the caller's grant".
func appendOutsideGrant(query *strings.Builder, args *[]any,
	filter persistence.EvidenceSnapshotFilter, column string) {
	query.WriteString("NOT (")
	appendGrantPredicate(query, args, filter, column)
	query.WriteString(")")
}

// appendGrantPredicate renders the granted-node predicate for one column.
func appendGrantPredicate(query *strings.Builder, args *[]any,
	filter persistence.EvidenceSnapshotFilter, column string) {
	query.WriteString("(")
	wrote := false
	if len(filter.AllowedNodeIDs) > 0 {
		query.WriteString(column + " IN (")
		for index, nodeID := range filter.AllowedNodeIDs {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			*args = append(*args, nodeID)
		}
		query.WriteString(")")
		wrote = true
	}
	if len(filter.AllowedNodeGroupIDs) > 0 {
		if wrote {
			query.WriteString(" OR ")
		}
		query.WriteString(column + " IN (SELECT id FROM nodes WHERE node_group_id IN (")
		for index, groupID := range filter.AllowedNodeGroupIDs {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			*args = append(*args, groupID)
		}
		query.WriteString("))")
	}
	query.WriteString(")")
}

// decodeEvidenceCursor reads the opaque (collection instant, id) keyset cursor.
//
// The page key is the same shape the other repositories use: base64 over the ordering key, so a
// client cannot read or forge an instant, and the existing encodeCursor/decodeCursor pair stays the
// single cursor implementation in this package.
func decodeEvidenceCursor(cursor string) (*evidencePageKey, error) {
	decoded, err := decodeCursor(cursor)
	if err != nil || decoded == "" {
		return nil, err
	}
	parts := strings.SplitN(decoded, "|", 2)
	if len(parts) != 2 || parts[1] == "" {
		return nil, fmt.Errorf("%w: evidence cursor is malformed", persistence.ErrEmptyPage)
	}
	instant, err := parseTime(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: evidence cursor is malformed", persistence.ErrEmptyPage)
	}
	return &evidencePageKey{instant: instant, id: parts[1]}, nil
}

// encodeEvidenceCursor renders the keyset cursor for the last returned row.
func encodeEvidenceCursor(instant domain.Timestamp, id string) string {
	return encodeCursor(formatTime(instant) + "|" + id)
}

// evidencePageKey is the decoded keyset position of one evidence page.
type evidencePageKey struct {
	instant domain.Timestamp
	id      string
}

// evidenceReference is the decoded kind-specific reference document.
type evidenceReference struct {
	NodeStatus  *domain.NodeStatusEvidenceReference
	ConfigDrift *domain.ConfigFingerprintReference
	Task        *domain.TaskEvidenceReference
	Approval    *domain.ApprovalEvidenceReference
	AuditChain  *domain.AuditChainPosition
	LogFragment *domain.LogFragmentReference
	Observation *domain.ObservationEvidenceReference
}

// evidenceReferenceDocument renders the item's kind-specific reference for storage.
//
// Only the field the kind names is emitted, so a stored row cannot carry a reference the item did
// not have.
func evidenceReferenceDocument(item domain.EvidenceItem) map[string]any {
	switch {
	case item.NodeStatus != nil:
		return map[string]any{
			"node_id":           item.NodeStatus.NodeID,
			"status":            string(item.NodeStatus.Status),
			"last_heartbeat_at": optionalInstant(item.NodeStatus.LastHeartbeatAt),
			"clock_sync": map[string]any{
				"synchronized":   item.NodeStatus.ClockSync.Synchronized,
				"offset_seconds": item.NodeStatus.ClockSync.OffsetSeconds,
				"confidence":     item.NodeStatus.ClockSync.Confidence,
			},
		}
	case item.ConfigDrift != nil:
		return map[string]any{
			"node_id":             item.ConfigDrift.NodeID,
			"resource_kind":       item.ConfigDrift.ResourceKind,
			"resource_key":        item.ConfigDrift.ResourceKey,
			"fingerprint_version": item.ConfigDrift.FingerprintVersion,
			"diff_digest":         item.ConfigDrift.DiffDigest,
			"field_count":         item.ConfigDrift.FieldCount,
		}
	case item.Task != nil:
		return map[string]any{
			"task_id":          item.Task.TaskID,
			"task_type":        item.Task.TaskType,
			"status":           string(item.Task.Status),
			"attempt":          item.Task.Attempt,
			"plan_id":          optionalString(item.Task.PlanID),
			"plan_fingerprint": item.Task.PlanFingerprint,
			"created_at":       formatTime(item.Task.CreatedAt),
			"finished_at":      optionalInstant(item.Task.FinishedAt),
		}
	case item.Approval != nil:
		return map[string]any{
			"approval_id":      item.Approval.ApprovalID,
			"plan_id":          item.Approval.PlanID,
			"plan_fingerprint": item.Approval.PlanFingerprint,
			"status":           string(item.Approval.Status),
			"decided_at":       optionalInstant(item.Approval.DecidedAt),
		}
	case item.AuditChain != nil:
		return map[string]any{
			"first_sequence": item.AuditChain.FirstSequence,
			"last_sequence":  item.AuditChain.LastSequence,
			"checkpoint_id":  item.AuditChain.CheckpointID,
			"event_count":    item.AuditChain.EventCount,
		}
	case item.LogFragment != nil:
		return map[string]any{
			"node_id":    item.LogFragment.NodeID,
			"source":     item.LogFragment.Source,
			"target":     item.LogFragment.Target,
			"from":       formatTime(item.LogFragment.From),
			"to":         formatTime(item.LogFragment.To),
			"line_count": item.LogFragment.LineCount,
			"digest":     item.LogFragment.Digest,
		}
	case item.Observation != nil:
		findings := make([]map[string]any, 0, len(item.Observation.Findings))
		for _, finding := range item.Observation.Findings {
			findings = append(findings, map[string]any{
				"target_resource_id": finding.TargetResourceID,
				"kind":               finding.Kind,
				"found":              finding.Found,
				"state":              finding.State,
				"observed_at":        formatTime(finding.ObservedAt),
			})
		}
		return map[string]any{
			"observation_id": item.Observation.ObservationID,
			"node_id":        item.Observation.NodeID,
			"attempt":        item.Observation.Attempt,
			"validator":      item.Observation.Validator,
			"status":         item.Observation.Status,
			"observed_at":    formatTime(item.Observation.ObservedAt),
			"completed_at":   formatTime(item.Observation.CompletedAt),
			"error_code":     item.Observation.ErrorCode,
			"findings":       findings,
		}
	default:
		return map[string]any{}
	}
}

// decodeEvidenceReference parses a stored reference document.
//
// A stored enum this build does not know is reported as corruption instead of being coerced, so a
// downgrade cannot silently reinterpret a newer row.
func decodeEvidenceReference(raw string) (evidenceReference, error) {
	var document map[string]any
	if err := unmarshalJSON(raw, &document); err != nil {
		return evidenceReference{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	if len(document) == 0 {
		return evidenceReference{}, nil
	}
	var decoded evidenceReference
	var err error
	switch {
	case hasKey(document, "node_id") && hasKey(document, "status") && hasKey(document, "clock_sync"):
		reference := &domain.NodeStatusEvidenceReference{}
		reference.NodeID = stringField(document, "node_id")
		reference.Status = domain.NodeStatus(stringField(document, "status"))
		if reference.LastHeartbeatAt, err = instantField(document, "last_heartbeat_at"); err != nil {
			return evidenceReference{}, corruption(err)
		}
		if clockSync, ok := document["clock_sync"].(map[string]any); ok {
			reference.ClockSync = domain.ClockSyncState{
				Synchronized:  boolField(clockSync, "synchronized"),
				OffsetSeconds: floatField(clockSync, "offset_seconds"),
				Confidence:    stringField(clockSync, "confidence"),
			}
		}
		decoded.NodeStatus = reference
	case hasKey(document, "resource_kind") && hasKey(document, "diff_digest"):
		decoded.ConfigDrift = &domain.ConfigFingerprintReference{
			NodeID:             stringField(document, "node_id"),
			ResourceKind:       stringField(document, "resource_kind"),
			ResourceKey:        stringField(document, "resource_key"),
			FingerprintVersion: stringField(document, "fingerprint_version"),
			DiffDigest:         stringField(document, "diff_digest"),
			FieldCount:         intField(document, "field_count"),
		}
	case hasKey(document, "task_type"):
		reference := &domain.TaskEvidenceReference{
			TaskID:          stringField(document, "task_id"),
			TaskType:        stringField(document, "task_type"),
			Status:          domain.TaskStatus(stringField(document, "status")),
			Attempt:         intField(document, "attempt"),
			PlanFingerprint: stringField(document, "plan_fingerprint"),
		}
		if planID := stringField(document, "plan_id"); planID != "" {
			reference.PlanID = &planID
		}
		if reference.CreatedAt, err = requiredInstantField(document, "created_at"); err != nil {
			return evidenceReference{}, corruption(err)
		}
		if reference.FinishedAt, err = instantField(document, "finished_at"); err != nil {
			return evidenceReference{}, corruption(err)
		}
		decoded.Task = reference
	case hasKey(document, "approval_id"):
		reference := &domain.ApprovalEvidenceReference{
			ApprovalID:      stringField(document, "approval_id"),
			PlanID:          stringField(document, "plan_id"),
			PlanFingerprint: stringField(document, "plan_fingerprint"),
			Status:          domain.ApprovalStatus(stringField(document, "status")),
		}
		if reference.DecidedAt, err = instantField(document, "decided_at"); err != nil {
			return evidenceReference{}, corruption(err)
		}
		decoded.Approval = reference
	case hasKey(document, "event_count"):
		decoded.AuditChain = &domain.AuditChainPosition{
			FirstSequence: int64Field(document, "first_sequence"),
			LastSequence:  int64Field(document, "last_sequence"),
			CheckpointID:  stringField(document, "checkpoint_id"),
			EventCount:    intField(document, "event_count"),
		}
	case hasKey(document, "line_count"):
		reference := &domain.LogFragmentReference{
			NodeID:    stringField(document, "node_id"),
			Source:    stringField(document, "source"),
			Target:    stringField(document, "target"),
			LineCount: intField(document, "line_count"),
			Digest:    stringField(document, "digest"),
		}
		if reference.From, err = requiredInstantField(document, "from"); err != nil {
			return evidenceReference{}, corruption(err)
		}
		if reference.To, err = requiredInstantField(document, "to"); err != nil {
			return evidenceReference{}, corruption(err)
		}
		decoded.LogFragment = reference
	case hasKey(document, "observation_id"):
		reference := &domain.ObservationEvidenceReference{
			ObservationID: stringField(document, "observation_id"),
			NodeID:        stringField(document, "node_id"),
			Attempt:       intField(document, "attempt"),
			Validator:     stringField(document, "validator"),
			Status:        stringField(document, "status"),
			ErrorCode:     stringField(document, "error_code"),
		}
		if reference.ObservedAt, err = requiredInstantField(document, "observed_at"); err != nil {
			return evidenceReference{}, corruption(err)
		}
		if reference.CompletedAt, err = requiredInstantField(document, "completed_at"); err != nil {
			return evidenceReference{}, corruption(err)
		}
		rawFindings, ok := document["findings"].([]any)
		if !ok {
			return evidenceReference{}, corruption(errors.New("observation findings are missing"))
		}
		for _, raw := range rawFindings {
			findingDocument, ok := raw.(map[string]any)
			if !ok {
				return evidenceReference{}, corruption(errors.New("observation finding is not an object"))
			}
			finding := domain.ObservationFinding{
				TargetResourceID: stringField(findingDocument, "target_resource_id"),
				Kind:             stringField(findingDocument, "kind"),
				Found:            boolField(findingDocument, "found"),
			}
			if finding.ObservedAt, err = requiredInstantField(findingDocument, "observed_at"); err != nil {
				return evidenceReference{}, corruption(err)
			}
			if stateDocument, ok := findingDocument["state"].(map[string]any); ok {
				finding.State = make(map[string]string, len(stateDocument))
				for key, value := range stateDocument {
					text, ok := value.(string)
					if !ok {
						return evidenceReference{}, corruption(errors.New("observation state value is not a string"))
					}
					finding.State[key] = text
				}
			}
			reference.Findings = append(reference.Findings, finding)
		}
		decoded.Observation = reference
	}
	return decoded, nil
}

func corruption(err error) error {
	return fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
}

func hasKey(document map[string]any, key string) bool {
	_, ok := document[key]
	return ok
}

func stringField(document map[string]any, key string) string {
	if value, ok := document[key].(string); ok {
		return value
	}
	return ""
}

func boolField(document map[string]any, key string) bool {
	if value, ok := document[key].(bool); ok {
		return value
	}
	return false
}

func floatField(document map[string]any, key string) float64 {
	if value, ok := document[key].(float64); ok {
		return value
	}
	return 0
}

func intField(document map[string]any, key string) int {
	if value, ok := document[key].(float64); ok {
		return int(value)
	}
	return 0
}

func int64Field(document map[string]any, key string) int64 {
	if value, ok := document[key].(float64); ok {
		return int64(value)
	}
	return 0
}

// requiredInstantField reads an instant a reference requires, refusing a missing value.
//
// A reference that needs a creation or window instant must not decode as the zero time: a zero
// instant would compare equal across two different records and silently weaken the digest.
func requiredInstantField(document map[string]any, key string) (domain.Timestamp, error) {
	instant, err := instantField(document, key)
	if err != nil {
		return domain.Timestamp{}, err
	}
	if instant == nil {
		return domain.Timestamp{}, fmt.Errorf("reference field %q is required", key)
	}
	return *instant, nil
}

// instantField reads an optional instant, reporting a malformed value rather than zeroing it.
func instantField(document map[string]any, key string) (*domain.Timestamp, error) {
	raw := stringField(document, key)
	if raw == "" {
		return nil, nil
	}
	parsed, err := parseTime(raw)
	if err != nil {
		return nil, err
	}
	return &parsed, nil
}

// optionalInstant renders an optional instant for a reference document.
func optionalInstant(instant *domain.Timestamp) any {
	if instant == nil || instant.IsZero() {
		return nil
	}
	return formatTime(*instant)
}

// optionalString renders an optional identity for a reference document.
func optionalString[T ~string](value *T) any {
	if value == nil {
		return nil
	}
	return string(*value)
}

// nullStringPtr renders an optional identity column.
func nullStringPtr[T ~string](value *T) any {
	if value == nil {
		return nil
	}
	return string(*value)
}

// stringPtr reads an optional identity column.
func stringPtr(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	rendered := value.String
	return &rendered
}
