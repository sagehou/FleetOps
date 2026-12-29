package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/drift"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// driftRepo implements the configuration-drift projection owned by Issue #22.
type driftRepo struct {
	r *repos
}

var _ persistence.DriftRepository = (*driftRepo)(nil)

// ListDrifts returns one cursor page of current drift records.
func (d *driftRepo) ListDrifts(ctx context.Context, filter persistence.DriftFilter,
	page persistence.Page) (persistence.DriftPage, error) {
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.DriftPage{}, err
	}
	comparison, order := orderDirection(page.Descending)

	query := strings.Builder{}
	query.WriteString(`
SELECT node_id, resource_kind, resource_key, resource_id, display_name, state, change_type,
       classification, severity, fingerprint_version, diff_digest, field_count,
       occurrence_count, first_detected_at, last_detected_at, cleared_at, payload
  FROM config_drift
 WHERE 1 = 1`)
	args := make([]any, 0, 16)
	appendDriftFilter(&query, &args, filter)
	if cursorKey != "" {
		nodePart, kindPart, keyPart, ok := splitResourceCursor(cursorKey)
		if !ok || nodePart == "" || kindPart == "" || keyPart == "" {
			return persistence.DriftPage{}, persistence.ErrEmptyPage
		}
		fmt.Fprintf(&query,
			" AND (node_id %s ? OR (node_id = ? AND (resource_kind %s ? OR (resource_kind = ? AND resource_key %s ?))))",
			comparison, comparison, comparison)
		args = append(args, nodePart, nodePart, kindPart, kindPart, keyPart)
	}
	fmt.Fprintf(&query, " ORDER BY node_id %s, resource_kind %s, resource_key %s LIMIT ?",
		order, order, order)
	args = append(args, limit+1)

	rows, err := d.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.DriftPage{}, fmt.Errorf("list drift records: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.DriftRecord, 0, limit)
	for rows.Next() {
		record, scanErr := scanDrift(rows)
		if scanErr != nil {
			return persistence.DriftPage{}, scanErr
		}
		items = append(items, record)
	}
	if err := rows.Err(); err != nil {
		return persistence.DriftPage{}, fmt.Errorf("iterate drift records: %w", err)
	}

	result := persistence.DriftPage{}
	if len(items) > limit {
		items = items[:limit]
		result.HasMore = true
		last := items[len(items)-1]
		result.NextCursor = encodeCursor(joinResourceCursor(last.NodeID, last.Kind, last.ResourceKey))
	}
	result.Items = items
	return result, nil
}

// SummarizeDrifts returns counts grouped by kind, state and classification.
func (d *driftRepo) SummarizeDrifts(ctx context.Context,
	filter persistence.DriftFilter) ([]domain.DriftSummary, error) {
	query := strings.Builder{}
	query.WriteString(`
SELECT resource_kind, state, classification, COUNT(*)
  FROM config_drift
 WHERE 1 = 1`)
	args := make([]any, 0, 16)
	appendDriftFilter(&query, &args, filter)
	query.WriteString(" GROUP BY resource_kind, state, classification ORDER BY resource_kind, state, classification")
	rows, err := d.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("summarise drift records: %w", err)
	}
	defer func() { _ = rows.Close() }()

	summaries := make([]domain.DriftSummary, 0, 16)
	for rows.Next() {
		var (
			summary domain.DriftSummary
			state   string
		)
		if err := rows.Scan(&summary.Kind, &state, &summary.Classification, &summary.Count); err != nil {
			return nil, fmt.Errorf("scan drift summary: %w", err)
		}
		summary.State = domain.DriftState(state)
		if !domain.IsKnownDriftState(summary.State) {
			return nil, fmt.Errorf("%w: undeclared drift state %q", persistence.ErrCorrupt, state)
		}
		summaries = append(summaries, summary)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate drift summary: %w", err)
	}
	return summaries, nil
}

// GetDrift returns one current record.
func (d *driftRepo) GetDrift(ctx context.Context, nodeID domain.NodeID, kind string,
	resourceKey string) (domain.DriftRecord, error) {
	if nodeID == "" || kind == "" || resourceKey == "" {
		return domain.DriftRecord{}, fmt.Errorf("%w: node, kind and resource key are required",
			persistence.ErrInvalidRecord)
	}
	record, err := scanDrift(d.r.read().QueryRowContext(ctx, `
SELECT node_id, resource_kind, resource_key, resource_id, display_name, state, change_type,
       classification, severity, fingerprint_version, diff_digest, field_count,
       occurrence_count, first_detected_at, last_detected_at, cleared_at, payload
  FROM config_drift
 WHERE node_id = ? AND resource_kind = ? AND resource_key = ?`,
		nodeID, kind, resourceKey))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.DriftRecord{}, persistence.ErrNotFound
		}
		return domain.DriftRecord{}, err
	}
	return record, nil
}

// appendDriftFilter adds the declared filters and the authorization scope.
func appendDriftFilter(query *strings.Builder, args *[]any, filter persistence.DriftFilter) {
	if len(filter.Kinds) > 0 {
		query.WriteString(" AND resource_kind IN (")
		for index, kind := range filter.Kinds {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			*args = append(*args, kind)
		}
		query.WriteString(")")
	}
	if len(filter.States) > 0 {
		query.WriteString(" AND state IN (")
		for index, state := range filter.States {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			*args = append(*args, string(state))
		}
		query.WriteString(")")
	}
	if len(filter.Classifications) > 0 {
		query.WriteString(" AND classification IN (")
		for index, classification := range filter.Classifications {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			*args = append(*args, classification)
		}
		query.WriteString(")")
	}
	if filter.ResourceKey != "" {
		query.WriteString(" AND resource_key = ?")
		*args = append(*args, filter.ResourceKey)
	}
	if filter.NodeID != nil {
		query.WriteString(" AND node_id = ?")
		*args = append(*args, *filter.NodeID)
	}
	if !filter.Unrestricted && (filter.Scoped || len(filter.AllowedNodeIDs) > 0 ||
		len(filter.AllowedNodeGroupIDs) > 0) {
		switch {
		case len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedNodeGroupIDs) == 0:
			query.WriteString(" AND 0 = 1")
		default:
			query.WriteString(" AND (")
			if len(filter.AllowedNodeIDs) > 0 {
				query.WriteString("node_id IN (")
				for index, nodeID := range filter.AllowedNodeIDs {
					if index > 0 {
						query.WriteString(", ")
					}
					query.WriteString("?")
					*args = append(*args, nodeID)
				}
				query.WriteString(")")
			}
			if len(filter.AllowedNodeGroupIDs) > 0 {
				if len(filter.AllowedNodeIDs) > 0 {
					query.WriteString(" OR ")
				}
				query.WriteString("node_id IN (SELECT id FROM nodes WHERE node_group_id IN (")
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
	}
}

// scanDrift reads one drift row and validates the stored enums.
func scanDrift(row rowScanner) (domain.DriftRecord, error) {
	var (
		record                                   domain.DriftRecord
		resourceID, clearedAt                    sql.NullString
		state, changeType, classification        string
		severity, fingerprintVersion, rawPayload string
		firstDetectedAt, lastDetectedAt          string
	)
	if err := row.Scan(&record.NodeID, &record.Kind, &record.ResourceKey, &resourceID,
		&record.DisplayName, &state, &changeType, &classification, &severity,
		&fingerprintVersion, &record.DiffDigest, &record.FieldCount, &record.OccurrenceCount,
		&firstDetectedAt, &lastDetectedAt, &clearedAt, &rawPayload); err != nil {
		return domain.DriftRecord{}, err
	}
	record.State = domain.DriftState(state)
	if !domain.IsKnownDriftState(record.State) {
		return domain.DriftRecord{}, fmt.Errorf("%w: undeclared drift state %q",
			persistence.ErrCorrupt, state)
	}
	record.ChangeType = changeType
	if !knownDriftChangeType(changeType) {
		return domain.DriftRecord{}, fmt.Errorf("%w: undeclared drift change type %q",
			persistence.ErrCorrupt, changeType)
	}
	record.Classification = classification
	if !knownDriftClassification(classification) {
		return domain.DriftRecord{}, fmt.Errorf("%w: undeclared drift classification %q",
			persistence.ErrCorrupt, classification)
	}
	parsedSeverity, err := contract.ParseSeverity(severity)
	if err != nil {
		return domain.DriftRecord{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	record.Severity = parsedSeverity
	record.FingerprintVersion = fingerprintVersion
	if resourceID.Valid {
		value := resourceID.String
		record.ResourceID = &value
	}
	first, err := parseTime(firstDetectedAt)
	if err != nil {
		return domain.DriftRecord{}, err
	}
	last, err := parseTime(lastDetectedAt)
	if err != nil {
		return domain.DriftRecord{}, err
	}
	record.FirstDetectedAt = first
	record.LastDetectedAt = last
	if clearedAt.Valid {
		cleared, err := parseTime(clearedAt.String)
		if err != nil {
			return domain.DriftRecord{}, err
		}
		record.ClearedAt = &cleared
	}
	if err := json.Unmarshal([]byte(rawPayload), &record.Payload); err != nil {
		return domain.DriftRecord{}, fmt.Errorf("%w: decode drift payload: %w",
			persistence.ErrCorrupt, err)
	}
	return record, nil
}

// knownDriftChangeType reports whether the stored value is declared.
func knownDriftChangeType(value string) bool {
	switch drift.ChangeType(value) {
	case drift.ChangeAdded, drift.ChangeRemoved, drift.ChangeModified, drift.ChangePermission,
		drift.ChangeRecovered:
		return true
	default:
		return false
	}
}

// knownDriftClassification reports whether the stored value is declared.
func knownDriftClassification(value string) bool {
	switch drift.Classification(value) {
	case drift.ClassificationExpected, drift.ClassificationUnplanned:
		return true
	default:
		return false
	}
}

// applyDriftProjection writes the current-state row for one drift event inside the ingestion
// transaction.
//
// The event table is the history; this row is the read projection. A replayed event id is
// filtered by insertEvent before this runs, so a duplicate cannot increment the episode twice.
func applyDriftProjection(ctx context.Context, tx dbTX, event domain.Event,
	receivedAt time.Time) error {
	if event.Type != contract.EventTypeConfigDriftDetected &&
		event.Type != contract.EventTypeConfigDriftCleared {
		return nil
	}
	payload, err := drift.ParsePayload(event.Payload)
	if err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if event.Type == contract.EventTypeConfigDriftDetected && payload.ChangeType == drift.ChangeRecovered {
		return fmt.Errorf("%w: a detected drift cannot carry a recovered change", persistence.ErrInvalidRecord)
	}
	if event.Type == contract.EventTypeConfigDriftCleared && payload.ChangeType != drift.ChangeRecovered {
		return fmt.Errorf("%w: a cleared drift must carry a recovered change", persistence.ErrInvalidRecord)
	}
	if event.NodeID == nil || *event.NodeID == "" {
		return fmt.Errorf("%w: a drift event must name its node", persistence.ErrInvalidRecord)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode drift payload: %w", err)
	}

	if event.Type == contract.EventTypeConfigDriftCleared {
		// A recovery without a stored episode is not a projection. The event itself remains in
		// history, but inventing a cleared row would make a drift look like it existed.
		_, err := tx.ExecContext(ctx, `
UPDATE config_drift
   SET state = 'cleared', cleared_at = ?, last_detected_at = ?, received_at = ?
 WHERE node_id = ? AND resource_kind = ? AND resource_key = ?
   AND last_detected_at <= ?`,
			formatTime(event.OccurredAt), formatTime(event.OccurredAt), formatTime(receivedAt),
			*event.NodeID, string(payload.ResourceKind), payload.ResourceKey,
			formatTime(event.OccurredAt))
		if err != nil {
			return fmt.Errorf("clear drift projection: %w", err)
		}
		return nil
	}

	state := domain.DriftStateActive
	var clearedAt any
	if payload.Classification == drift.ClassificationExpected {
		// An expected rollout has already established the new baseline, so it is not an active
		// drift. It remains queryable as a cleared record with its expected classification.
		state = domain.DriftStateCleared
		clearedAt = formatTime(event.OccurredAt)
	}

	var (
		existingState, existingDigest, existingFirst string
		existingOccurrences                          int
	)
	readErr := tx.QueryRowContext(ctx, `
SELECT state, diff_digest, first_detected_at, occurrence_count
  FROM config_drift
 WHERE node_id = ? AND resource_kind = ? AND resource_key = ?`,
		*event.NodeID, string(payload.ResourceKind), payload.ResourceKey).
		Scan(&existingState, &existingDigest, &existingFirst, &existingOccurrences)
	switch {
	case errors.Is(readErr, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx, `
INSERT INTO config_drift (
    node_id, resource_kind, resource_key, resource_id, display_name, state, change_type,
    classification, severity, fingerprint_version, diff_digest, field_count,
    occurrence_count, first_detected_at, last_detected_at, cleared_at, payload, received_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			*event.NodeID, string(payload.ResourceKind), payload.ResourceKey,
			nullableString(payload.ResourceID), payload.DisplayName, string(state),
			string(payload.ChangeType), string(payload.Classification), string(event.Severity),
			payload.Version, payload.DiffDigest, len(payload.Fields), payload.OccurrenceCount,
			formatTime(event.OccurredAt), formatTime(event.OccurredAt), clearedAt,
			string(encoded), formatTime(receivedAt)); err != nil {
			return fmt.Errorf("insert drift projection: %w", err)
		}
		return nil
	case readErr != nil:
		return fmt.Errorf("read drift projection: %w", readErr)
	}

	firstDetectedAt := event.OccurredAt
	occurrences := payload.OccurrenceCount
	if existingState == string(domain.DriftStateActive) && existingDigest == payload.DiffDigest {
		first, err := parseTime(existingFirst)
		if err != nil {
			return err
		}
		firstDetectedAt = first
		if existingOccurrences > occurrences {
			occurrences = existingOccurrences
		}
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE config_drift
   SET resource_id = ?, display_name = ?, state = ?, change_type = ?, classification = ?,
       severity = ?, fingerprint_version = ?, diff_digest = ?, field_count = ?,
       occurrence_count = ?, first_detected_at = ?, last_detected_at = ?, cleared_at = ?,
       payload = ?, received_at = ?
 WHERE node_id = ? AND resource_kind = ? AND resource_key = ?`,
		nullableString(payload.ResourceID), payload.DisplayName, string(state),
		string(payload.ChangeType), string(payload.Classification), string(event.Severity),
		payload.Version, payload.DiffDigest, len(payload.Fields), occurrences,
		formatTime(firstDetectedAt), formatTime(event.OccurredAt), clearedAt,
		string(encoded), formatTime(receivedAt),
		*event.NodeID, string(payload.ResourceKind), payload.ResourceKey); err != nil {
		return fmt.Errorf("update drift projection: %w", err)
	}
	return nil
}
