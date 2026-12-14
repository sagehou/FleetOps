package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
	shared "github.com/sagehou/FleetOps/internal/watchtower"
)

// watchtowerRepo stores the Control Plane projection of Watchtower observations (#23).
type watchtowerRepo struct {
	r *repos
}

var _ persistence.WatchtowerRepository = (*watchtowerRepo)(nil)

const watchtowerInstanceColumns = `node_id, container_id, name, image, version, version_known,
	status, health, compose_project, compose_service, log_format, state, detail,
	last_activity_at, last_scan_at, observed_at, received_at`

const watchtowerUpdateColumns = `node_id, update_id, watchtower_container_id, watchtower_name,
	container_key, container_resource_id, previous_container_resource_id, container_name,
	compose_project, compose_service, image, previous_digest, image_digest, outcome, reason,
	scan_at, observed_at, received_at, event_id, audit_sequence`

// GetStatus returns one node's current Watchtower availability.
func (w *watchtowerRepo) GetStatus(ctx context.Context, nodeID domain.NodeID) (domain.WatchtowerStatus, error) {
	if strings.TrimSpace(nodeID) == "" {
		return domain.WatchtowerStatus{}, fmt.Errorf("%w: a node id is required", persistence.ErrInvalidRecord)
	}
	const query = `
SELECT state, detail, observed_at, received_at, instance_count
  FROM watchtower_status
 WHERE node_id = ?`
	var (
		status     domain.WatchtowerStatus
		observedAt string
		receivedAt string
	)
	err := w.r.read().QueryRowContext(ctx, query, nodeID).Scan(
		&status.State, &status.Detail, &observedAt, &receivedAt, &status.InstanceCount)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.WatchtowerStatus{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.WatchtowerStatus{}, fmt.Errorf("read watchtower status: %w", err)
	}
	status.NodeID = nodeID
	if status.ObservedAt, err = parseTime(observedAt); err != nil {
		return domain.WatchtowerStatus{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if status.ReceivedAt, err = parseTime(receivedAt); err != nil {
		return domain.WatchtowerStatus{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return status, nil
}

// ListInstances returns the current instance inventory of one node.
func (w *watchtowerRepo) ListInstances(ctx context.Context, nodeID domain.NodeID) ([]domain.WatchtowerInstance, error) {
	if strings.TrimSpace(nodeID) == "" {
		return nil, fmt.Errorf("%w: a node id is required", persistence.ErrInvalidRecord)
	}
	query := `SELECT ` + watchtowerInstanceColumns + `
  FROM watchtower_instances
 WHERE node_id = ?
 ORDER BY name ASC, container_id ASC`
	rows, err := w.r.read().QueryContext(ctx, query, nodeID)
	if err != nil {
		return nil, fmt.Errorf("list watchtower instances: %w", err)
	}
	defer func() { _ = rows.Close() }()

	instances := make([]domain.WatchtowerInstance, 0, 8)
	for rows.Next() {
		instance, scanErr := scanWatchtowerInstance(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		instances = append(instances, instance)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate watchtower instances: %w", err)
	}
	return instances, nil
}

// ListUpdates returns one page of correlations, newest first.
func (w *watchtowerRepo) ListUpdates(ctx context.Context, nodeID domain.NodeID,
	filter persistence.WatchtowerUpdateFilter, page persistence.Page,
) (persistence.WatchtowerUpdatePage, error) {
	if strings.TrimSpace(nodeID) == "" {
		return persistence.WatchtowerUpdatePage{}, fmt.Errorf("%w: a node id is required",
			persistence.ErrInvalidRecord)
	}
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.WatchtowerUpdatePage{}, err
	}
	query := strings.Builder{}
	query.WriteString(`SELECT ` + watchtowerUpdateColumns + `
  FROM watchtower_updates
 WHERE node_id = ?`)
	args := []any{nodeID}
	if filter.Outcome != "" {
		if filter.Outcome != domain.WatchtowerOutcomeSucceeded &&
			filter.Outcome != domain.WatchtowerOutcomeFailed {
			return persistence.WatchtowerUpdatePage{}, fmt.Errorf("%w: undeclared update outcome %q",
				persistence.ErrInvalidRecord, filter.Outcome)
		}
		query.WriteString(" AND outcome = ?")
		args = append(args, filter.Outcome)
	}
	if filter.ContainerResourceID != "" {
		query.WriteString(" AND container_resource_id = ?")
		args = append(args, filter.ContainerResourceID)
	}
	if cursorKey != "" {
		scanPart, updatePart, ok := strings.Cut(cursorKey, "\x00")
		if !ok || scanPart == "" || updatePart == "" {
			return persistence.WatchtowerUpdatePage{}, persistence.ErrEmptyPage
		}
		query.WriteString(" AND (scan_at < ? OR (scan_at = ? AND update_id < ?))")
		args = append(args, scanPart, scanPart, updatePart)
	}
	query.WriteString(" ORDER BY scan_at DESC, update_id DESC LIMIT ?")
	args = append(args, limit+1)

	rows, err := w.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.WatchtowerUpdatePage{}, fmt.Errorf("list watchtower updates: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.WatchtowerUpdate, 0, limit)
	for rows.Next() {
		update, scanErr := scanWatchtowerUpdate(rows)
		if scanErr != nil {
			return persistence.WatchtowerUpdatePage{}, scanErr
		}
		items = append(items, update)
	}
	if err := rows.Err(); err != nil {
		return persistence.WatchtowerUpdatePage{}, fmt.Errorf("iterate watchtower updates: %w", err)
	}

	result := persistence.WatchtowerUpdatePage{}
	if len(items) > limit {
		items = items[:limit]
		result.HasMore = true
		last := items[len(items)-1]
		result.NextCursor = encodeCursor(formatTime(last.ScanAt) + "\x00" + last.UpdateID)
	}
	result.Items = items
	return result, nil
}

// GetUpdate returns one correlation by its deterministic update id.
func (w *watchtowerRepo) GetUpdate(ctx context.Context, nodeID domain.NodeID,
	updateID string) (domain.WatchtowerUpdate, error) {
	if strings.TrimSpace(nodeID) == "" || strings.TrimSpace(updateID) == "" {
		return domain.WatchtowerUpdate{}, fmt.Errorf("%w: node id and update id are required",
			persistence.ErrInvalidRecord)
	}
	query := `SELECT ` + watchtowerUpdateColumns + `
  FROM watchtower_updates
 WHERE node_id = ? AND update_id = ?`
	update, err := scanWatchtowerUpdate(w.r.read().QueryRowContext(ctx, query, nodeID, updateID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.WatchtowerUpdate{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.WatchtowerUpdate{}, err
	}
	return update, nil
}

// applyWatchtowerProjection writes the current state for one event inside the ingestion
// transaction.
//
// A replayed event is filtered by insertEvent before this runs, so a duplicate cannot create a
// second instance snapshot, a second correlation or a second audit record. The audit record is
// appended through the #33 repository in the same transaction; a failure rolls the event back
// with it, which is what makes the chain and the event evidence the same fact.
func applyWatchtowerProjection(ctx context.Context, r *repos, tx dbTX,
	event domain.Event, receivedAt time.Time) error {
	switch event.Type {
	case contract.EventTypeWatchtowerObserved:
		return applyWatchtowerObservation(ctx, tx, event, receivedAt)
	case contract.EventTypeWatchtowerUpdateDetected, contract.EventTypeWatchtowerUpdateFailed:
		return applyWatchtowerUpdate(ctx, r, tx, event, receivedAt)
	case contract.EventTypeWatchtowerUpdateRecovered,
		contract.EventTypeWatchtowerInactive,
		contract.EventTypeWatchtowerActivityResumed,
		contract.EventTypeWatchtowerInstanceExited,
		contract.EventTypeWatchtowerInstanceRecovered:
		// Alerts are history in the events table and notification episodes; they have no
		// current-state row of their own.
		return nil
	default:
		return nil
	}
}

// applyWatchtowerObservation replaces the node's instance inventory with a newer observation.
//
// An older observation is retained as history but cannot overwrite a newer instance set. The
// comparison is atomic with the write: the stored instant is read and the whole state replaced
// in one transaction.
func applyWatchtowerObservation(ctx context.Context, tx dbTX, event domain.Event,
	receivedAt time.Time) error {
	if event.NodeID == nil || *event.NodeID == "" {
		return fmt.Errorf("%w: a watchtower observation requires a node", persistence.ErrInvalidRecord)
	}
	payload, err := shared.ParseObservation(event.Payload)
	if err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if payload.CollectedAt.Sub(event.OccurredAt).Abs() > time.Minute {
		return fmt.Errorf("%w: watchtower observation occurred_at does not match collected_at",
			persistence.ErrInvalidRecord)
	}
	var newest sql.NullString
	if err := tx.QueryRowContext(ctx,
		`SELECT observed_at FROM watchtower_status WHERE node_id = ?`, *event.NodeID).Scan(&newest); err != nil &&
		!errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read watchtower status instant: %w", err)
	}
	if newest.Valid && formatTime(payload.CollectedAt) < newest.String {
		// A late event is evidence of what was true earlier, but the projection answers what
		// is true now. Keeping the newer rows is the only non-destructive choice.
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO watchtower_status (
    node_id, state, detail, observed_at, received_at, instance_count
) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (node_id) DO UPDATE SET
    state = excluded.state,
    detail = excluded.detail,
    observed_at = excluded.observed_at,
    received_at = excluded.received_at,
    instance_count = excluded.instance_count`,
		*event.NodeID, payload.State, payload.Detail, formatTime(payload.CollectedAt),
		formatTime(receivedAt), len(payload.Instances)); err != nil {
		return fmt.Errorf("write watchtower status: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM watchtower_instances WHERE node_id = ?`, *event.NodeID); err != nil {
		return fmt.Errorf("clear watchtower instances: %w", err)
	}
	for _, instance := range payload.Instances {
		var lastActivity any
		if instance.LastActivityAt != nil {
			lastActivity = formatTime(*instance.LastActivityAt)
		}
		var lastScan any
		if instance.LastScanAt != nil {
			lastScan = formatTime(*instance.LastScanAt)
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO watchtower_instances (
    node_id, container_id, name, image, version, version_known, status, health,
    compose_project, compose_service, log_format, state, detail,
    last_activity_at, last_scan_at, observed_at, received_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			*event.NodeID, instance.ContainerID, instance.Name, instance.Image,
			instance.Version, boolToInt(instance.VersionKnown), instance.Status, instance.Health,
			instance.ComposeProject, instance.ComposeService, instance.LogFormat,
			payload.State, payload.Detail, lastActivity, lastScan,
			formatTime(payload.CollectedAt), formatTime(receivedAt)); err != nil {
			return fmt.Errorf("write watchtower instance %s: %w", instance.ContainerID, err)
		}
	}
	return nil
}

// applyWatchtowerUpdate appends one correlation and its audit record.
func applyWatchtowerUpdate(ctx context.Context, r *repos, tx dbTX, event domain.Event,
	receivedAt time.Time) error {
	if event.NodeID == nil || *event.NodeID == "" {
		return fmt.Errorf("%w: a watchtower update requires a node", persistence.ErrInvalidRecord)
	}
	payload, err := shared.ParseUpdate(event.Payload)
	if err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if event.Type == contract.EventTypeWatchtowerUpdateDetected &&
		payload.Outcome != shared.OutcomeSucceeded {
		return fmt.Errorf("%w: a detected update must carry a successful outcome",
			persistence.ErrInvalidRecord)
	}
	if event.Type == contract.EventTypeWatchtowerUpdateFailed &&
		payload.Outcome != shared.OutcomeFailed {
		return fmt.Errorf("%w: a failed update must carry a failed outcome",
			persistence.ErrInvalidRecord)
	}
	if payload.ObservedAt.Sub(event.OccurredAt).Abs() > time.Minute {
		return fmt.Errorf("%w: watchtower update occurred_at does not match observed_at",
			persistence.ErrInvalidRecord)
	}

	var existing int
	if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*) FROM watchtower_updates WHERE node_id = ? AND update_id = ?`,
		*event.NodeID, payload.UpdateID).Scan(&existing); err != nil {
		return fmt.Errorf("read watchtower update: %w", err)
	}
	if existing > 0 {
		return nil
	}

	auditSequence, err := appendWatchtowerAudit(ctx, r, tx, event, payload, receivedAt)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO watchtower_updates (
    node_id, update_id, watchtower_container_id, watchtower_name, container_key,
    container_resource_id, previous_container_resource_id, container_name,
    compose_project, compose_service, image, previous_digest, image_digest, outcome, reason,
    scan_at, observed_at, received_at, event_id, audit_sequence
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		*event.NodeID, payload.UpdateID, payload.WatchtowerContainerID,
		payload.WatchtowerName, payload.ContainerKey, payload.ContainerResourceID,
		payload.PreviousContainerResourceID, payload.ContainerName, payload.ComposeProject,
		payload.ComposeService, payload.Image, payload.PreviousDigest, payload.ImageDigest,
		payload.Outcome, payload.Reason, formatTime(payload.ScanAt),
		formatTime(payload.ObservedAt), formatTime(receivedAt), event.ID,
		auditSequence); err != nil {
		return fmt.Errorf("write watchtower update %s: %w", payload.UpdateID, err)
	}
	return nil
}

// appendWatchtowerAudit appends the #33 record for one correlation.
func appendWatchtowerAudit(ctx context.Context, r *repos, tx dbTX, event domain.Event,
	payload shared.UpdatePayload, receivedAt time.Time) (int64, error) {
	auditID, err := idgen.UUID()
	if err != nil {
		return 0, fmt.Errorf("generate watchtower audit id: %w", err)
	}
	outcome := contract.AuditOutcomeSuccess
	if payload.Outcome == shared.OutcomeFailed {
		outcome = contract.AuditOutcomeFailure
	}
	target := []domain.ResourceScope{{
		Type: contract.ScopeTypeNode,
		ID:   string(*event.NodeID),
	}}
	if payload.ContainerResourceID != "" {
		target = []domain.ResourceScope{{
			Type: contract.ScopeTypeResource,
			ID:   payload.ContainerResourceID,
		}}
	}
	audit := domain.AuditEvent{
		ID:         domain.AuditEventID(auditID),
		OccurredAt: event.OccurredAt,
		RecordedAt: receivedAt,
		Action:     domain.AuditActionWatchtowerUpdate,
		Outcome:    outcome,
		Actor: domain.AuditActor{
			Principal:     domain.Principal{Kind: contract.PrincipalKindService, ID: "watchtower"},
			PrincipalKind: contract.PrincipalKindService,
		},
		Target:      target,
		Transport:   domain.TransportInternal,
		Sensitivity: contract.SensitivityInternal,
		Redaction: domain.RedactionRecord{
			Profile:        contract.RedactionProfileStandard,
			RulesApplied:   []contract.RedactionRule{},
			RedactedFields: []string{},
		},
		Detail: map[string]any{
			"node_id":                 string(*event.NodeID),
			"update_id":               payload.UpdateID,
			"watchtower_container_id": payload.WatchtowerContainerID,
			"container_resource_id":   payload.ContainerResourceID,
			"previous_resource_id":    payload.PreviousContainerResourceID,
			"outcome":                 payload.Outcome,
			"reason":                  payload.Reason,
			"previous_digest":         payload.PreviousDigest,
			"image_digest":            payload.ImageDigest,
		},
	}
	inner := &repos{store: r.store, tx: tx}
	stored, err := inner.Audit().AppendAuditEvent(ctx, audit)
	if err != nil {
		return 0, fmt.Errorf("append watchtower audit: %w", err)
	}
	return stored.Sequence, nil
}

func scanWatchtowerInstance(scanner interface{ Scan(...any) error }) (domain.WatchtowerInstance, error) {
	var (
		instance     domain.WatchtowerInstance
		versionKnown int
		lastActivity sql.NullString
		lastScan     sql.NullString
		observedAt   string
		receivedAt   string
	)
	if err := scanner.Scan(
		&instance.NodeID, &instance.ContainerID, &instance.Name, &instance.Image,
		&instance.Version, &versionKnown, &instance.Status, &instance.Health,
		&instance.ComposeProject, &instance.ComposeService, &instance.LogFormat,
		&instance.State, &instance.Detail, &lastActivity, &lastScan, &observedAt,
		&receivedAt); err != nil {
		return domain.WatchtowerInstance{}, err
	}
	instance.VersionKnown = versionKnown == 1
	var err error
	if lastActivity.Valid {
		parsed, parseErr := parseTime(lastActivity.String)
		if parseErr != nil {
			return domain.WatchtowerInstance{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, parseErr)
		}
		instance.LastActivityAt = &parsed
	}
	if lastScan.Valid {
		parsed, parseErr := parseTime(lastScan.String)
		if parseErr != nil {
			return domain.WatchtowerInstance{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, parseErr)
		}
		instance.LastScanAt = &parsed
	}
	if instance.ObservedAt, err = parseTime(observedAt); err != nil {
		return domain.WatchtowerInstance{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if instance.ReceivedAt, err = parseTime(receivedAt); err != nil {
		return domain.WatchtowerInstance{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return instance, nil
}

func scanWatchtowerUpdate(scanner interface{ Scan(...any) error }) (domain.WatchtowerUpdate, error) {
	var (
		update     domain.WatchtowerUpdate
		scanAt     string
		observedAt string
		receivedAt string
		auditSeq   int64
	)
	if err := scanner.Scan(
		&update.NodeID, &update.UpdateID, &update.WatchtowerContainerID,
		&update.WatchtowerName, &update.ContainerKey, &update.ContainerResourceID,
		&update.PreviousContainerResourceID, &update.ContainerName, &update.ComposeProject,
		&update.ComposeService, &update.Image, &update.PreviousDigest, &update.ImageDigest,
		&update.Outcome, &update.Reason, &scanAt, &observedAt, &receivedAt,
		&update.EventID, &auditSeq); err != nil {
		return domain.WatchtowerUpdate{}, err
	}
	var err error
	if update.ScanAt, err = parseTime(scanAt); err != nil {
		return domain.WatchtowerUpdate{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if update.ObservedAt, err = parseTime(observedAt); err != nil {
		return domain.WatchtowerUpdate{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if update.ReceivedAt, err = parseTime(receivedAt); err != nil {
		return domain.WatchtowerUpdate{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	update.AuditSequence = auditSeq
	return update, nil
}
