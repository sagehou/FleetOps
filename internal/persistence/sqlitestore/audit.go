package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	auditcore "github.com/sagehou/FleetOps/internal/audit"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// auditRepo implements persistence.AuditRepository.
//
// It is the only code that writes audit_events. The chain is advanced inside the caller's
// write transaction: a business change and its audit record either both commit or neither
// does, and SQLite's single writer serializes the read-modify-write of the chain head so two
// concurrent appends cannot fork it.
type auditRepo struct {
	r *repos
}

var _ persistence.AuditRepository = (*auditRepo)(nil)

const auditRecordColumns = `sequence, id, occurred_at, recorded_at, action, outcome, actor_kind, actor_id,
	COALESCE(owning_user_id, ''), COALESCE(agent_id, ''), credential_fingerprint, target,
	COALESCE(task_id, ''), COALESCE(plan_id, ''), COALESCE(export_id, ''), request_id,
	transport, source_ip, user_agent, sensitivity, redaction_profile, redaction_rules,
	redacted_fields, redacted_field_count, detail, prev_hash, hash, COALESCE(checkpoint_id, '')`

const auditCheckpointColumns = `id, sequence, event_hash, previous_checkpoint_hash, payload,
	payload_hash, signature, signer_key_id, signer_algorithm, signer_public_key, created_at,
	legacy_through_sequence`

// AppendAuditEvent appends one chained record and returns the assigned sequence and hash.
func (a *auditRepo) AppendAuditEvent(ctx context.Context, event domain.AuditEvent) (domain.AuditEvent, error) {
	if event.ID == "" || len(event.ID) != 36 || event.ID != strings.ToLower(event.ID) {
		return domain.AuditEvent{}, fmt.Errorf("%w: audit event id must be a lowercase UUID", persistence.ErrInvalidRecord)
	}
	if event.Action == "" {
		return domain.AuditEvent{}, fmt.Errorf("%w: audit action is required", persistence.ErrInvalidRecord)
	}
	if event.Actor.Principal.ID == "" || event.Actor.Principal.Kind == "" {
		return domain.AuditEvent{}, fmt.Errorf("%w: audit actor is required", persistence.ErrInvalidRecord)
	}
	now := a.r.store.clock.Now().UTC()
	if event.OccurredAt.IsZero() {
		event.OccurredAt = now
	}
	if event.RecordedAt.IsZero() {
		event.RecordedAt = now
	}
	if event.Outcome == "" {
		event.Outcome = contract.AuditOutcomeUnknown
	}
	if event.Transport == "" {
		event.Transport = domain.TransportInternal
	}
	if event.Sensitivity == "" {
		event.Sensitivity = contract.SensitivityInternal
	}
	if event.Redaction.Profile == "" {
		event.Redaction.Profile = contract.RedactionProfileStandard
	}
	if event.Detail == nil {
		event.Detail = map[string]any{}
	}
	if event.Actor.PrincipalKind == "" {
		event.Actor.PrincipalKind = event.Actor.Principal.Kind
	}
	if event.Actor.PrincipalKind == contract.PrincipalKindAgent &&
		(event.Actor.OwningUserID == nil || *event.Actor.OwningUserID == "") {
		return domain.AuditEvent{}, fmt.Errorf("%w: agent audit events must record the owning user", persistence.ErrInvalidRecord)
	}

	targets := make([]map[string]string, 0, len(event.Target))
	for _, scope := range event.Target {
		targets = append(targets, map[string]string{
			"scope_type": string(scope.Type),
			"scope_id":   scope.ID,
		})
	}
	targetJSON, err := marshalJSON(targets, "[]")
	if err != nil {
		return domain.AuditEvent{}, err
	}
	rules := event.Redaction.RulesApplied
	if rules == nil {
		rules = []contract.RedactionRule{}
	}
	fields := event.Redaction.RedactedFields
	if fields == nil {
		fields = []string{}
	}
	rulesJSON, err := marshalJSON(rules, "[]")
	if err != nil {
		return domain.AuditEvent{}, err
	}
	fieldsJSON, err := marshalJSON(fields, "[]")
	if err != nil {
		return domain.AuditEvent{}, err
	}
	detailJSON, err := marshalJSON(event.Detail, "{}")
	if err != nil {
		return domain.AuditEvent{}, err
	}

	var stored domain.AuditEvent
	err = a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		var (
			stateNext    int64
			stateHash    string
			lastSequence int64
			lastHash     string
		)
		if scanErr := tx.QueryRowContext(ctx,
			`SELECT next_sequence, head_hash FROM audit_chain_state WHERE id = 1`).
			Scan(&stateNext, &stateHash); scanErr != nil {
			return scanErr
		}
		scanErr := tx.QueryRowContext(ctx,
			`SELECT sequence, hash FROM audit_events ORDER BY sequence DESC LIMIT 1`).
			Scan(&lastSequence, &lastHash)
		if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
			return scanErr
		}
		if scanErr != nil {
			lastSequence = 0
			lastHash = stateHash
		}
		sequence := stateNext
		if lastSequence > 0 {
			sequence = lastSequence + 1
		}
		if sequence < stateNext {
			sequence = stateNext
		}
		previous := lastHash
		if lastSequence == 0 {
			previous = stateHash
		}
		if err := a.validateChainContinuity(ctx, tx, sequence, previous); err != nil {
			return err
		}

		record := auditcore.Record{
			Sequence:              sequence,
			ID:                    event.ID,
			OccurredAt:            formatTime(event.OccurredAt),
			RecordedAt:            formatTime(event.RecordedAt),
			Action:                event.Action,
			Outcome:               string(event.Outcome),
			ActorKind:             string(event.Actor.Principal.Kind),
			ActorID:               event.Actor.Principal.ID,
			OwningUserID:          stringPtrValue(event.Actor.OwningUserID),
			AgentID:               stringPtrValue(event.Actor.AgentID),
			CredentialFingerprint: event.Actor.CredentialFingerprint,
			TargetJSON:            targetJSON,
			TaskID:                stringPtrValue(event.TaskID),
			PlanID:                stringPtrValue(event.PlanID),
			ExportID:              stringPtrValue(event.ExportID),
			RequestID:             event.RequestID,
			Transport:             string(event.Transport),
			SourceIP:              event.SourceIP,
			UserAgent:             event.UserAgent,
			Sensitivity:           string(event.Sensitivity),
			RedactionProfile:      string(event.Redaction.Profile),
			RedactionRulesJSON:    rulesJSON,
			RedactedFieldsJSON:    fieldsJSON,
			RedactedFieldCount:    int64(event.Redaction.RedactedFieldCount),
			DetailJSON:            detailJSON,
			PrevHash:              previous,
		}
		hash, hashErr := auditcore.RecordHash(record)
		if hashErr != nil {
			return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, hashErr)
		}
		record.Hash = hash

		result, insertErr := tx.ExecContext(ctx,
			`INSERT INTO audit_events
			 (sequence, id, occurred_at, recorded_at, action, outcome, actor_kind, actor_id,
			  owning_user_id, agent_id, credential_fingerprint, target, task_id, plan_id, export_id,
			  request_id, transport, source_ip, user_agent, sensitivity, redaction_profile,
			  redaction_rules, redacted_fields, redacted_field_count, detail, prev_hash, hash,
			  checkpoint_id)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			record.Sequence, record.ID, record.OccurredAt, record.RecordedAt, record.Action,
			record.Outcome, record.ActorKind, record.ActorID, nullableFromString(record.OwningUserID),
			nullableFromString(record.AgentID), record.CredentialFingerprint, record.TargetJSON,
			nullableFromString(record.TaskID), nullableFromString(record.PlanID),
			nullableFromString(record.ExportID), record.RequestID, record.Transport, record.SourceIP,
			record.UserAgent, record.Sensitivity, record.RedactionProfile, record.RedactionRulesJSON,
			record.RedactedFieldsJSON, record.RedactedFieldCount, record.DetailJSON, record.PrevHash,
			record.Hash, nil)
		if insertErr != nil {
			return insertErr
		}
		assigned, seqErr := result.LastInsertId()
		if seqErr != nil {
			return seqErr
		}
		if assigned != sequence {
			return fmt.Errorf("audit sequence was assigned %d after reserving %d", assigned, sequence)
		}
		if _, updateErr := tx.ExecContext(ctx,
			`UPDATE audit_chain_state
			    SET next_sequence = ?, head_sequence = ?, head_hash = ?, updated_at = ?
			  WHERE id = 1`,
			sequence+1, sequence, hash, formatTime(now)); updateErr != nil {
			return updateErr
		}
		stored = event
		stored.Sequence = sequence
		stored.Integrity = domain.AuditIntegrity{PrevHash: previous, Hash: hash}
		return nil
	})
	if err != nil {
		return domain.AuditEvent{}, mapError(err)
	}
	return stored, nil
}

// validateChainContinuity refuses an append when the state row and the retained head disagree
// in a way that cannot be repaired by a plain append. A direct SQL insert outside this
// repository is already an invariant violation; the check keeps it from silently extending the
// chain at a different predecessor.
func (a *auditRepo) validateChainContinuity(ctx context.Context, tx dbTX, sequence int64, previous string) error {
	var headSequence int64
	var headHash string
	err := tx.QueryRowContext(ctx,
		`SELECT head_sequence, head_hash FROM audit_chain_state WHERE id = 1`).
		Scan(&headSequence, &headHash)
	if err != nil {
		return err
	}
	if headSequence > 0 && sequence != headSequence+1 {
		// A gap is allowed only when the table is empty after retention; in that case the
		// state row is the only predecessor and next_sequence already advanced past it.
		var retained int64
		if countErr := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events`).Scan(&retained); countErr != nil {
			return countErr
		}
		if retained > 0 && sequence != headSequence+1 {
			return fmt.Errorf("%w: audit chain head is %d but next sequence is %d",
				persistence.ErrConflict, headSequence, sequence)
		}
	}
	if headSequence > 0 && previous != headHash && sequence == headSequence+1 {
		return fmt.Errorf("%w: audit chain predecessor does not match the committed head",
			persistence.ErrConflict)
	}
	return nil
}

// GetAuditEvent returns one retained event by sequence.
func (a *auditRepo) GetAuditEvent(ctx context.Context, sequence int64) (domain.AuditEvent, error) {
	var record auditcore.Record
	err := a.r.read().QueryRowContext(ctx,
		`SELECT `+auditRecordColumns+` FROM audit_events WHERE sequence = ?`, sequence).
		Scan(auditScanTargets(&record)...)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.AuditEvent{}, persistence.ErrNotFound
		}
		return domain.AuditEvent{}, mapError(err)
	}
	return hydrateAuditEvent(record)
}

// ListAuditEvents returns a cursor page ordered by sequence.
func (a *auditRepo) ListAuditEvents(ctx context.Context, filter persistence.AuditEventFilter, page persistence.Page) (persistence.AuditEventPage, error) {
	limit := page.Limit
	if limit <= 0 {
		limit = persistence.DefaultPageLimit
	}
	if limit > persistence.MaxPageLimit {
		limit = persistence.MaxPageLimit
	}
	cursor, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.AuditEventPage{}, err
	}
	query := `SELECT ` + auditRecordColumns + ` FROM audit_events WHERE 1 = 1`
	args := make([]any, 0, 6)
	if filter.Action != nil {
		query += ` AND action = ?`
		args = append(args, *filter.Action)
	}
	if filter.Outcome != nil {
		query += ` AND outcome = ?`
		args = append(args, string(*filter.Outcome))
	}
	if filter.TaskID != nil {
		query += ` AND task_id = ?`
		args = append(args, *filter.TaskID)
	}
	if filter.From != nil {
		query += ` AND occurred_at >= ?`
		args = append(args, formatTime(*filter.From))
	}
	if filter.To != nil {
		query += ` AND occurred_at <= ?`
		args = append(args, formatTime(*filter.To))
	}
	if cursor != "" {
		sequence, parseErr := strconv.ParseInt(cursor, 10, 64)
		if parseErr != nil {
			return persistence.AuditEventPage{}, fmt.Errorf("%w: audit cursor is not a sequence", persistence.ErrEmptyPage)
		}
		if page.Descending {
			query += ` AND sequence < ?`
		} else {
			query += ` AND sequence > ?`
		}
		args = append(args, sequence)
	}
	if page.Descending {
		query += ` ORDER BY sequence DESC`
	} else {
		query += ` ORDER BY sequence ASC`
	}
	query += ` LIMIT ?`
	args = append(args, limit+1)

	rows, err := a.r.read().QueryContext(ctx, query, args...)
	if err != nil {
		return persistence.AuditEventPage{}, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	result := persistence.AuditEventPage{Items: make([]domain.AuditEvent, 0, limit)}
	for rows.Next() {
		var record auditcore.Record
		if err := rows.Scan(auditScanTargets(&record)...); err != nil {
			return persistence.AuditEventPage{}, mapError(err)
		}
		event, err := hydrateAuditEvent(record)
		if err != nil {
			return persistence.AuditEventPage{}, err
		}
		result.Items = append(result.Items, event)
	}
	if err := rows.Err(); err != nil {
		return persistence.AuditEventPage{}, mapError(err)
	}
	if len(result.Items) > limit {
		result.HasMore = true
		result.Items = result.Items[:limit]
	}
	if len(result.Items) > 0 {
		result.NextCursor = encodeCursor(strconv.FormatInt(result.Items[len(result.Items)-1].Sequence, 10))
	}
	return result, nil
}

// AuditRecords returns raw retained records in ascending sequence order.
func (a *auditRepo) AuditRecords(ctx context.Context, fromSequence int64, limit int) ([]auditcore.Record, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	rows, err := a.r.read().QueryContext(ctx,
		`SELECT `+auditRecordColumns+` FROM audit_events WHERE sequence >= ? ORDER BY sequence ASC LIMIT ?`,
		fromSequence, limit)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	records := make([]auditcore.Record, 0, limit)
	for rows.Next() {
		var record auditcore.Record
		if err := rows.Scan(auditScanTargets(&record)...); err != nil {
			return nil, mapError(err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return records, nil
}

// AuditHead returns the committed head and legacy cutover.
func (a *auditRepo) AuditHead(ctx context.Context) (persistence.AuditHead, error) {
	var (
		head          persistence.AuditHead
		firstRecorded string
	)
	err := a.r.read().QueryRowContext(ctx,
		`SELECT next_sequence, head_sequence, head_hash, legacy_through_sequence, legacy_head_hash,
		        COALESCE((SELECT recorded_at FROM audit_events ORDER BY sequence ASC LIMIT 1), '')
		   FROM audit_chain_state WHERE id = 1`).
		Scan(&head.NextSequence, &head.HeadSequence, &head.HeadHash,
			&head.LegacyThroughSequence, &head.LegacyHeadHash, &firstRecorded)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.AuditHead{}, fmt.Errorf("%w: audit chain state is missing", persistence.ErrCorrupt)
		}
		return persistence.AuditHead{}, mapError(err)
	}
	if firstRecorded != "" {
		head.FirstRecordedAt, err = parseTime(firstRecorded)
		if err != nil {
			return persistence.AuditHead{}, fmt.Errorf("%w: first audit recorded_at: %w", persistence.ErrCorrupt, err)
		}
	}
	return head, nil
}

// LatestCheckpoint returns the newest signed checkpoint with its anchor receipts.
func (a *auditRepo) LatestCheckpoint(ctx context.Context) (domain.AuditCheckpoint, error) {
	query := `SELECT ` + auditCheckpointColumns + ` FROM audit_checkpoints
		ORDER BY sequence DESC, created_at DESC LIMIT 1`
	return a.scanCheckpoint(ctx, query)
}

// GetCheckpoint returns one checkpoint by id.
func (a *auditRepo) GetCheckpoint(ctx context.Context, id string) (domain.AuditCheckpoint, error) {
	query := `SELECT ` + auditCheckpointColumns + ` FROM audit_checkpoints WHERE id = ?`
	return a.scanCheckpoint(ctx, query, id)
}

// ListCheckpoints returns signed checkpoints ordered by sequence ascending.
func (a *auditRepo) ListCheckpoints(ctx context.Context, afterSequence int64, limit int) ([]domain.AuditCheckpoint, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	rows, err := a.r.read().QueryContext(ctx,
		`SELECT `+auditCheckpointColumns+` FROM audit_checkpoints
		  WHERE sequence > ? ORDER BY sequence ASC, created_at ASC LIMIT ?`,
		afterSequence, limit)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	checkpoints := make([]domain.AuditCheckpoint, 0, limit)
	for rows.Next() {
		checkpoint, err := scanAuditCheckpoint(rows)
		if err != nil {
			return nil, err
		}
		checkpoints = append(checkpoints, checkpoint)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	if err := rows.Close(); err != nil {
		return nil, mapError(err)
	}
	for index := range checkpoints {
		anchors, err := a.ListAnchors(ctx, checkpoints[index].ID)
		if err != nil {
			return nil, err
		}
		checkpoints[index].Anchors = anchors
	}
	return checkpoints, nil
}

func (a *auditRepo) scanCheckpoint(ctx context.Context, query string, args ...any) (domain.AuditCheckpoint, error) {
	checkpoint, err := scanAuditCheckpoint(a.r.read().QueryRowContext(ctx, query, args...))
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.AuditCheckpoint{}, persistence.ErrNotFound
		}
		return domain.AuditCheckpoint{}, err
	}
	checkpoint.Anchors, err = a.ListAnchors(ctx, checkpoint.ID)
	if err != nil {
		return domain.AuditCheckpoint{}, err
	}
	return checkpoint, nil
}

func scanAuditCheckpoint(scanner interface{ Scan(...any) error }) (domain.AuditCheckpoint, error) {
	var (
		checkpoint domain.AuditCheckpoint
		createdAt  string
	)
	err := scanner.Scan(
		&checkpoint.ID, &checkpoint.Sequence, &checkpoint.EventHash,
		&checkpoint.PreviousCheckpointHash, &checkpoint.Payload, &checkpoint.PayloadHash,
		&checkpoint.Signature, &checkpoint.SignerKeyID, &checkpoint.SignerAlgorithm,
		&checkpoint.SignerPublicKey, &createdAt, &checkpoint.LegacyThroughSequence,
	)
	if err != nil {
		return domain.AuditCheckpoint{}, mapError(err)
	}
	checkpoint.CreatedAt, err = parseTime(createdAt)
	if err != nil {
		return domain.AuditCheckpoint{}, fmt.Errorf("%w: checkpoint created_at: %w", persistence.ErrCorrupt, err)
	}
	return checkpoint, nil
}

// InsertCheckpoint persists one immutable signed checkpoint. Anchor receipts are written
// separately so a missing external anchor cannot prevent the local checkpoint from committing.
func (a *auditRepo) InsertCheckpoint(ctx context.Context, checkpoint domain.AuditCheckpoint) error {
	if checkpoint.ID == "" || checkpoint.Sequence < 1 || checkpoint.Payload == "" || checkpoint.Signature == "" {
		return fmt.Errorf("%w: checkpoint is incomplete", persistence.ErrInvalidRecord)
	}
	if checkpoint.CreatedAt.IsZero() {
		checkpoint.CreatedAt = a.r.store.clock.Now().UTC()
	}
	err := a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, execErr := tx.ExecContext(ctx,
			`INSERT INTO audit_checkpoints
			 (id, sequence, event_hash, previous_checkpoint_hash, payload, payload_hash,
			  signature, signer_key_id, signer_algorithm, signer_public_key, created_at,
			  legacy_through_sequence)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			checkpoint.ID, checkpoint.Sequence, checkpoint.EventHash,
			checkpoint.PreviousCheckpointHash, checkpoint.Payload, checkpoint.PayloadHash,
			checkpoint.Signature, checkpoint.SignerKeyID, checkpoint.SignerAlgorithm,
			checkpoint.SignerPublicKey, formatTime(checkpoint.CreatedAt),
			checkpoint.LegacyThroughSequence)
		return execErr
	})
	return mapError(err)
}

// SaveAnchor inserts or updates one anchor receipt.
func (a *auditRepo) SaveAnchor(ctx context.Context, receipt domain.AuditAnchorReceipt) error {
	if receipt.CheckpointID == "" || receipt.AnchorName == "" || receipt.Status == "" {
		return fmt.Errorf("%w: anchor receipt is incomplete", persistence.ErrInvalidRecord)
	}
	if receipt.UpdatedAt.IsZero() {
		receipt.UpdatedAt = a.r.store.clock.Now().UTC()
	}
	var anchoredAt any
	if receipt.AnchoredAt != nil {
		anchoredAt = formatTime(*receipt.AnchoredAt)
	}
	err := a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, execErr := tx.ExecContext(ctx,
			`INSERT INTO audit_checkpoint_anchors
			 (checkpoint_id, anchor_name, status, reference, detail, attempts, anchored_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT (checkpoint_id, anchor_name) DO UPDATE SET
			   status = excluded.status,
			   reference = excluded.reference,
			   detail = excluded.detail,
			   attempts = excluded.attempts,
			   anchored_at = excluded.anchored_at,
			   updated_at = excluded.updated_at`,
			receipt.CheckpointID, receipt.AnchorName, receipt.Status, receipt.Reference,
			receipt.Detail, receipt.Attempts, anchoredAt, formatTime(receipt.UpdatedAt))
		return execErr
	})
	return mapError(err)
}

// ListAnchors returns every anchor receipt for a checkpoint.
func (a *auditRepo) ListAnchors(ctx context.Context, checkpointID string) ([]domain.AuditAnchorReceipt, error) {
	rows, err := a.r.read().QueryContext(ctx,
		`SELECT checkpoint_id, anchor_name, status, reference, detail, attempts, anchored_at, updated_at
		   FROM audit_checkpoint_anchors WHERE checkpoint_id = ? ORDER BY anchor_name`,
		checkpointID)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	receipts := []domain.AuditAnchorReceipt{}
	for rows.Next() {
		var (
			receipt    domain.AuditAnchorReceipt
			anchoredAt sql.NullString
			updatedAt  string
		)
		if err := rows.Scan(&receipt.CheckpointID, &receipt.AnchorName, &receipt.Status,
			&receipt.Reference, &receipt.Detail, &receipt.Attempts, &anchoredAt, &updatedAt); err != nil {
			return nil, mapError(err)
		}
		if anchoredAt.Valid {
			parsed, parseErr := parseTime(anchoredAt.String)
			if parseErr != nil {
				return nil, fmt.Errorf("%w: anchor time: %w", persistence.ErrCorrupt, parseErr)
			}
			receipt.AnchoredAt = &parsed
		}
		receipt.UpdatedAt, err = parseTime(updatedAt)
		if err != nil {
			return nil, fmt.Errorf("%w: anchor updated_at: %w", persistence.ErrCorrupt, err)
		}
		receipts = append(receipts, receipt)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return receipts, nil
}

// InsertRetentionSegment records the explainable boundary before any delete.
func (a *auditRepo) InsertRetentionSegment(ctx context.Context, segment domain.AuditRetentionSegment) error {
	if segment.ID == "" || segment.FirstDeletedSequence < 1 ||
		segment.LastDeletedSequence < segment.FirstDeletedSequence ||
		segment.CheckpointID == "" || segment.LastDeletedHash == "" || segment.Reason == "" {
		return fmt.Errorf("%w: retention segment is incomplete", persistence.ErrInvalidRecord)
	}
	if segment.DeletedAt.IsZero() {
		segment.DeletedAt = a.r.store.clock.Now().UTC()
	}
	err := a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, execErr := tx.ExecContext(ctx,
			`INSERT INTO audit_retention_segments
			 (id, first_deleted_sequence, last_deleted_sequence, checkpoint_id,
			  last_deleted_hash, reason, deleted_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			segment.ID, segment.FirstDeletedSequence, segment.LastDeletedSequence,
			segment.CheckpointID, segment.LastDeletedHash, segment.Reason,
			formatTime(segment.DeletedAt))
		return execErr
	})
	return mapError(err)
}

// ListRetentionSegments returns retained segment boundaries in deletion order.
func (a *auditRepo) ListRetentionSegments(ctx context.Context) ([]domain.AuditRetentionSegment, error) {
	rows, err := a.r.read().QueryContext(ctx,
		`SELECT id, first_deleted_sequence, last_deleted_sequence, checkpoint_id,
		        last_deleted_hash, reason, deleted_at
		   FROM audit_retention_segments ORDER BY last_deleted_sequence ASC`)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	segments := []domain.AuditRetentionSegment{}
	for rows.Next() {
		var (
			segment   domain.AuditRetentionSegment
			deletedAt string
		)
		if err := rows.Scan(&segment.ID, &segment.FirstDeletedSequence,
			&segment.LastDeletedSequence, &segment.CheckpointID, &segment.LastDeletedHash,
			&segment.Reason, &deletedAt); err != nil {
			return nil, mapError(err)
		}
		segment.DeletedAt, err = parseTime(deletedAt)
		if err != nil {
			return nil, fmt.Errorf("%w: retention deleted_at: %w", persistence.ErrCorrupt, err)
		}
		segments = append(segments, segment)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return segments, nil
}

// DeleteAuditRange removes a complete prefix range. The schema trigger accepts it only when a
// matching retention segment exists in the same transaction.
func (a *auditRepo) DeleteAuditRange(ctx context.Context, firstSequence, lastSequence int64) (int64, error) {
	if firstSequence < 1 || lastSequence < firstSequence {
		return 0, fmt.Errorf("%w: invalid retention range", persistence.ErrInvalidRecord)
	}
	var deleted int64
	err := a.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, execErr := tx.ExecContext(ctx,
			`DELETE FROM audit_events WHERE sequence >= ? AND sequence <= ?`,
			firstSequence, lastSequence)
		if execErr != nil {
			return execErr
		}
		affected, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			return rowsErr
		}
		deleted = affected
		return nil
	})
	if err != nil {
		return 0, mapError(err)
	}
	return deleted, nil
}

// auditScanTargets returns the Scan destinations in auditRecordColumns order.
func auditScanTargets(record *auditcore.Record) []any {
	return []any{
		&record.Sequence, &record.ID, &record.OccurredAt, &record.RecordedAt, &record.Action,
		&record.Outcome, &record.ActorKind, &record.ActorID, &record.OwningUserID,
		&record.AgentID, &record.CredentialFingerprint, &record.TargetJSON, &record.TaskID,
		&record.PlanID, &record.ExportID, &record.RequestID, &record.Transport, &record.SourceIP,
		&record.UserAgent, &record.Sensitivity, &record.RedactionProfile,
		&record.RedactionRulesJSON, &record.RedactedFieldsJSON, &record.RedactedFieldCount,
		&record.DetailJSON, &record.PrevHash, &record.Hash, &record.CheckpointID,
	}
}

// hydrateAuditEvent converts the raw persisted form into the domain event. The chain verifier
// uses the raw form; this function is for the application service and list API.
func hydrateAuditEvent(record auditcore.Record) (domain.AuditEvent, error) {
	occurredAt, err := parseTime(record.OccurredAt)
	if err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: occurred_at: %w", persistence.ErrCorrupt, err)
	}
	recordedAt, err := parseTime(record.RecordedAt)
	if err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: recorded_at: %w", persistence.ErrCorrupt, err)
	}
	outcome, err := contract.ParseAuditOutcome(record.Outcome)
	if err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: outcome: %w", persistence.ErrCorrupt, err)
	}
	principalKind, err := contract.ParsePrincipalKind(record.ActorKind)
	if err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: actor kind: %w", persistence.ErrCorrupt, err)
	}
	sensitivity, err := contract.ParseSensitivity(record.Sensitivity)
	if err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: sensitivity: %w", persistence.ErrCorrupt, err)
	}
	profile, err := contract.ParseRedactionProfile(record.RedactionProfile)
	if err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: redaction profile: %w", persistence.ErrCorrupt, err)
	}
	var targets []map[string]string
	if err := unmarshalJSON(record.TargetJSON, &targets); err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: target: %w", persistence.ErrCorrupt, err)
	}
	scopes := make([]domain.ResourceScope, 0, len(targets))
	for _, target := range targets {
		scope, scopeErr := domain.NewResourceScope(domain.ScopeType(target["scope_type"]), target["scope_id"])
		if scopeErr != nil {
			return domain.AuditEvent{}, fmt.Errorf("%w: target scope: %w", persistence.ErrCorrupt, scopeErr)
		}
		scopes = append(scopes, scope)
	}
	var ruleValues []string
	if err := unmarshalJSON(record.RedactionRulesJSON, &ruleValues); err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: redaction rules: %w", persistence.ErrCorrupt, err)
	}
	rules := make([]contract.RedactionRule, 0, len(ruleValues))
	for _, value := range ruleValues {
		rule, ruleErr := contract.ParseRedactionRule(value)
		if ruleErr != nil {
			return domain.AuditEvent{}, fmt.Errorf("%w: redaction rule: %w", persistence.ErrCorrupt, ruleErr)
		}
		rules = append(rules, rule)
	}
	var redactedFields []string
	if err := unmarshalJSON(record.RedactedFieldsJSON, &redactedFields); err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: redacted fields: %w", persistence.ErrCorrupt, err)
	}
	detail := map[string]any{}
	if err := unmarshalJSON(record.DetailJSON, &detail); err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: detail: %w", persistence.ErrCorrupt, err)
	}
	event := domain.AuditEvent{
		ID:         record.ID,
		Sequence:   record.Sequence,
		OccurredAt: occurredAt,
		RecordedAt: recordedAt,
		Action:     record.Action,
		Outcome:    outcome,
		Actor: domain.AuditActor{
			Principal:             domain.Principal{Kind: principalKind, ID: record.ActorID},
			PrincipalKind:         principalKind,
			CredentialFingerprint: record.CredentialFingerprint,
		},
		Target:      scopes,
		RequestID:   record.RequestID,
		Transport:   domain.TransportKind(record.Transport),
		SourceIP:    record.SourceIP,
		UserAgent:   record.UserAgent,
		Sensitivity: sensitivity,
		Redaction: domain.RedactionRecord{
			Profile:            profile,
			RulesApplied:       rules,
			RedactedFields:     redactedFields,
			RedactedFieldCount: int(record.RedactedFieldCount),
		},
		Detail: detail,
		Integrity: domain.AuditIntegrity{
			PrevHash: record.PrevHash,
			Hash:     record.Hash,
		},
	}
	if record.OwningUserID != "" {
		value := record.OwningUserID
		event.Actor.OwningUserID = &value
	}
	if record.AgentID != "" {
		value := record.AgentID
		event.Actor.AgentID = &value
	}
	if record.TaskID != "" {
		value := record.TaskID
		event.TaskID = &value
	}
	if record.PlanID != "" {
		value := record.PlanID
		event.PlanID = &value
	}
	if record.ExportID != "" {
		value := record.ExportID
		event.ExportID = &value
	}
	if record.CheckpointID != "" {
		value := record.CheckpointID
		event.Integrity.CheckpointID = &value
	}
	return event, nil
}

func stringPtrValue[T ~string](value *T) string {
	if value == nil {
		return ""
	}
	return string(*value)
}

func nullableFromString(value string) any {
	if value == "" {
		return nil
	}
	return value
}
