package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// resourceGraphRepo implements the typed Resource Graph owned by Issue #40.
//
// The table stores the effective edge; a separate append-only history table stores every value
// the edge replaced. That split lets a removed edge stay addressable while an explicit
// administrator correction can restore it without losing the removal evidence.
type resourceGraphRepo struct {
	r *repos
}

var _ persistence.ResourceGraphRepository = (*resourceGraphRepo)(nil)

// relationshipColumns is the projection shared by every relationship read.
const relationshipColumns = `
       from_resource_id, to_resource_id, relationship_type, source, visibility,
       confidence, observed_at, last_seen_at, confirmed_at, confirmed_by,
       revision, miss_count, updated_at`

// relationshipColumnsAliased is the same projection qualified for a query that joins resources.
// `visibility` exists on both tables, so an unqualified projection would be ambiguous.
const relationshipColumnsAliased = `
       r.from_resource_id, r.to_resource_id, r.relationship_type, r.source, r.visibility,
       r.confidence, r.observed_at, r.last_seen_at, r.confirmed_at, r.confirmed_by,
       r.revision, r.miss_count, r.updated_at`


// GetRelationship returns one edge or ErrNotFound.
func (g *resourceGraphRepo) GetRelationship(ctx context.Context,
	key domain.RelationshipKey) (domain.Relationship, error) {
	if key.From == "" || key.To == "" || !domain.IsKnownRelationshipType(key.Type) {
		return domain.Relationship{}, fmt.Errorf("%w: a typed relationship key is required",
			persistence.ErrInvalidRecord)
	}
	query := `SELECT` + relationshipColumns + `
  FROM resource_relationships
 WHERE from_resource_id = ? AND to_resource_id = ? AND relationship_type = ?`
	relationship, err := scanRelationship(g.r.read().QueryRowContext(ctx, query,
		key.From, key.To, string(key.Type)))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.Relationship{}, persistence.ErrNotFound
		}
		return domain.Relationship{}, fmt.Errorf("read relationship: %w", err)
	}
	return relationship, nil
}

// scanRow is the small surface shared by *sql.Row and *sql.Rows.
type scanRow interface {
	Scan(dest ...any) error
}

// scanRelationship reads one projection built from relationshipColumns.
func scanRelationship(row scanRow) (domain.Relationship, error) {
	var (
		relationship domain.Relationship
		kind         string
		source       string
		visibility   string
		observedAt   string
		lastSeenAt   string
		confirmedAt  sql.NullString
		updatedAt    string
	)
	if err := row.Scan(
		&relationship.FromResourceID, &relationship.ToResourceID, &kind, &source, &visibility,
		&relationship.Confidence, &observedAt, &lastSeenAt, &confirmedAt,
		&relationship.ConfirmedBy, &relationship.Revision, &relationship.MissCount, &updatedAt,
	); err != nil {
		return domain.Relationship{}, err
	}
	parsedType, err := contract.ParseRelationshipType(kind)
	if err != nil {
		return domain.Relationship{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedSource, err := contract.ParseRelationshipSource(source)
	if err != nil {
		return domain.Relationship{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedVisibility, err := contract.ParseResourceVisibility(visibility)
	if err != nil {
		return domain.Relationship{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	relationship.Type = parsedType
	relationship.Source = parsedSource
	relationship.Visibility = parsedVisibility
	if relationship.ObservedAt, err = parseTime(observedAt); err != nil {
		return domain.Relationship{}, err
	}
	if relationship.LastSeenAt, err = parseTime(lastSeenAt); err != nil {
		return domain.Relationship{}, err
	}
	if relationship.UpdatedAt, err = parseTime(updatedAt); err != nil {
		return domain.Relationship{}, err
	}
	confirmed, err := parseTimePtr(confirmedAt)
	if err != nil {
		return domain.Relationship{}, err
	}
	relationship.ConfirmedAt = confirmed
	return relationship, nil
}

// ApplyRelationships reconciles one batch of assertions.
func (g *resourceGraphRepo) ApplyRelationships(ctx context.Context,
	observations []domain.RelationshipObservation, now domain.Timestamp) (persistence.RelationshipApplyResult, error) {
	if now.IsZero() {
		return persistence.RelationshipApplyResult{}, fmt.Errorf("%w: reconciliation instant is required",
			persistence.ErrInvalidRecord)
	}
	if len(observations) > 20000 {
		return persistence.RelationshipApplyResult{}, fmt.Errorf("%w: too many relationships",
			persistence.ErrInvalidRecord)
	}
	observations = append([]domain.RelationshipObservation(nil), observations...)
	// A batch may not assert the same edge twice: two different values for one key would make
	// the result depend on iteration order.
	seen := make(map[domain.RelationshipKey]struct{}, len(observations))
	for index, observation := range observations {
		if err := observation.Validate(); err != nil {
			return persistence.RelationshipApplyResult{}, fmt.Errorf("%w: relationship %d: %w",
				persistence.ErrInvalidRecord, index, err)
		}
		key := domain.RelationshipKey{From: observation.FromResourceID, To: observation.ToResourceID, Type: observation.Type}
		if _, duplicate := seen[key]; duplicate {
			return persistence.RelationshipApplyResult{}, fmt.Errorf("%w: relationship %d is asserted twice",
				persistence.ErrInvalidRecord, index)
		}
		seen[key] = struct{}{}
	}
	sort.Slice(observations, func(i, j int) bool {
		left, right := observations[i], observations[j]
		if left.FromResourceID != right.FromResourceID {
			return left.FromResourceID < right.FromResourceID
		}
		if left.Type != right.Type {
			return left.Type < right.Type
		}
		return left.ToResourceID < right.ToResourceID
	})

	result := persistence.RelationshipApplyResult{}
	err := g.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		for _, observation := range observations {
			relationship, conflict, changed, applyErr := applyRelationshipObservationTx(ctx, tx, observation, now)
			if applyErr != nil {
				return applyErr
			}
			if changed {
				result.Relationships = append(result.Relationships, relationship)
			}
			if conflict != nil {
				result.Conflicts = append(result.Conflicts, *conflict)
			}
		}
		return nil
	})
	if err != nil {
		return persistence.RelationshipApplyResult{}, err
	}
	return result, nil
}

// applyRelationshipObservationTx reconciles one observation inside the caller's transaction.
//
// It looks up the effective edge for a functional relationship even when the incoming target is
// different, so a second `runs_on` target becomes a candidate instead of a second effective
// answer. A non-functional relationship keeps several targets, so its identity is the exact
// typed direction.
func applyRelationshipObservationTx(ctx context.Context, tx dbTX,
	observation domain.RelationshipObservation, now domain.Timestamp) (domain.Relationship, *domain.RelationshipConflict, bool, error) {
	if err := observation.Validate(); err != nil {
		return domain.Relationship{}, nil, false, fmt.Errorf("%w: %w",
			persistence.ErrInvalidRecord, err)
	}
	if now.IsZero() {
		return domain.Relationship{}, nil, false, fmt.Errorf("%w: reconciliation instant is required",
			persistence.ErrInvalidRecord)
	}
	if err := ensureResourceTx(ctx, tx, observation.FromResourceID); err != nil {
		return domain.Relationship{}, nil, false, err
	}
	if err := ensureResourceTx(ctx, tx, observation.ToResourceID); err != nil {
		return domain.Relationship{}, nil, false, err
	}

	current, err := effectiveRelationshipTx(ctx, tx, observation)
	if err != nil {
		return domain.Relationship{}, nil, false, err
	}

	if current != nil && current.Key() != (domain.RelationshipKey{
		From: observation.FromResourceID, To: observation.ToResourceID, Type: observation.Type,
	}) {
		return reconcileFunctionalTargetTx(ctx, tx, *current, observation, now)
	}

	if current == nil {
		inserted, insertErr := insertRelationshipTx(ctx, tx, observation, now)
		return inserted, nil, insertErr == nil, insertErr
	}

	result, reconcileErr := domain.ReconcileRelationship(current, observation, now)
	if reconcileErr != nil {
		return domain.Relationship{}, nil, false, reconcileErr
	}
	switch result.Decision {
	case domain.RelationshipDecisionIgnore:
		return result.Relationship, nil, false, nil
	case domain.RelationshipDecisionConflict:
		candidate, candidateErr := upsertConflictTx(ctx, tx, *result.Candidate)
		if candidateErr != nil {
			return domain.Relationship{}, nil, false, candidateErr
		}
		return result.Relationship, &candidate, false, nil
	case domain.RelationshipDecisionInsert:
		inserted, insertErr := insertRelationshipTx(ctx, tx, observation, now)
		return inserted, nil, insertErr == nil, insertErr
	case domain.RelationshipDecisionUpdate:
		if result.Relationship.Key() != current.Key() {
			return replaceRelationshipTx(ctx, tx, *current, observation, now)
		}
		if err := updateRelationshipTx(ctx, tx, *current, result.Relationship, now, "updated"); err != nil {
			return domain.Relationship{}, nil, false, err
		}
		return result.Relationship, nil, true, nil
	default:
		return domain.Relationship{}, nil, false, fmt.Errorf("%w: undeclared reconcile decision %q",
			persistence.ErrCorrupt, result.Decision)
	}
}

// effectiveRelationshipTx returns the stored edge the observation must be reconciled against.
//
// For a functional kind, an effective edge with a different target is the current answer; this is
// what turns a second `runs_on` claim into a conflict. For a non-functional kind, only the exact
// typed direction can be the current answer.
func effectiveRelationshipTx(ctx context.Context, tx dbTX,
	observation domain.RelationshipObservation) (*domain.Relationship, error) {
	exactQuery := `SELECT` + relationshipColumns + `
  FROM resource_relationships
 WHERE from_resource_id = ? AND to_resource_id = ? AND relationship_type = ?`
	exact, exactErr := scanRelationship(tx.QueryRowContext(ctx, exactQuery,
		observation.FromResourceID, observation.ToResourceID, string(observation.Type)))
	exactFound := exactErr == nil
	if exactErr != nil && !errors.Is(exactErr, sql.ErrNoRows) {
		return nil, fmt.Errorf("read relationship: %w", exactErr)
	}
	if !domain.IsFunctionalRelationship(observation.Type) {
		if !exactFound {
			return nil, nil
		}
		return &exact, nil
	}
	if exactFound && exact.Visibility != domain.RelationshipVisibilityRemoved {
		return &exact, nil
	}

	// A functional edge has at most one effective row. If the exact row is removed, this finds
	// an effective successor instead; the removed row is history and must not hide the current
	// answer.
	query := `SELECT` + relationshipColumns + `
  FROM resource_relationships
 WHERE from_resource_id = ? AND relationship_type = ? AND visibility <> 'removed'
 LIMIT 2`
	rows, err := tx.QueryContext(ctx, query, observation.FromResourceID, string(observation.Type))
	if err != nil {
		return nil, fmt.Errorf("read effective relationship: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var found []domain.Relationship
	for rows.Next() {
		relationship, scanErr := scanRelationship(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("scan effective relationship: %w", scanErr)
		}
		found = append(found, relationship)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate effective relationships: %w", err)
	}
	switch len(found) {
	case 0:
		if exactFound {
			return &exact, nil
		}
		return nil, nil
	case 1:
		return &found[0], nil
	default:
		return nil, fmt.Errorf("%w: more than one effective %s relationship from %s",
			persistence.ErrCorrupt, observation.Type, observation.FromResourceID)
	}
}

// insertRelationshipTx writes a new effective edge.
func insertRelationshipTx(ctx context.Context, tx dbTX, observation domain.RelationshipObservation,
	now domain.Timestamp) (domain.Relationship, error) {
	result, err := domain.ReconcileRelationship(nil, observation, now)
	if err != nil {
		return domain.Relationship{}, err
	}
	edge := result.Relationship
	if err := insertRelationshipRow(ctx, tx, edge); err != nil {
		return domain.Relationship{}, err
	}
	return edge, nil
}

// insertRelationshipRow is the INSERT used by insert/replace.
func insertRelationshipRow(ctx context.Context, tx dbTX, edge domain.Relationship) error {
	_, err := tx.ExecContext(ctx, `
INSERT INTO resource_relationships (
    from_resource_id, to_resource_id, relationship_type, source, visibility,
    confidence, observed_at, last_seen_at, confirmed_at, confirmed_by,
    revision, miss_count, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		edge.FromResourceID, edge.ToResourceID, string(edge.Type), string(edge.Source),
		string(edge.Visibility), edge.Confidence, formatTime(edge.ObservedAt),
		formatTime(edge.LastSeenAt), formatTimePtr(edge.ConfirmedAt), edge.ConfirmedBy,
		edge.Revision, edge.MissCount, formatTime(edge.UpdatedAt))
	if err != nil {
		return fmt.Errorf("insert relationship %s -[%s]-> %s: %w",
			edge.FromResourceID, edge.Type, edge.ToResourceID, err)
	}
	return nil
}

// reconcileFunctionalTargetTx handles a functional relation whose incoming target differs from
// the effective target.
//
// A lower-priority or older claim changes nothing. A newer same-priority claim from a non-admin
// source is a candidate, not a silent replacement. An administrator correction takes effect
// immediately, because the human decision is the adjudication authority. A removed target is
// history, so a fresh claim starts a new effective edge instead of conflicting with it.
func reconcileFunctionalTargetTx(ctx context.Context, tx dbTX, current domain.Relationship,
	observation domain.RelationshipObservation, now domain.Timestamp) (domain.Relationship, *domain.RelationshipConflict, bool, error) {
	decision, candidate, err := domain.DecideFunctionalTarget(current, observation, now)
	if err != nil {
		return domain.Relationship{}, nil, false, err
	}
	switch decision {
	case domain.FunctionalTargetIgnore:
		return current, nil, false, nil
	case domain.FunctionalTargetConflict:
		stored, upsertErr := upsertConflictTx(ctx, tx, *candidate)
		if upsertErr != nil {
			return domain.Relationship{}, nil, false, upsertErr
		}
		return current, &stored, false, nil
	case domain.FunctionalTargetReplace:
		return replaceRelationshipTx(ctx, tx, current, observation, now)
	default:
		return domain.Relationship{}, nil, false, fmt.Errorf(
			"%w: undeclared functional target decision %q", persistence.ErrCorrupt, decision)
	}
}

// replaceRelationshipTx replaces a functional target with a higher-priority or admin value.
func replaceRelationshipTx(ctx context.Context, tx dbTX, current domain.Relationship,
	observation domain.RelationshipObservation, now domain.Timestamp) (domain.Relationship, *domain.RelationshipConflict, bool, error) {
	if !domain.IsFunctionalRelationship(current.Type) {
		return domain.Relationship{}, nil, false, fmt.Errorf("%w: a non-functional edge cannot replace another target",
			persistence.ErrInvalidRecord)
	}
	if current.Visibility != domain.RelationshipVisibilityRemoved {
		if err := tombstoneRelationshipTx(ctx, tx, current, now, "superseded"); err != nil {
			return domain.Relationship{}, nil, false, err
		}
	}
	replacement, err := upsertReplacementTx(ctx, tx, observation, now)
	if err != nil {
		return domain.Relationship{}, nil, false, err
	}
	if replacement.Visibility == domain.RelationshipVisibilityRemoved {
		// The historical row outranked the incoming source. Fail closed instead of leaving the
		// graph with the previous target tombstoned and no effective answer.
		return domain.Relationship{}, nil, false, fmt.Errorf(
			"%w: the historical relationship outranks the replacement", persistence.ErrConflict)
	}
	// A replacement changes the answer the open candidates argued about. They remain evidence
	// but cannot be confirmed against the new target without a fresh decision.
	if err := supersedeConflictsTx(ctx, tx, current.FromResourceID, current.Type, now,
		"system", ""); err != nil {
		return domain.Relationship{}, nil, false, err
	}
	return replacement, nil, true, nil
}

// upsertReplacementTx writes the winning target, restoring an existing historical row with the
// same typed direction instead of colliding with the primary key.
func upsertReplacementTx(ctx context.Context, tx dbTX,
	observation domain.RelationshipObservation, now domain.Timestamp) (domain.Relationship, error) {
	key := domain.RelationshipKey{From: observation.FromResourceID,
		To: observation.ToResourceID, Type: observation.Type}
	existing, err := getRelationshipTx(ctx, tx, key)
	if errors.Is(err, persistence.ErrNotFound) {
		return insertRelationshipTx(ctx, tx, observation, now)
	}
	if err != nil {
		return domain.Relationship{}, err
	}
	if existing.Visibility == domain.RelationshipVisibilityRemoved &&
		observation.Source != domain.RelationshipSourceAgentDiscovery &&
		domain.RelationshipSourcePriority(observation.Source) >=
			domain.RelationshipSourcePriority(existing.Source) {
		// A removed row is history. An explicit administrator or executor claim starts a new
		// effective value instead of being blocked by the old source's priority.
		built, buildErr := domain.ReconcileRelationship(nil, observation, now)
		if buildErr != nil {
			return domain.Relationship{}, buildErr
		}
		replacement := built.Relationship
		replacement.Revision = existing.Revision + 1
		if err := updateRelationshipTx(ctx, tx, existing, replacement, now,
			"restored"); err != nil {
			return domain.Relationship{}, err
		}
		return replacement, nil
	}
	result, err := domain.ReconcileRelationship(&existing, observation, now)
	if err != nil {
		return domain.Relationship{}, err
	}
	switch result.Decision {
	case domain.RelationshipDecisionUpdate:
		if err := updateRelationshipTx(ctx, tx, existing, result.Relationship, now,
			"replaced"); err != nil {
			return domain.Relationship{}, err
		}
		return result.Relationship, nil
	case domain.RelationshipDecisionIgnore:
		return existing, nil
	default:
		return domain.Relationship{}, fmt.Errorf("%w: a replacement did not become effective",
			persistence.ErrConflict)
	}
}

// updateRelationshipTx records the previous value and writes the accepted one.
func updateRelationshipTx(ctx context.Context, tx dbTX, previous, next domain.Relationship,
	now domain.Timestamp, reason string) error {
	// A miss-count-only update keeps the revision: the effective value did not change, and the
	// history table is keyed by the revision it replaced. Recording it would collide with the
	// previous row on the next miss.
	if previous.Revision != next.Revision {
		if err := insertRelationshipHistoryTx(ctx, tx, previous, reason, now); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `
UPDATE resource_relationships
   SET to_resource_id = ?, relationship_type = ?, source = ?, visibility = ?,
       confidence = ?, observed_at = ?, last_seen_at = ?, confirmed_at = ?,
       confirmed_by = ?, revision = ?, miss_count = ?, updated_at = ?
 WHERE from_resource_id = ? AND to_resource_id = ? AND relationship_type = ?`,
		next.ToResourceID, string(next.Type), string(next.Source), string(next.Visibility),
		next.Confidence, formatTime(next.ObservedAt), formatTime(next.LastSeenAt),
		formatTimePtr(next.ConfirmedAt), next.ConfirmedBy, next.Revision, next.MissCount,
		formatTime(next.UpdatedAt),
		previous.FromResourceID, previous.ToResourceID, string(previous.Type))
	if err != nil {
		return fmt.Errorf("update relationship %s -[%s]-> %s: %w",
			previous.FromResourceID, previous.Type, previous.ToResourceID, err)
	}
	return nil
}

// tombstoneRelationshipTx marks an effective edge removed and retains the prior value.
func tombstoneRelationshipTx(ctx context.Context, tx dbTX, current domain.Relationship,
	now domain.Timestamp, reason string) error {
	if current.Visibility == domain.RelationshipVisibilityRemoved {
		return nil
	}
	removed := current
	removed.Visibility = domain.RelationshipVisibilityRemoved
	removed.Revision = current.Revision + 1
	removed.UpdatedAt = now.UTC()
	return updateRelationshipTx(ctx, tx, current, removed, now, reason)
}

// insertRelationshipHistoryTx appends one previous value. It is called before every material
// change, so the effective row plus this table explain the whole lifecycle.
func insertRelationshipHistoryTx(ctx context.Context, tx dbTX, edge domain.Relationship,
	reason string, now domain.Timestamp) error {
	_, err := tx.ExecContext(ctx, `
INSERT INTO resource_relationship_history (
    from_resource_id, to_resource_id, relationship_type, revision, source, visibility,
    confidence, observed_at, last_seen_at, confirmed_at, confirmed_by, miss_count,
    reason, recorded_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		edge.FromResourceID, edge.ToResourceID, string(edge.Type), edge.Revision,
		string(edge.Source), string(edge.Visibility), edge.Confidence,
		formatTime(edge.ObservedAt), formatTime(edge.LastSeenAt),
		formatTimePtr(edge.ConfirmedAt), edge.ConfirmedBy, edge.MissCount,
		reason, formatTime(now))
	if err != nil {
		return fmt.Errorf("record relationship history: %w", err)
	}
	return nil
}

// upsertConflictTx records or refreshes one open candidate.
//
// A repeated challenge for the same target refreshes the candidate instead of growing an
// unbounded queue. The retained effective edge is captured again so an administrator sees the
// value that was current when the candidate was last observed.
func upsertConflictTx(ctx context.Context, tx dbTX,
	candidate domain.RelationshipConflict) (domain.RelationshipConflict, error) {
	const selectOpen = `
SELECT id FROM resource_relationship_conflicts
 WHERE state = 'open' AND from_resource_id = ? AND relationship_type = ?
   AND candidate_to_resource_id = ?`
	var existingID string
	err := tx.QueryRowContext(ctx, selectOpen, candidate.FromResourceID,
		string(candidate.Type), candidate.ToResourceID).Scan(&existingID)
	switch {
	case err == nil:
		_, updateErr := tx.ExecContext(ctx, `
UPDATE resource_relationship_conflicts
   SET candidate_source = ?, candidate_visibility = ?, candidate_observed_at = ?,
       current_to_resource_id = ?, current_source = ?, current_observed_at = ?
 WHERE id = ?`,
			string(candidate.CandidateSource), string(candidate.CandidateVisibility),
			formatTime(candidate.CandidateObservedAt), candidate.CurrentToResourceID,
			string(candidate.CurrentSource), formatTime(candidate.CurrentObservedAt), existingID)
		if updateErr != nil {
			return domain.RelationshipConflict{}, fmt.Errorf("refresh relationship conflict: %w", updateErr)
		}
		candidate.ID = existingID
		return candidate, nil
	case !errors.Is(err, sql.ErrNoRows):
		return domain.RelationshipConflict{}, fmt.Errorf("read relationship conflict: %w", err)
	}

	id, err := idgen.UUID()
	if err != nil {
		return domain.RelationshipConflict{}, fmt.Errorf("generate conflict id: %w", err)
	}
	candidate.ID = id
	if _, err := tx.ExecContext(ctx, `
INSERT INTO resource_relationship_conflicts (
    id, from_resource_id, candidate_to_resource_id, current_to_resource_id,
    relationship_type, candidate_source, candidate_visibility, candidate_observed_at,
    current_source, current_observed_at, state, detected_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)`,
		candidate.ID, candidate.FromResourceID, candidate.ToResourceID,
		candidate.CurrentToResourceID, string(candidate.Type), string(candidate.CandidateSource),
		string(candidate.CandidateVisibility), formatTime(candidate.CandidateObservedAt),
		string(candidate.CurrentSource), formatTime(candidate.CurrentObservedAt),
		formatTime(candidate.DetectedAt)); err != nil {
		return domain.RelationshipConflict{}, fmt.Errorf("record relationship conflict: %w", err)
	}
	return candidate, nil
}

// supersedeConflictsTx closes every open candidate for one functional edge except the one being
// decided. A replacement by a higher-priority source makes the old argument historical.
func supersedeConflictsTx(ctx context.Context, tx dbTX, fromResourceID domain.ResourceID,
	kind domain.RelationshipType, now domain.Timestamp, resolvedBy, auditEventID string) error {
	_, err := tx.ExecContext(ctx, `
UPDATE resource_relationship_conflicts
   SET state = 'superseded', resolved_by = ?, resolved_at = ?, audit_event_id = ?
 WHERE state = 'open' AND from_resource_id = ? AND relationship_type = ?`,
		resolvedBy, formatTime(now), auditEventID, fromResourceID, string(kind))
	if err != nil {
		return fmt.Errorf("supersede relationship conflicts: %w", err)
	}
	return nil
}

// ResolveConflict confirms or rejects one open candidate.
func (g *resourceGraphRepo) ResolveConflict(ctx context.Context, conflictID string, approve bool,
	resolvedBy string, now domain.Timestamp, auditEventID string) (domain.RelationshipConflict, error) {
	if conflictID == "" || strings.TrimSpace(resolvedBy) == "" || now.IsZero() {
		return domain.RelationshipConflict{}, fmt.Errorf("%w: conflict id, resolver and instant are required",
			persistence.ErrInvalidRecord)
	}
	var resolved domain.RelationshipConflict
	err := g.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		candidate, err := readConflictTx(ctx, tx, conflictID)
		if err != nil {
			return err
		}
		if candidate.State != domain.RelationshipConflictOpen {
			return fmt.Errorf("%w: the relationship conflict is already %s",
				persistence.ErrConflict, candidate.State)
		}
		if approve {
			current, err := effectiveConflictTargetTx(ctx, tx, candidate)
			if err != nil {
				return err
			}
			if current != nil {
				if err := tombstoneRelationshipTx(ctx, tx, *current, now, "superseded_by_conflict_resolution"); err != nil {
					return err
				}
			}
			observation := domain.RelationshipObservation{
				FromResourceID: candidate.FromResourceID,
				ToResourceID:   candidate.ToResourceID,
				Type:           candidate.Type,
				Source:         domain.RelationshipSourceAdmin,
				Visibility:     domain.RelationshipVisibilityActive,
				ObservedAt:     candidate.CandidateObservedAt,
				ConfirmedBy:    resolvedBy,
			}
			confirmed := now
			observation.ConfirmedAt = &confirmed
			if err := writeConfirmedRelationshipTx(ctx, tx, observation, now); err != nil {
				return err
			}
		}
		state := domain.RelationshipConflictRejected
		if approve {
			state = domain.RelationshipConflictConfirmed
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE resource_relationship_conflicts
   SET state = ?, resolved_by = ?, resolved_at = ?, audit_event_id = ?
 WHERE id = ?`,
			string(state), resolvedBy, formatTime(now), auditEventID, conflictID); err != nil {
			return fmt.Errorf("resolve relationship conflict: %w", err)
		}
		if approve {
			// Confirming one answer supersedes the other challengers for the same functional
			// edge. Rejecting one leaves the remaining candidates available for a separate
			// decision.
			if err := supersedeConflictsTx(ctx, tx, candidate.FromResourceID, candidate.Type,
				now, resolvedBy, auditEventID); err != nil {
				return err
			}
		}
		resolved, err = readConflictTx(ctx, tx, conflictID)
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return domain.RelationshipConflict{}, err
	}
	return resolved, nil
}

// writeConfirmedRelationshipTx writes the administrator-confirmed target so an existing
// historical row with the same typed direction is restored instead of colliding with the primary
// key.
func writeConfirmedRelationshipTx(ctx context.Context, tx dbTX,
	observation domain.RelationshipObservation, now domain.Timestamp) error {
	key := domain.RelationshipKey{From: observation.FromResourceID, To: observation.ToResourceID,
		Type: observation.Type}
	current, err := getRelationshipTx(ctx, tx, key)
	if errors.Is(err, persistence.ErrNotFound) {
		_, err = insertRelationshipTx(ctx, tx, observation, now)
		return err
	}
	if err != nil {
		return err
	}
	result, err := domain.ReconcileRelationship(&current, observation, now)
	if err != nil {
		return err
	}
	if result.Decision != domain.RelationshipDecisionUpdate {
		return fmt.Errorf("%w: the administrator value did not become effective",
			persistence.ErrConflict)
	}
	return updateRelationshipTx(ctx, tx, current, result.Relationship, now, "confirmed")
}

// effectiveConflictTargetTx finds the effective edge a candidate's confirmation would replace.
func effectiveConflictTargetTx(ctx context.Context, tx dbTX,
	candidate domain.RelationshipConflict) (*domain.Relationship, error) {
	if domain.IsFunctionalRelationship(candidate.Type) {
		query := `SELECT` + relationshipColumns + `
  FROM resource_relationships
 WHERE from_resource_id = ? AND relationship_type = ? AND visibility <> 'removed'
 LIMIT 2`
		rows, err := tx.QueryContext(ctx, query, candidate.FromResourceID, string(candidate.Type))
		if err != nil {
			return nil, fmt.Errorf("read effective conflict target: %w", err)
		}
		defer func() { _ = rows.Close() }()
		var found []domain.Relationship
		for rows.Next() {
			relationship, scanErr := scanRelationship(rows)
			if scanErr != nil {
				return nil, fmt.Errorf("scan effective conflict target: %w", scanErr)
			}
			found = append(found, relationship)
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("iterate effective conflict target: %w", err)
		}
		if len(found) > 1 {
			return nil, fmt.Errorf("%w: more than one effective %s relationship from %s",
				persistence.ErrCorrupt, candidate.Type, candidate.FromResourceID)
		}
		if len(found) == 0 {
			return nil, nil
		}
		return &found[0], nil
	}
	key := domain.RelationshipKey{From: candidate.FromResourceID, To: candidate.ToResourceID, Type: candidate.Type}
	relationship, err := getRelationshipTx(ctx, tx, key)
	if errors.Is(err, persistence.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &relationship, nil
}

// getRelationshipTx reads one exact edge inside a transaction.
func getRelationshipTx(ctx context.Context, tx dbTX, key domain.RelationshipKey) (domain.Relationship, error) {
	query := `SELECT` + relationshipColumns + `
  FROM resource_relationships
 WHERE from_resource_id = ? AND to_resource_id = ? AND relationship_type = ?`
	relationship, err := scanRelationship(tx.QueryRowContext(ctx, query,
		key.From, key.To, string(key.Type)))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.Relationship{}, persistence.ErrNotFound
		}
		return domain.Relationship{}, fmt.Errorf("read relationship: %w", err)
	}
	return relationship, nil
}

// readConflictTx reads one candidate.
func readConflictTx(ctx context.Context, tx dbTX, id string) (domain.RelationshipConflict, error) {
	const query = `
SELECT id, from_resource_id, candidate_to_resource_id, current_to_resource_id,
       relationship_type, candidate_source, candidate_visibility, candidate_observed_at,
       current_source, current_observed_at, state, detected_at, resolved_by, resolved_at,
       audit_event_id
  FROM resource_relationship_conflicts
 WHERE id = ?`
	candidate, err := scanConflict(tx.QueryRowContext(ctx, query, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.RelationshipConflict{}, persistence.ErrNotFound
		}
		return domain.RelationshipConflict{}, fmt.Errorf("read relationship conflict: %w", err)
	}
	return candidate, nil
}

// scanConflict reads one candidate row.
func scanConflict(row scanRow) (domain.RelationshipConflict, error) {
	var (
		candidate           domain.RelationshipConflict
		kind                string
		candidateSource     string
		candidateVisibility string
		candidateObservedAt string
		currentSource       string
		currentObservedAt   string
		state               string
		detectedAt          string
		resolvedAt          sql.NullString
	)
	if err := row.Scan(&candidate.ID, &candidate.FromResourceID, &candidate.ToResourceID,
		&candidate.CurrentToResourceID, &kind, &candidateSource, &candidateVisibility,
		&candidateObservedAt, &currentSource, &currentObservedAt, &state, &detectedAt,
		&candidate.ResolvedBy, &resolvedAt, &candidate.AuditEventID); err != nil {
		return domain.RelationshipConflict{}, err
	}
	parsedType, err := contract.ParseRelationshipType(kind)
	if err != nil {
		return domain.RelationshipConflict{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedCandidateSource, err := contract.ParseRelationshipSource(candidateSource)
	if err != nil {
		return domain.RelationshipConflict{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedCandidateVisibility, err := contract.ParseResourceVisibility(candidateVisibility)
	if err != nil {
		return domain.RelationshipConflict{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedCurrentSource, err := contract.ParseRelationshipSource(currentSource)
	if err != nil {
		return domain.RelationshipConflict{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedState := domain.RelationshipConflictState(state)
	if !domain.IsKnownRelationshipConflictState(parsedState) {
		return domain.RelationshipConflict{}, fmt.Errorf("%w: undeclared conflict state %q",
			persistence.ErrCorrupt, state)
	}
	candidate.Type = parsedType
	candidate.CandidateSource = parsedCandidateSource
	candidate.CandidateVisibility = parsedCandidateVisibility
	candidate.CurrentSource = parsedCurrentSource
	candidate.State = parsedState
	if candidate.CandidateObservedAt, err = parseTime(candidateObservedAt); err != nil {
		return domain.RelationshipConflict{}, err
	}
	if candidate.CurrentObservedAt, err = parseTime(currentObservedAt); err != nil {
		return domain.RelationshipConflict{}, err
	}
	if candidate.DetectedAt, err = parseTime(detectedAt); err != nil {
		return domain.RelationshipConflict{}, err
	}
	resolved, err := parseTimePtr(resolvedAt)
	if err != nil {
		return domain.RelationshipConflict{}, err
	}
	candidate.ResolvedAt = resolved
	return candidate, nil
}

// ensureResourceTx rejects an edge whose endpoint was never observed. The direction is part of
// the graph, so a dangling endpoint cannot be stored.
func ensureResourceTx(ctx context.Context, tx dbTX, id domain.ResourceID) error {
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM resources WHERE id = ?`, id).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: relationship endpoint %s was not observed",
				persistence.ErrInvalidRecord, id)
		}
		return fmt.Errorf("read relationship endpoint: %w", err)
	}
	return nil
}

// TombstoneResource records a retired stable identity.
func (g *resourceGraphRepo) TombstoneResource(ctx context.Context,
	tombstone domain.ResourceTombstone) (bool, error) {
	if err := tombstone.Validate(); err != nil {
		return false, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	var inserted bool
	err := g.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM resources WHERE id = ?`,
			tombstone.ResourceID).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return persistence.ErrNotFound
			}
			return fmt.Errorf("read tombstone resource: %w", err)
		}
		var err error
		inserted, err = tombstoneResourceTx(ctx, tx, tombstone)
		return err
	})
	if err != nil {
		return false, err
	}
	return inserted, nil
}

// tombstoneResourceTx performs the tombstone inside the caller's transaction. It reports whether
// a new tombstone row was written; repeating the same state is idempotent.
func tombstoneResourceTx(ctx context.Context, tx dbTX,
	tombstone domain.ResourceTombstone) (bool, error) {
	if err := tombstone.Validate(); err != nil {
		return false, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	var existingState string
	err := tx.QueryRowContext(ctx, `SELECT state FROM resource_tombstones WHERE resource_id = ?`,
		tombstone.ResourceID).Scan(&existingState)
	sameState := false
	switch {
	case err == nil:
		if existingState != string(tombstone.State) {
			return false, fmt.Errorf("%w: resource %s is already tombstoned as %s",
				persistence.ErrConflict, tombstone.ResourceID, existingState)
		}
		sameState = true
	case !errors.Is(err, sql.ErrNoRows):
		return false, fmt.Errorf("read existing tombstone: %w", err)
	}

	// The visibility update runs even when the tombstone row already exists: a stable identity
	// can be observed again and become active while its earlier removal remains in history.
	if _, err := tx.ExecContext(ctx, `
UPDATE resources
   SET visibility = 'removed', updated_at = ?
 WHERE id = ? AND visibility <> 'removed'`,
		formatTime(tombstone.TombstonedAt), tombstone.ResourceID); err != nil {
		return false, fmt.Errorf("tombstone resource: %w", err)
	}
	if sameState {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO resource_tombstones (resource_id, state, reason, tombstoned_at)
VALUES (?, ?, ?, ?)`,
		tombstone.ResourceID, string(tombstone.State), tombstone.Reason,
		formatTime(tombstone.TombstonedAt)); err != nil {
		return false, fmt.Errorf("record tombstone: %w", err)
	}
	return true, nil
}

// Tombstone returns one recorded tombstone.
func (g *resourceGraphRepo) Tombstone(ctx context.Context,
	resourceID domain.ResourceID) (domain.ResourceTombstone, error) {
	if resourceID == "" {
		return domain.ResourceTombstone{}, fmt.Errorf("%w: resource id is required",
			persistence.ErrInvalidRecord)
	}
	var (
		tombstone domain.ResourceTombstone
		state     string
		at        string
	)
	err := g.r.read().QueryRowContext(ctx, `
SELECT resource_id, state, reason, tombstoned_at
  FROM resource_tombstones
 WHERE resource_id = ?`, resourceID).Scan(&tombstone.ResourceID, &state, &tombstone.Reason, &at)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ResourceTombstone{}, persistence.ErrNotFound
		}
		return domain.ResourceTombstone{}, fmt.Errorf("read tombstone: %w", err)
	}
	if !domain.IsKnownTombstoneState(domain.TombstoneState(state)) {
		return domain.ResourceTombstone{}, fmt.Errorf("%w: undeclared tombstone state %q",
			persistence.ErrCorrupt, state)
	}
	tombstone.State = domain.TombstoneState(state)
	if tombstone.TombstonedAt, err = parseTime(at); err != nil {
		return domain.ResourceTombstone{}, err
	}
	return tombstone, nil
}

// ListRelationships returns one cursor page of effective edges.
//
// An edge is returned only when both endpoints are in the caller's scope. The predicate runs in
// the query before the page is cut, so an out-of-scope edge can never consume a page slot or
// reveal its existence through a cursor boundary.
func (g *resourceGraphRepo) ListRelationships(ctx context.Context,
	filter persistence.RelationshipFilter, page persistence.Page) (persistence.RelationshipPage, error) {
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.RelationshipPage{}, err
	}
	comparison, order := orderDirection(page.Descending)

	query := strings.Builder{}
	query.WriteString(`
SELECT r.from_resource_id, r.to_resource_id, r.relationship_type, r.source, r.visibility,
       r.confidence, r.observed_at, r.last_seen_at, r.confirmed_at, r.confirmed_by,
       r.revision, r.miss_count, r.updated_at
  FROM resource_relationships r
  JOIN resources f ON f.id = r.from_resource_id
  JOIN resources t ON t.id = r.to_resource_id
 WHERE 1 = 1`)
	args := make([]any, 0, 32)

	if !filter.IncludeRemoved {
		// The active graph excludes a historical edge and any edge whose endpoint has left the
		// active graph. The edge row remains addressable through GetRelationship and
		// IncludeRemoved, so a container rebuild is observable instead of silently rewritten.
		query.WriteString(" AND r.visibility <> 'removed' AND f.visibility <> 'removed' AND t.visibility <> 'removed'")
	}
	if len(filter.Types) > 0 {
		query.WriteString(" AND r.relationship_type IN (")
		for index, kind := range filter.Types {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			args = append(args, string(kind))
		}
		query.WriteString(")")
	}
	if len(filter.Sources) > 0 {
		query.WriteString(" AND r.source IN (")
		for index, source := range filter.Sources {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			args = append(args, string(source))
		}
		query.WriteString(")")
	}
	if len(filter.Visibilities) > 0 {
		query.WriteString(" AND r.visibility IN (")
		for index, visibility := range filter.Visibilities {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			args = append(args, string(visibility))
		}
		query.WriteString(")")
	}
	if filter.FromResourceID != nil {
		query.WriteString(" AND r.from_resource_id = ?")
		args = append(args, *filter.FromResourceID)
	}
	if filter.ToResourceID != nil {
		query.WriteString(" AND r.to_resource_id = ?")
		args = append(args, *filter.ToResourceID)
	}
	if filter.NodeID != nil {
		query.WriteString(" AND (f.node_id = ? OR t.node_id = ?)")
		args = append(args, *filter.NodeID, *filter.NodeID)
	}
	appendRelationshipScope(&query, &args, filter.Scoped, filter.Unrestricted,
		filter.AllowedNodeIDs, filter.AllowedNodeGroupIDs)

	if cursorKey != "" {
		fromPart, typePart, toPart, ok := splitRelationshipCursor(cursorKey)
		if !ok {
			return persistence.RelationshipPage{}, persistence.ErrEmptyPage
		}
		fmt.Fprintf(&query,
			" AND (r.from_resource_id %s ? OR (r.from_resource_id = ? AND (r.relationship_type %s ? OR (r.relationship_type = ? AND r.to_resource_id %s ?))))",
			comparison, comparison, comparison)
		args = append(args, fromPart, fromPart, typePart, typePart, toPart)
	}
	fmt.Fprintf(&query, " ORDER BY r.from_resource_id %s, r.relationship_type %s, r.to_resource_id %s LIMIT ?",
		order, order, order)
	args = append(args, limit+1)

	rows, err := g.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.RelationshipPage{}, fmt.Errorf("list relationships: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.Relationship, 0, limit)
	for rows.Next() {
		relationship, scanErr := scanRelationship(rows)
		if scanErr != nil {
			return persistence.RelationshipPage{}, fmt.Errorf("scan relationship: %w", scanErr)
		}
		items = append(items, relationship)
	}
	if err := rows.Err(); err != nil {
		return persistence.RelationshipPage{}, fmt.Errorf("iterate relationships: %w", err)
	}

	result := persistence.RelationshipPage{}
	if len(items) > limit {
		items = items[:limit]
		result.HasMore = true
		last := items[len(items)-1]
		result.NextCursor = encodeCursor(joinRelationshipCursor(last.FromResourceID,
			string(last.Type), last.ToResourceID))
	}
	result.Items = items
	return result, nil
}

// IncidentRelationships returns every effective edge with at least one endpoint in the frontier.
//
// It is the storage primitive behind Issue #41's bounded traversal. The caller expands one layer
// at a time and applies the typed direction rule; this method only bounds the layer, orders it
// deterministically and reports when the bound was hit. It deliberately applies no caller scope:
// the application service performs the endpoint authorization on the returned rows and is the only
// intended caller.
func (g *resourceGraphRepo) IncidentRelationships(ctx context.Context,
	filter persistence.RelationshipIncidentFilter) (persistence.RelationshipNeighborhood, error) {
	frontier, err := uniqueGraphResourceIDs(filter.Frontier)
	if err != nil {
		return persistence.RelationshipNeighborhood{}, err
	}
	if len(frontier) == 0 {
		return persistence.RelationshipNeighborhood{Items: []domain.Relationship{}}, nil
	}
	limit := filter.Limit
	if limit <= 0 || limit > domain.MaxImpactEdges {
		limit = domain.MaxImpactEdges
	}

	query := strings.Builder{}
	query.WriteString(`SELECT` + relationshipColumnsAliased + `
  FROM resource_relationships r
  JOIN resources f ON f.id = r.from_resource_id
  JOIN resources t ON t.id = r.to_resource_id
 WHERE 1 = 1`)
	args := make([]any, 0, len(frontier)*2+len(filter.Types)+4)
	if !filter.IncludeRemoved {
		// A removed edge and an edge whose endpoint left the active graph are history. They are
		// excluded before the row can become a traversal candidate, so a tombstone cannot keep an
		// impact analysis alive through an old edge.
		query.WriteString(" AND r.visibility <> 'removed' AND f.visibility <> 'removed' AND t.visibility <> 'removed'")
	}
	if len(filter.Types) > 0 {
		query.WriteString(" AND r.relationship_type IN (")
		for index, kind := range filter.Types {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			args = append(args, string(kind))
		}
		query.WriteString(")")
	}
	query.WriteString(" AND (r.from_resource_id IN ")
	writeGraphResourceIDList(&query, &args, frontier)
	query.WriteString(" OR r.to_resource_id IN ")
	writeGraphResourceIDList(&query, &args, frontier)
	query.WriteString(")")
	query.WriteString(" ORDER BY r.from_resource_id, r.relationship_type, r.to_resource_id LIMIT ?")
	args = append(args, limit+1)

	rows, err := g.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.RelationshipNeighborhood{}, fmt.Errorf("list incident relationships: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.Relationship, 0, limit)
	seen := make(map[domain.RelationshipKey]struct{}, limit)
	for rows.Next() {
		relationship, scanErr := scanRelationship(rows)
		if scanErr != nil {
			return persistence.RelationshipNeighborhood{}, fmt.Errorf("scan incident relationship: %w", scanErr)
		}
		key := relationship.Key()
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		items = append(items, relationship)
	}
	if err := rows.Err(); err != nil {
		return persistence.RelationshipNeighborhood{}, fmt.Errorf("iterate incident relationships: %w", err)
	}

	result := persistence.RelationshipNeighborhood{}
	if len(items) > limit {
		items = items[:limit]
		result.Truncated = true
	}
	result.Items = items
	return result, nil
}

// GraphResources returns the graph-facing projection of the requested identities.
//
// Missing identities are omitted rather than fabricated. The caller distinguishes "not observed"
// from "not authorized" before calling this method, so an omitted row here means corruption or a
// race, never a permission decision.
func (g *resourceGraphRepo) GraphResources(ctx context.Context,
	resourceIDs []domain.ResourceID) ([]persistence.GraphResource, error) {
	ids, err := uniqueGraphResourceIDs(resourceIDs)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return []persistence.GraphResource{}, nil
	}
	if len(ids) > domain.MaxImpactEdges {
		return nil, fmt.Errorf("%w: too many resource identities requested", persistence.ErrInvalidRecord)
	}

	query := strings.Builder{}
	query.WriteString(`
SELECT r.id, r.kind, r.node_id, n.node_group_id, r.display_name, r.visibility
  FROM resources r
  LEFT JOIN nodes n ON n.id = r.node_id
 WHERE r.id IN `)
	args := make([]any, 0, len(ids))
	writeGraphResourceIDList(&query, &args, ids)
	query.WriteString(" ORDER BY r.id")

	rows, err := g.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("list graph resources: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]persistence.GraphResource, 0, len(ids))
	for rows.Next() {
		var (
			resource   persistence.GraphResource
			kind       string
			visibility string
			nodeID     sql.NullString
			groupID    sql.NullString
		)
		if err := rows.Scan(&resource.ResourceID, &kind, &nodeID, &groupID,
			&resource.DisplayName, &visibility); err != nil {
			return nil, fmt.Errorf("scan graph resource: %w", err)
		}
		parsedKind, parseErr := contract.ParseResourceKind(kind)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, parseErr)
		}
		parsedVisibility, parseErr := contract.ParseResourceVisibility(visibility)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, parseErr)
		}
		resource.Kind = parsedKind
		resource.Visibility = parsedVisibility
		if nodeID.Valid {
			value := nodeID.String
			resource.NodeID = &value
		}
		if groupID.Valid {
			value := groupID.String
			resource.NodeGroupID = &value
		}
		items = append(items, resource)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate graph resources: %w", err)
	}
	return items, nil
}

// ListOpenConflicts returns open candidates for the given source resources.
//
// Only the source plus the retained target identify the disputed effective edge. The proposed
// target is returned to the service so it can match the conflict, but an adapter must never expose
// it: an out-of-scope candidate would otherwise become visible through an annotation.
func (g *resourceGraphRepo) ListOpenConflicts(ctx context.Context,
	fromResourceIDs []domain.ResourceID, limit int) ([]domain.RelationshipConflict, bool, error) {
	ids, err := uniqueGraphResourceIDs(fromResourceIDs)
	if err != nil {
		return nil, false, err
	}
	if len(ids) == 0 {
		return nil, false, nil
	}
	if limit <= 0 || limit > domain.MaxImpactNodes {
		limit = domain.MaxImpactNodes
	}

	query := strings.Builder{}
	query.WriteString(`
SELECT c.id, c.from_resource_id, c.candidate_to_resource_id, c.current_to_resource_id,
       c.relationship_type, c.candidate_source, c.candidate_visibility,
       c.candidate_observed_at, c.current_source, c.current_observed_at, c.state,
       c.detected_at, c.resolved_by, c.resolved_at, c.audit_event_id
  FROM resource_relationship_conflicts c
 WHERE c.state = 'open' AND c.from_resource_id IN `)
	args := make([]any, 0, len(ids)+1)
	writeGraphResourceIDList(&query, &args, ids)
	query.WriteString(" ORDER BY c.from_resource_id, c.relationship_type, c.candidate_to_resource_id LIMIT ?")
	args = append(args, limit+1)

	rows, err := g.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, false, fmt.Errorf("list open relationship conflicts: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.RelationshipConflict, 0, limit)
	for rows.Next() {
		candidate, scanErr := scanConflict(rows)
		if scanErr != nil {
			return nil, false, fmt.Errorf("scan open relationship conflict: %w", scanErr)
		}
		items = append(items, candidate)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate open relationship conflicts: %w", err)
	}

	truncated := false
	if len(items) > limit {
		items = items[:limit]
		truncated = true
	}
	return items, truncated, nil
}

// uniqueGraphResourceIDs trims, validates and de-duplicates a set of stable identities while
// preserving the input order. The caller sorts when order matters for a result.
func uniqueGraphResourceIDs(ids []domain.ResourceID) ([]domain.ResourceID, error) {
	unique := make([]domain.ResourceID, 0, len(ids))
	seen := make(map[domain.ResourceID]struct{}, len(ids))
	for _, id := range ids {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" {
			return nil, fmt.Errorf("%w: a resource id is required", persistence.ErrInvalidRecord)
		}
		if _, duplicate := seen[trimmed]; duplicate {
			continue
		}
		seen[trimmed] = struct{}{}
		unique = append(unique, trimmed)
	}
	return unique, nil
}

// writeGraphResourceIDList writes one parameterised IN list.
func writeGraphResourceIDList(query *strings.Builder, args *[]any, ids []domain.ResourceID) {
	query.WriteString("(")
	for index, id := range ids {
		if index > 0 {
			query.WriteString(", ")
		}
		query.WriteString("?")
		*args = append(*args, id)
	}
	query.WriteString(")")
}

// appendRelationshipScope adds the fail-closed endpoint-scope predicate.
func appendRelationshipScope(query *strings.Builder, args *[]any, scoped, unrestricted bool,
	nodeIDs []domain.NodeID, groupIDs []domain.NodeGroupID) {	if !scoped || unrestricted {
		return
	}
	if len(nodeIDs) == 0 && len(groupIDs) == 0 {
		query.WriteString(" AND 0 = 1")
		return
	}
	appendEndpointScope := func(alias string) {
		query.WriteString(" AND (")
		if len(nodeIDs) > 0 {
			query.WriteString(alias + ".node_id IN (")
			for index, nodeID := range nodeIDs {
				if index > 0 {
					query.WriteString(", ")
				}
				query.WriteString("?")
				*args = append(*args, nodeID)
			}
			query.WriteString(")")
		}
		if len(groupIDs) > 0 {
			if len(nodeIDs) > 0 {
				query.WriteString(" OR ")
			}
			query.WriteString(alias + ".node_id IN (SELECT id FROM nodes WHERE node_group_id IN (")
			for index, groupID := range groupIDs {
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
	appendEndpointScope("f")
	appendEndpointScope("t")
}

// ListConflicts returns one cursor page of conflict candidates.
func (g *resourceGraphRepo) ListConflicts(ctx context.Context,
	filter persistence.RelationshipConflictFilter,
	page persistence.Page) (persistence.RelationshipConflictPage, error) {
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.RelationshipConflictPage{}, err
	}
	comparison, order := orderDirection(page.Descending)

	query := strings.Builder{}
	query.WriteString(`
SELECT c.id, c.from_resource_id, c.candidate_to_resource_id, c.current_to_resource_id,
       c.relationship_type, c.candidate_source, c.candidate_visibility,
       c.candidate_observed_at, c.current_source, c.current_observed_at, c.state,
       c.detected_at, c.resolved_by, c.resolved_at, c.audit_event_id
  FROM resource_relationship_conflicts c
  JOIN resources f ON f.id = c.from_resource_id
  JOIN resources candidate ON candidate.id = c.candidate_to_resource_id
  JOIN resources current ON current.id = c.current_to_resource_id
 WHERE 1 = 1`)
	args := make([]any, 0, 32)
	if len(filter.States) > 0 {
		query.WriteString(" AND c.state IN (")
		for index, state := range filter.States {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			args = append(args, string(state))
		}
		query.WriteString(")")
	}
	if filter.NodeID != nil {
		query.WriteString(" AND (f.node_id = ? OR candidate.node_id = ? OR current.node_id = ?)")
		args = append(args, *filter.NodeID, *filter.NodeID, *filter.NodeID)
	}
	appendConflictScope(&query, &args, filter.Scoped, filter.Unrestricted,
		filter.AllowedNodeIDs, filter.AllowedNodeGroupIDs)

	if cursorKey != "" {
		detectedPart, idPart, ok := splitConflictCursor(cursorKey)
		if !ok {
			return persistence.RelationshipConflictPage{}, persistence.ErrEmptyPage
		}
		fmt.Fprintf(&query,
			" AND (c.detected_at %s ? OR (c.detected_at = ? AND c.id %s ?))",
			comparison, comparison)
		args = append(args, detectedPart, detectedPart, idPart)
	}
	fmt.Fprintf(&query, " ORDER BY c.detected_at %s, c.id %s LIMIT ?", order, order)
	args = append(args, limit+1)

	rows, err := g.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.RelationshipConflictPage{}, fmt.Errorf("list relationship conflicts: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.RelationshipConflict, 0, limit)
	for rows.Next() {
		candidate, scanErr := scanConflict(rows)
		if scanErr != nil {
			return persistence.RelationshipConflictPage{}, fmt.Errorf("scan relationship conflict: %w", scanErr)
		}
		items = append(items, candidate)
	}
	if err := rows.Err(); err != nil {
		return persistence.RelationshipConflictPage{}, fmt.Errorf("iterate relationship conflicts: %w", err)
	}
	result := persistence.RelationshipConflictPage{}
	if len(items) > limit {
		items = items[:limit]
		result.HasMore = true
		last := items[len(items)-1]
		result.NextCursor = encodeCursor(joinConflictCursor(formatTime(last.DetectedAt), last.ID))
	}
	result.Items = items
	return result, nil
}

// appendConflictScope adds the fail-closed endpoint-scope predicate for a candidate. All three
// identities participate: the source, the proposed target and the retained target.
func appendConflictScope(query *strings.Builder, args *[]any, scoped, unrestricted bool,
	nodeIDs []domain.NodeID, groupIDs []domain.NodeGroupID) {
	if !scoped || unrestricted {
		return
	}
	if len(nodeIDs) == 0 && len(groupIDs) == 0 {
		query.WriteString(" AND 0 = 1")
		return
	}
	appendEndpointScope := func(alias string) {
		query.WriteString(" AND (")
		if len(nodeIDs) > 0 {
			query.WriteString(alias + ".node_id IN (")
			for index, nodeID := range nodeIDs {
				if index > 0 {
					query.WriteString(", ")
				}
				query.WriteString("?")
				*args = append(*args, nodeID)
			}
			query.WriteString(")")
		}
		if len(groupIDs) > 0 {
			if len(nodeIDs) > 0 {
				query.WriteString(" OR ")
			}
			query.WriteString(alias + ".node_id IN (SELECT id FROM nodes WHERE node_group_id IN (")
			for index, groupID := range groupIDs {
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
	appendEndpointScope("f")
	appendEndpointScope("candidate")
	appendEndpointScope("current")
}

// relationshipCursorSeparator separates the sort tuple inside a relationship cursor.
const relationshipCursorSeparator = "\x1f"

// joinRelationshipCursor encodes one relationship sort tuple.
func joinRelationshipCursor(from, kind, to string) string {
	return from + relationshipCursorSeparator + kind + relationshipCursorSeparator + to
}

// splitRelationshipCursor decodes one relationship sort tuple.
func splitRelationshipCursor(cursor string) (from, kind, to string, ok bool) {
	parts := strings.Split(cursor, relationshipCursorSeparator)
	if len(parts) != 3 {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

// joinConflictCursor encodes one conflict sort tuple.
func joinConflictCursor(detectedAt, id string) string {
	return detectedAt + relationshipCursorSeparator + id
}

// splitConflictCursor decodes one conflict sort tuple.
func splitConflictCursor(cursor string) (detectedAt, id string, ok bool) {
	parts := strings.Split(cursor, relationshipCursorSeparator)
	if len(parts) != 2 {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// ageMissingRelationshipsTx advances every auto-discovered edge of one node that a complete
// observation from its owning collector did not contain.
//
// It is called inside the inventory transaction only for a newest snapshot that is not globally
// incomplete, and it additionally requires the owning collector to have reported `available`.
// An incomplete report, an unconfigured collector and an offline Agent (no report at all) never
// age an edge, which is what keeps a missing observation from being recorded as a deletion.
func ageMissingRelationshipsTx(ctx context.Context, tx dbTX, nodeID domain.NodeID,
	seen map[domain.RelationshipKey]struct{}, now domain.Timestamp,
	policy domain.RelationshipPolicy, complete map[string]struct{}) (int, error) {
	query := `
SELECT r.from_resource_id, r.to_resource_id, r.relationship_type, r.source, r.visibility,
       r.confidence, r.observed_at, r.last_seen_at, r.confirmed_at, r.confirmed_by,
       r.revision, r.miss_count, r.updated_at, f.kind, t.kind
  FROM resource_relationships r
  JOIN resources f ON f.id = r.from_resource_id
  JOIN resources t ON t.id = r.to_resource_id
 WHERE f.node_id = ? AND r.source = 'agent_discovery' AND r.visibility <> 'removed'`
	rows, err := tx.QueryContext(ctx, query, nodeID)
	if err != nil {
		return 0, fmt.Errorf("read node relationships for aging: %w", err)
	}
	type agedRelationship struct {
		relationship domain.Relationship
		fromKind     domain.ResourceKind
		toKind       domain.ResourceKind
	}
	var current []agedRelationship
	for rows.Next() {
		relationship, fromKind, toKind, scanErr := scanRelationshipWithKinds(rows)
		if scanErr != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("scan node relationship for aging: %w", scanErr)
		}
		current = append(current, agedRelationship{
			relationship: relationship, fromKind: fromKind, toKind: toKind,
		})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, fmt.Errorf("iterate node relationships for aging: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, fmt.Errorf("close node relationships for aging: %w", err)
	}

	removed := 0
	for _, item := range current {
		owner, owned := domain.CollectorForRelationshipKinds(item.fromKind, item.toKind)
		if !owned {
			// Node-only edges and mixed-collector edges have no single observer. Absence of a
			// relationship is not evidence against either collector.
			continue
		}
		if _, collectorComplete := complete[owner]; !collectorComplete {
			// The collector did not run, or did not declare a complete read. Its silence is
			// not a deletion.
			continue
		}
		if _, observed := seen[item.relationship.Key()]; observed {
			continue
		}
		next, changed, missErr := domain.ApplyRelationshipMiss(item.relationship, now, policy)
		if missErr != nil {
			return 0, fmt.Errorf("age relationship: %w", missErr)
		}
		if !changed {
			continue
		}
		if err := updateRelationshipTx(ctx, tx, item.relationship, next, now, "missing"); err != nil {
			return 0, err
		}
		if next.Visibility == domain.RelationshipVisibilityRemoved {
			removed++
		}
	}
	return removed, nil
}

// scanRelationshipWithKinds reads one relationship projection plus the endpoint resource kinds.
//
// The endpoint kinds decide whether the edge belongs to Docker/Compose discovery, systemd or no
// collector at all. They are read in the same query as the edge so aging cannot race a resource
// kind change between two statements.
func scanRelationshipWithKinds(row scanRow) (domain.Relationship, domain.ResourceKind,
	domain.ResourceKind, error) {
	var (
		relationship domain.Relationship
		kind         string
		source       string
		visibility   string
		observedAt   string
		lastSeenAt   string
		confirmedAt  sql.NullString
		updatedAt    string
		fromKind     string
		toKind       string
	)
	if err := row.Scan(
		&relationship.FromResourceID, &relationship.ToResourceID, &kind, &source, &visibility,
		&relationship.Confidence, &observedAt, &lastSeenAt, &confirmedAt,
		&relationship.ConfirmedBy, &relationship.Revision, &relationship.MissCount, &updatedAt,
		&fromKind, &toKind,
	); err != nil {
		return domain.Relationship{}, "", "", err
	}
	parsedType, err := contract.ParseRelationshipType(kind)
	if err != nil {
		return domain.Relationship{}, "", "", fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedSource, err := contract.ParseRelationshipSource(source)
	if err != nil {
		return domain.Relationship{}, "", "", fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedVisibility, err := contract.ParseResourceVisibility(visibility)
	if err != nil {
		return domain.Relationship{}, "", "", fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedFromKind, err := contract.ParseResourceKind(fromKind)
	if err != nil {
		return domain.Relationship{}, "", "", fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedToKind, err := contract.ParseResourceKind(toKind)
	if err != nil {
		return domain.Relationship{}, "", "", fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	relationship.Type = parsedType
	relationship.Source = parsedSource
	relationship.Visibility = parsedVisibility
	if relationship.ObservedAt, err = parseTime(observedAt); err != nil {
		return domain.Relationship{}, "", "", err
	}
	if relationship.LastSeenAt, err = parseTime(lastSeenAt); err != nil {
		return domain.Relationship{}, "", "", err
	}
	if relationship.UpdatedAt, err = parseTime(updatedAt); err != nil {
		return domain.Relationship{}, "", "", err
	}
	confirmed, err := parseTimePtr(confirmedAt)
	if err != nil {
		return domain.Relationship{}, "", "", err
	}
	relationship.ConfirmedAt = confirmed
	return relationship, parsedFromKind, parsedToKind, nil
}

// tombstoneMissingResourcesTx retires auto-discovered resources that their owning collector no
// longer reports. The collector must have run and declared `available`; an unconfigured,
// unavailable or failed collector is not evidence of absence. The resources row and its stable
// ID are retained; reading the old ID returns the tombstone and never redirects to a replacement
// identity.
func tombstoneMissingResourcesTx(ctx context.Context, tx dbTX, report domain.InventoryReport,
	now domain.Timestamp, complete map[string]struct{}) (int, error) {
	seen := make(map[domain.ResourceID]struct{}, len(report.Resources))
	for _, resource := range report.Resources {
		seen[resource.ID] = struct{}{}
	}
	rows, err := tx.QueryContext(ctx, `
SELECT id, kind FROM resources
 WHERE node_id = ? AND provenance_source = 'agent_discovery' AND visibility <> 'removed'`,
		report.NodeID)
	if err != nil {
		return 0, fmt.Errorf("read resources for tombstoning: %w", err)
	}
	type missingResource struct {
		id   domain.ResourceID
		kind domain.ResourceKind
	}
	var missing []missingResource
	for rows.Next() {
		var id domain.ResourceID
		var kind string
		if scanErr := rows.Scan(&id, &kind); scanErr != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("scan resource for tombstoning: %w", scanErr)
		}
		parsedKind, parseErr := contract.ParseResourceKind(kind)
		if parseErr != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("%w: %w", persistence.ErrCorrupt, parseErr)
		}
		missing = append(missing, missingResource{id: id, kind: parsedKind})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, fmt.Errorf("iterate resources for tombstoning: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, fmt.Errorf("close resources for tombstoning: %w", err)
	}

	removed := 0
	for _, resource := range missing {
		if _, observed := seen[resource.id]; observed {
			continue
		}
		owner, owned := domain.CollectorForResourceKind(resource.kind)
		if !owned {
			// The node identity and kinds owned by another lifecycle are never tombstoned by
			// a collector's absence.
			continue
		}
		if _, collectorComplete := complete[owner]; !collectorComplete {
			continue
		}
		inserted, tombstoneErr := tombstoneResourceTx(ctx, tx, domain.ResourceTombstone{
			ResourceID:   resource.id,
			State:        domain.TombstoneRemoved,
			Reason:       "not_observed",
			TombstonedAt: now.UTC(),
		})
		if tombstoneErr != nil {
			return 0, tombstoneErr
		}
		if inserted {
			removed++
		}
	}
	return removed, nil
}
func (g *resourceGraphRepo) GetConflict(ctx context.Context,
	conflictID string) (domain.RelationshipConflict, error) {
	if conflictID == "" {
		return domain.RelationshipConflict{}, fmt.Errorf("%w: conflict id is required",
			persistence.ErrInvalidRecord)
	}
	const query = `
SELECT id, from_resource_id, candidate_to_resource_id, current_to_resource_id,
       relationship_type, candidate_source, candidate_visibility, candidate_observed_at,
       current_source, current_observed_at, state, detected_at, resolved_by, resolved_at,
       audit_event_id
  FROM resource_relationship_conflicts
 WHERE id = ?`
	candidate, err := scanConflict(g.r.read().QueryRowContext(ctx, query, conflictID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.RelationshipConflict{}, persistence.ErrNotFound
		}
		return domain.RelationshipConflict{}, fmt.Errorf("read relationship conflict: %w", err)
	}
	return candidate, nil
}

// ResourceOwners returns the node scope behind each requested identity.
func (g *resourceGraphRepo) ResourceOwners(ctx context.Context,
	resourceIDs []domain.ResourceID) ([]persistence.ResourceOwner, error) {
	if len(resourceIDs) == 0 {
		return nil, nil
	}
	if len(resourceIDs) > 4096 {
		return nil, fmt.Errorf("%w: too many resource ids", persistence.ErrInvalidRecord)
	}
	query := strings.Builder{}
	query.WriteString(`
SELECT r.id, r.node_id, n.node_group_id
  FROM resources r
  LEFT JOIN nodes n ON n.id = r.node_id
 WHERE r.id IN (`)
	args := make([]any, 0, len(resourceIDs))
	for index, id := range resourceIDs {
		if index > 0 {
			query.WriteString(", ")
		}
		query.WriteString("?")
		args = append(args, id)
	}
	query.WriteString(")")
	rows, err := g.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("read resource owners: %w", err)
	}
	defer func() { _ = rows.Close() }()
	owners := make([]persistence.ResourceOwner, 0, len(resourceIDs))
	for rows.Next() {
		var (
			owner     persistence.ResourceOwner
			nodeID    sql.NullString
			nodeGroup sql.NullString
		)
		if err := rows.Scan(&owner.ResourceID, &nodeID, &nodeGroup); err != nil {
			return nil, fmt.Errorf("scan resource owner: %w", err)
		}
		if nodeID.Valid && nodeID.String != "" {
			value := nodeID.String
			owner.NodeID = &value
		}
		if nodeGroup.Valid && nodeGroup.String != "" {
			value := nodeGroup.String
			owner.NodeGroupID = &value
		}
		owners = append(owners, owner)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate resource owners: %w", err)
	}
	return owners, nil
}
