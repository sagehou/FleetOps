package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// policyRepo implements collection policy heads, immutable revisions and the monotonic
// configuration revision Agents compare against.
//
// The central rule is that a policy row, its revision row and the configuration revision bump
// are one transaction. An Agent that reads a head revision therefore always reads content
// that is durable, and a failed write cannot leave a head pointing at a revision that was
// never stored.
type policyRepo struct {
	r *repos
}

var _ persistence.PolicyRepository = (*policyRepo)(nil)

// policyColumns is the joined column list shared by the current-policy and history queries.
//
// Column order is a contract with scanPolicy; keep the two in step.
const policyColumns = `
       p.id, p.name, p.scope, p.scope_id, r.revision,
       p.created_at, p.updated_at,
       r.revision_id, r.categories,
       r.sampling_seconds_normal, r.sampling_seconds_anomaly, r.sampling_seconds_severe,
       r.upload_seconds_normal, r.upload_seconds_anomaly, r.upload_seconds_severe_initial,
       r.critical_events_immediate,
       r.anomaly_enabled, r.anomaly_window_samples, r.anomaly_learning_paused,
       r.anomaly_mad_warning, r.anomaly_mad_critical, r.anomaly_confirmation_samples,
       r.anomaly_recovery_ratio,
       r.created_by_user_id, r.created_at, r.change_summary, COALESCE(u.display_name, '')`

// policySelect reads a current policy joined to its head revision.
const policySelect = `SELECT ` + policyColumns + `
  FROM collection_policies p
  JOIN collection_policy_revisions r ON r.policy_id = p.id AND r.revision = p.head_revision
  LEFT JOIN users u ON u.id = r.created_by_user_id`

// policyHistorySelect reads every revision of one policy, not only the head.
const policyHistorySelect = `SELECT ` + policyColumns + `
  FROM collection_policies p
  JOIN collection_policy_revisions r ON r.policy_id = p.id
  LEFT JOIN users u ON u.id = r.created_by_user_id`

// policyRow is the scanned form of policySelect.
type policyRow struct {
	id, name, scope, scopeID   sql.NullString
	revision                   int64
	createdAt, updatedAt       string
	revisionID, categories     string
	samplingNormal             int64
	samplingAnomaly            int64
	samplingSevere             int64
	uploadNormal               int64
	uploadAnomaly              int64
	uploadSevere               int64
	criticalEventsImmediate    int
	anomalyEnabled             int
	anomalyWindowSamples       int
	anomalyLearningPaused      int
	anomalyMADWarning          float64
	anomalyMADCritical         float64
	anomalyConfirmationSamples int
	anomalyRecoveryRatio       float64
	createdByUserID            string
	revisionCreatedAt          string
	changeSummary              string
	createdByDisplayName       string
}

// scanPolicy reads one policySelect row.
func scanPolicy(scanner interface{ Scan(...any) error }) (policyRow, error) {
	var row policyRow
	err := scanner.Scan(
		&row.id, &row.name, &row.scope, &row.scopeID, &row.revision,
		&row.createdAt, &row.updatedAt,
		&row.revisionID, &row.categories,
		&row.samplingNormal, &row.samplingAnomaly, &row.samplingSevere,
		&row.uploadNormal, &row.uploadAnomaly, &row.uploadSevere,
		&row.criticalEventsImmediate,
		&row.anomalyEnabled, &row.anomalyWindowSamples, &row.anomalyLearningPaused,
		&row.anomalyMADWarning, &row.anomalyMADCritical, &row.anomalyConfirmationSamples,
		&row.anomalyRecoveryRatio,
		&row.createdByUserID, &row.revisionCreatedAt, &row.changeSummary, &row.createdByDisplayName,
	)
	if err != nil {
		return policyRow{}, mapError(err)
	}
	return row, nil
}

// hydratePolicy converts a stored row into a domain policy.
//
// revisionTime selects which instant becomes CreatedAt/UpdatedAt: the current policy uses the
// head's policy timestamps, while a history row uses the revision's own instant. A revision is
// immutable, so its history must not inherit a later head update time.
func hydratePolicy(row policyRow, revisionTime bool) (domain.CollectionPolicy, error) {
	scope, err := contract.ParseCollectionPolicyScope(row.scope.String)
	if err != nil {
		return domain.CollectionPolicy{}, fmt.Errorf("%w: stored policy scope: %w", persistence.ErrCorrupt, err)
	}
	createdAt, err := parseTime(row.createdAt)
	if err != nil {
		return domain.CollectionPolicy{}, fmt.Errorf("%w: policy created_at: %w", persistence.ErrCorrupt, err)
	}
	updatedAt, err := parseTime(row.updatedAt)
	if err != nil {
		return domain.CollectionPolicy{}, fmt.Errorf("%w: policy updated_at: %w", persistence.ErrCorrupt, err)
	}
	revisionCreatedAt, err := parseTime(row.revisionCreatedAt)
	if err != nil {
		return domain.CollectionPolicy{}, fmt.Errorf("%w: policy revision created_at: %w", persistence.ErrCorrupt, err)
	}
	categories, err := decodeCategories(row.categories)
	if err != nil {
		return domain.CollectionPolicy{}, err
	}
	var scopeID *string
	if row.scopeID.Valid && row.scopeID.String != "" {
		id := row.scopeID.String
		scopeID = &id
	}
	if revisionTime {
		createdAt = revisionCreatedAt
		updatedAt = revisionCreatedAt
	}
	policy := domain.CollectionPolicy{
		ID:         row.id.String,
		Name:       row.name.String,
		Scope:      scope,
		ScopeID:    scopeID,
		Revision:   row.revision,
		RevisionID: row.revisionID,
		Categories: categories,
		Sampling: domain.SamplingPolicy{
			NormalSeconds:        domain.Seconds(row.samplingNormal),
			AnomalySeconds:       domain.Seconds(row.samplingAnomaly),
			SevereAnomalySeconds: domain.Seconds(row.samplingSevere),
		},
		Upload: domain.UploadPolicy{
			NormalSeconds:               domain.Seconds(row.uploadNormal),
			AnomalySeconds:              domain.Seconds(row.uploadAnomaly),
			SevereAnomalyInitialSeconds: domain.Seconds(row.uploadSevere),
			CriticalEventsImmediate:     row.criticalEventsImmediate != 0,
		},
		Anomaly: domain.AnomalyPolicy{
			Enabled:                        row.anomalyEnabled != 0,
			WindowSamples:                  row.anomalyWindowSamples,
			LearningPausedDuringAnomaly:    row.anomalyLearningPaused != 0,
			MADMultiplierWarning:           row.anomalyMADWarning,
			MADMultiplierCritical:          row.anomalyMADCritical,
			ConsecutiveConfirmationSamples: row.anomalyConfirmationSamples,
			RecoveryThresholdRatio:         row.anomalyRecoveryRatio,
		},
		CreatedAt: createdAt,
		UpdatedAt: updatedAt,
		CreatedBy: domain.Principal{
			Kind:        contract.PrincipalKindUser,
			ID:          row.createdByUserID,
			DisplayName: row.createdByDisplayName,
		},
	}
	if err := policy.Validate(); err != nil {
		return domain.CollectionPolicy{}, fmt.Errorf("%w: stored policy: %w", persistence.ErrCorrupt, err)
	}
	return policy, nil
}

// decodeCategories parses the JSON category array and validates every stored enum value.
func decodeCategories(raw string) ([]domain.MetricCategory, error) {
	var values []string
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil, fmt.Errorf("%w: policy categories: %w", persistence.ErrCorrupt, err)
	}
	categories := make([]domain.MetricCategory, 0, len(values))
	for _, value := range values {
		category, err := contract.ParseMetricCategory(value)
		if err != nil {
			return nil, fmt.Errorf("%w: policy category: %w", persistence.ErrCorrupt, err)
		}
		categories = append(categories, category)
	}
	return categories, nil
}

// GetCollectionPolicy returns the current revision of one policy.
func (p *policyRepo) GetCollectionPolicy(ctx context.Context, id string) (domain.CollectionPolicy, error) {
	if id == "" {
		return domain.CollectionPolicy{}, fmt.Errorf("%w: policy id is required", persistence.ErrInvalidRecord)
	}
	row, err := scanPolicy(p.r.read().QueryRowContext(ctx, policySelect+" WHERE p.id = ?", id))
	if err != nil {
		return domain.CollectionPolicy{}, err
	}
	return hydratePolicy(row, false)
}

// GetPolicyForScope returns the current policy for one scope.
func (p *policyRepo) GetPolicyForScope(ctx context.Context, scope domain.CollectionPolicyScope, scopeID *string) (domain.CollectionPolicy, error) {
	row, err := scanPolicy(p.r.read().QueryRowContext(ctx,
		policySelect+" WHERE p.scope = ? AND p.scope_id IS ?", string(scope), nullableStringPtr(scopeID)))
	if err != nil {
		return domain.CollectionPolicy{}, err
	}
	return hydratePolicy(row, false)
}

// ListCollectionPolicies returns one page of current policies.
func (p *policyRepo) ListCollectionPolicies(ctx context.Context, filter persistence.PolicyFilter, page persistence.Page) (persistence.PolicyPage, error) {
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.PolicyPage{}, err
	}
	query := strings.Builder{}
	query.WriteString(policySelect)
	query.WriteString(" WHERE 1 = 1")
	args := make([]any, 0, 5)
	if filter.Scope != nil {
		scope := *filter.Scope
		if scope != contract.CollectionPolicyScopeGlobal &&
			scope != contract.CollectionPolicyScopeNodeGroup &&
			scope != contract.CollectionPolicyScopeNode {
			return persistence.PolicyPage{}, fmt.Errorf("%w: undeclared policy scope %q", persistence.ErrInvalidRecord, scope)
		}
		query.WriteString(" AND p.scope = ?")
		args = append(args, string(scope))
		if scope == contract.CollectionPolicyScopeGlobal {
			query.WriteString(" AND p.scope_id IS NULL")
		} else if filter.ScopeID != nil {
			query.WriteString(" AND p.scope_id = ?")
			args = append(args, *filter.ScopeID)
		}
	}
	comparison, direction := orderDirection(page.Descending)
	if cursorKey != "" {
		name, id, splitErr := splitCursorKey(cursorKey)
		if splitErr != nil {
			return persistence.PolicyPage{}, splitErr
		}
		query.WriteString(" AND (lower(p.name), p.id) " + comparison + " (?, ?)")
		args = append(args, name, id)
	}
	query.WriteString(" ORDER BY lower(p.name) " + direction + ", p.id " + direction + " LIMIT ?")
	args = append(args, limit+1)

	rows, err := p.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.PolicyPage{}, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]domain.CollectionPolicy, 0, limit)
	for rows.Next() {
		row, scanErr := scanPolicy(rows)
		if scanErr != nil {
			return persistence.PolicyPage{}, scanErr
		}
		policy, hydrateErr := hydratePolicy(row, false)
		if hydrateErr != nil {
			return persistence.PolicyPage{}, hydrateErr
		}
		items = append(items, policy)
	}
	if err := rows.Err(); err != nil {
		return persistence.PolicyPage{}, mapError(err)
	}
	result := persistence.PolicyPage{Items: items}
	if len(items) > limit {
		result.Items = items[:limit]
		result.HasMore = true
		last := result.Items[len(result.Items)-1]
		result.NextCursor = encodeCursor(joinCursorKey(strings.ToLower(last.Name), last.ID))
	}
	return result, nil
}

// CreateCollectionPolicy inserts a policy at revision 1.
func (p *policyRepo) CreateCollectionPolicy(ctx context.Context, request persistence.PolicyCreateRequest) (persistence.PolicyCreateResult, error) {
	policy := request.Policy
	if err := validateStoredPolicy(policy, 1); err != nil {
		return persistence.PolicyCreateResult{}, err
	}
	if policy.CreatedBy.Kind != contract.PrincipalKindUser || policy.CreatedBy.ID == "" {
		return persistence.PolicyCreateResult{}, fmt.Errorf("%w: policy author must be a user", persistence.ErrInvalidRecord)
	}
	if err := validateChangeSummary(request.ChangeSummary); err != nil {
		return persistence.PolicyCreateResult{}, err
	}

	var result persistence.PolicyCreateResult
	err := p.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		if request.Idempotency != nil {
			stored, replayed, err := replayPolicyCreate(ctx, tx, request)
			if err != nil {
				return err
			}
			if replayed {
				result = stored
				return nil
			}
		}

		var existing int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM collection_policies WHERE scope = ? AND scope_id IS ?`,
			string(policy.Scope), nullableStringPtr(policy.ScopeID)).Scan(&existing); err != nil {
			return mapError(err)
		}
		if existing != 0 {
			return persistence.ErrPolicyScopeTaken
		}

		if _, err := tx.ExecContext(ctx, `
INSERT INTO collection_policies (id, name, scope, scope_id, head_revision, created_by_user_id, created_at, updated_at)
VALUES (?, ?, ?, ?, 1, ?, ?, ?)`,
			policy.ID, policy.Name, string(policy.Scope), nullableStringPtr(policy.ScopeID),
			policy.CreatedBy.ID, formatTime(policy.CreatedAt), formatTime(policy.UpdatedAt)); err != nil {
			return mapError(err)
		}
		if err := insertPolicyRevision(ctx, tx, policy, request.ChangeSummary); err != nil {
			return err
		}
		if err := bumpConfigRevision(ctx, tx, policy.UpdatedAt); err != nil {
			return err
		}
		if request.Idempotency != nil {
			encoded, err := json.Marshal(policy)
			if err != nil {
				return fmt.Errorf("%w: encode policy for idempotency: %w", persistence.ErrInvalidRecord, err)
			}
			if _, err := tx.ExecContext(ctx, `
INSERT INTO collection_policy_idempotency (user_id, idempotency_key, request_hash, policy_json, created_at)
VALUES (?, ?, ?, ?, ?)`,
				request.Idempotency.UserID, request.Idempotency.Key, request.Idempotency.RequestHash,
				string(encoded), formatTime(policy.CreatedAt)); err != nil {
				return mapError(err)
			}
		}
		result = persistence.PolicyCreateResult{Policy: policy}
		return nil
	})
	if err != nil {
		return persistence.PolicyCreateResult{}, err
	}
	return result, nil
}

// replayPolicyCreate returns the stored response for an idempotent replay.
func replayPolicyCreate(ctx context.Context, tx dbTX, request persistence.PolicyCreateRequest) (persistence.PolicyCreateResult, bool, error) {
	if request.Idempotency == nil {
		return persistence.PolicyCreateResult{}, false, nil
	}
	idempotency := request.Idempotency
	if idempotency.UserID == "" || idempotency.Key == "" || idempotency.RequestHash == "" {
		return persistence.PolicyCreateResult{}, false, fmt.Errorf("%w: incomplete idempotency key", persistence.ErrInvalidRecord)
	}
	var storedHash, storedPolicy string
	err := tx.QueryRowContext(ctx, `
SELECT request_hash, policy_json
  FROM collection_policy_idempotency
 WHERE user_id = ? AND idempotency_key = ?`,
		idempotency.UserID, idempotency.Key).Scan(&storedHash, &storedPolicy)
	if errors.Is(err, sql.ErrNoRows) {
		return persistence.PolicyCreateResult{}, false, nil
	}
	if err != nil {
		return persistence.PolicyCreateResult{}, false, mapError(err)
	}
	if storedHash != idempotency.RequestHash {
		return persistence.PolicyCreateResult{}, false, persistence.ErrIdempotencyConflict
	}
	var policy domain.CollectionPolicy
	if err := json.Unmarshal([]byte(storedPolicy), &policy); err != nil {
		return persistence.PolicyCreateResult{}, false, fmt.Errorf("%w: stored idempotent policy: %w", persistence.ErrCorrupt, err)
	}
	return persistence.PolicyCreateResult{Policy: policy, Replayed: true}, true, nil
}

// ReviseCollectionPolicy appends a revision and advances the head with compare-and-set.
func (p *policyRepo) ReviseCollectionPolicy(ctx context.Context, request persistence.PolicyReviseRequest) (domain.CollectionPolicy, error) {
	policy := request.Policy
	if err := validateStoredPolicy(policy, request.ExpectedRevision+1); err != nil {
		return domain.CollectionPolicy{}, err
	}
	if policy.CreatedBy.Kind != contract.PrincipalKindUser || policy.CreatedBy.ID == "" {
		return domain.CollectionPolicy{}, fmt.Errorf("%w: policy author must be a user", persistence.ErrInvalidRecord)
	}
	if err := validateChangeSummary(request.ChangeSummary); err != nil {
		return domain.CollectionPolicy{}, err
	}
	if request.ExpectedRevision < 1 {
		return domain.CollectionPolicy{}, fmt.Errorf("%w: expected revision must be positive", persistence.ErrInvalidRecord)
	}

	err := p.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		updated, err := tx.ExecContext(ctx, `
UPDATE collection_policies
   SET name = ?, head_revision = ?, updated_at = ?
 WHERE id = ? AND head_revision = ?`,
			policy.Name, policy.Revision, formatTime(policy.UpdatedAt), policy.ID, request.ExpectedRevision)
		if err != nil {
			return mapError(err)
		}
		rows, err := updated.RowsAffected()
		if err != nil {
			return mapError(err)
		}
		if rows != 1 {
			// The head moved, or the policy does not exist. Both mean the caller's read is
			// no longer authoritative; overwriting would lose another writer's revision.
			return persistence.ErrPolicyRevisionStale
		}
		if err := insertPolicyRevision(ctx, tx, policy, request.ChangeSummary); err != nil {
			return err
		}
		return bumpConfigRevision(ctx, tx, policy.UpdatedAt)
	})
	if err != nil {
		return domain.CollectionPolicy{}, err
	}
	return policy, nil
}

// ListPolicyRevisions returns every stored revision of one policy, oldest first.
func (p *policyRepo) ListPolicyRevisions(ctx context.Context, policyID string) ([]persistence.PolicyRevisionRecord, error) {
	if policyID == "" {
		return nil, fmt.Errorf("%w: policy id is required", persistence.ErrInvalidRecord)
	}
	query := policyHistorySelect + " WHERE p.id = ? ORDER BY r.revision ASC"
	rows, err := p.r.read().QueryContext(ctx, query, policyID)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	records := make([]persistence.PolicyRevisionRecord, 0, 1)
	for rows.Next() {
		row, scanErr := scanPolicy(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		policy, hydrateErr := hydratePolicy(row, true)
		if hydrateErr != nil {
			return nil, hydrateErr
		}
		records = append(records, persistence.PolicyRevisionRecord{
			Policy:        policy,
			ChangeSummary: row.changeSummary,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	if len(records) == 0 {
		return nil, persistence.ErrNotFound
	}
	return records, nil
}

// ConfigRevision reports the monotonic configuration token.
func (p *policyRepo) ConfigRevision(ctx context.Context) (int64, error) {
	var revision int64
	if err := p.r.read().QueryRowContext(ctx,
		`SELECT revision FROM policy_config_revision WHERE singleton = 1`).Scan(&revision); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, mapError(err)
	}
	return revision, nil
}

// insertPolicyRevision appends one immutable revision row.
func insertPolicyRevision(ctx context.Context, tx dbTX, policy domain.CollectionPolicy, changeSummary string) error {
	categories := make([]string, 0, len(policy.Categories))
	for _, category := range policy.Categories {
		categories = append(categories, string(category))
	}
	encoded, err := json.Marshal(categories)
	if err != nil {
		return fmt.Errorf("%w: encode policy categories: %w", persistence.ErrInvalidRecord, err)
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO collection_policy_revisions (
    revision_id, policy_id, revision, categories,
    sampling_seconds_normal, sampling_seconds_anomaly, sampling_seconds_severe,
    upload_seconds_normal, upload_seconds_anomaly, upload_seconds_severe_initial,
    critical_events_immediate,
    anomaly_enabled, anomaly_window_samples, anomaly_learning_paused,
    anomaly_mad_warning, anomaly_mad_critical, anomaly_confirmation_samples,
    anomaly_recovery_ratio,
    created_by_user_id, created_at, change_summary
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		policy.RevisionID, policy.ID, policy.Revision, string(encoded),
		int64(policy.Sampling.NormalSeconds), int64(policy.Sampling.AnomalySeconds),
		int64(policy.Sampling.SevereAnomalySeconds),
		int64(policy.Upload.NormalSeconds), int64(policy.Upload.AnomalySeconds),
		int64(policy.Upload.SevereAnomalyInitialSeconds), boolToInt(policy.Upload.CriticalEventsImmediate),
		boolToInt(policy.Anomaly.Enabled), policy.Anomaly.WindowSamples,
		boolToInt(policy.Anomaly.LearningPausedDuringAnomaly),
		policy.Anomaly.MADMultiplierWarning, policy.Anomaly.MADMultiplierCritical,
		policy.Anomaly.ConsecutiveConfirmationSamples, policy.Anomaly.RecoveryThresholdRatio,
		policy.CreatedBy.ID, formatTime(policy.UpdatedAt), changeSummary); err != nil {
		return mapError(err)
	}
	return nil
}

// bumpConfigRevision advances the global token in the same transaction as the policy write.
func bumpConfigRevision(ctx context.Context, tx dbTX, at domain.Timestamp) error {
	result, err := tx.ExecContext(ctx, `
UPDATE policy_config_revision
   SET revision = revision + 1, updated_at = ?
 WHERE singleton = 1`, formatTime(at))
	if err != nil {
		return mapError(err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return mapError(err)
	}
	if rows != 1 {
		return fmt.Errorf("%w: configuration revision row is missing", persistence.ErrCorrupt)
	}
	return nil
}

// validateStoredPolicy rejects a policy the schema cannot represent before SQL is reached.
func validateStoredPolicy(policy domain.CollectionPolicy, expectedRevision int64) error {
	if policy.ID == "" {
		return fmt.Errorf("%w: policy id is required", persistence.ErrInvalidRecord)
	}
	if policy.RevisionID == "" {
		return fmt.Errorf("%w: policy revision id is required", persistence.ErrInvalidRecord)
	}
	if policy.Revision != expectedRevision {
		return fmt.Errorf("%w: policy revision %d does not match expected %d",
			persistence.ErrInvalidRecord, policy.Revision, expectedRevision)
	}
	if policy.CreatedAt.IsZero() || policy.UpdatedAt.IsZero() {
		return fmt.Errorf("%w: policy timestamps are required", persistence.ErrInvalidRecord)
	}
	if err := policy.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return nil
}

// validateChangeSummary keeps the revision summary inside the contract's 512-byte bound.
func validateChangeSummary(summary string) error {
	if summary == "" {
		return fmt.Errorf("%w: change summary is required", persistence.ErrInvalidRecord)
	}
	if len(summary) > 512 {
		return fmt.Errorf("%w: change summary is %d bytes, limit is 512", persistence.ErrInvalidRecord, len(summary))
	}
	return nil
}
