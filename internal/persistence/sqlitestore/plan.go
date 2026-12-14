package sqlitestore

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// planRepo stores immutable Dry Run plans and their approval decisions (Issue #25).
//
// The base schema enforces the two properties that matter most here:
//
//   - plan content is immutable, so an approval can never be made to cover different work; only
//     the status and the approval/execution bindings may change;
//   - a plan binds at most one task, so one approval cannot authorize two executions.
//
// Everything this repository writes is a compare-and-set on the state the caller observed. A
// concurrent decision therefore loses with ErrConflict instead of silently overwriting history.
type planRepo struct {
	r *repos
}

var _ persistence.PlanRepository = (*planRepo)(nil)

// planColumns is the stored plan projection. Keep it in step with scanStoredPlan.
const planColumns = `
       id, task_type, risk, status, fingerprint, targets, steps, impact,
       requires_approval, dry_run_only, created_by_kind, created_by_id,
       created_at, expires_at, approval_id, task_id, idempotency_key,
       target_key, superseded_by, superseded_at, impact_provenance`

// approvalColumns is the stored approval projection. Keep it in step with scanStoredApproval.
const approvalColumns = `
       id, plan_id, plan_fingerprint, risk, status, requested_by_kind, requested_by_id,
       requested_at, expires_at, decided_by_kind, decided_by_id, decided_at,
       decision_reason, step_up_method, step_up_at, self_approved, emergency_override,
       created_at, updated_at`

// CreatePlan inserts one immutable plan.
func (p *planRepo) CreatePlan(ctx context.Context, plan domain.Plan, idempotencyKey string) error {
	if plan.ID == "" {
		return fmt.Errorf("%w: plan id is required", persistence.ErrInvalidRecord)
	}
	if !contract.PlanLifecycleIsKnown(plan.Status()) {
		return fmt.Errorf("%w: undeclared plan status %q", persistence.ErrInvalidRecord, plan.Status())
	}
	if plan.Fingerprint == "" {
		return fmt.Errorf("%w: plan fingerprint is required", persistence.ErrInvalidRecord)
	}
	if len(idempotencyKey) > 128 {
		return fmt.Errorf("%w: idempotency key is longer than 128 bytes", persistence.ErrInvalidRecord)
	}
	targets, err := marshalJSON(taskTargets(plan.Targets), "[]")
	if err != nil {
		return err
	}
	steps, err := marshalPlanSteps(plan.Steps)
	if err != nil {
		return err
	}
	impact, err := marshalPlanImpact(plan.Impact)
	if err != nil {
		return err
	}
	if err := plan.ImpactProvenance.Validate(); err != nil {
		return fmt.Errorf("%w: plan impact provenance: %w", persistence.ErrInvalidRecord, err)
	}
	if plan.ImpactProvenance.GraphVersion != "" &&
		plan.ImpactProvenance.GraphVersion != domain.ImpactSnapshotDigest(plan.Impact) {
		return fmt.Errorf("%w: plan impact provenance does not match the frozen impact snapshot", persistence.ErrInvalidRecord)
	}
	provenance, err := marshalPlanImpactProvenance(plan.ImpactProvenance)
	if err != nil {
		return err
	}
	requiresApproval := 0
	if plan.RequiresApproval {
		requiresApproval = 1
	}
	dryRunOnly := 0
	if plan.DryRunOnly {
		dryRunOnly = 1
	}
	return p.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO plans
			(id, task_type, risk, status, fingerprint, targets, steps, impact,
			 requires_approval, dry_run_only, created_by_kind, created_by_id,
			 created_at, expires_at, approval_id, task_id, idempotency_key,
			 target_key, superseded_by, superseded_at, impact_provenance)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			plan.ID, plan.TaskType, string(plan.Risk), string(plan.Status()), plan.Fingerprint,
			targets, steps, impact, requiresApproval, dryRunOnly,
			string(plan.CreatedBy.Kind), plan.CreatedBy.ID,
			formatTime(plan.CreatedAt), formatTime(plan.ExpiresAt),
			nullableStringPtr(plan.ApprovalID), nullableStringPtr(plan.TaskID), idempotencyKey,
			plan.TargetKey, nullableStringPtr(plan.SupersededBy), formatTimePtr(plan.SupersededAt),
			provenance)
		return err
	})
}

// SupersedePlans marks every unbound older plan with the same task type and target key as
// invalidated by newPlanID. This is the `material_change_detected` lifecycle edge: the same
// intent now has a newer version. The target key is a canonical digest, so scope order and
// duplicate entries do not affect version identity. The update and the returned id list happen in
// one transaction with the caller's plan insert.
func (p *planRepo) SupersedePlans(ctx context.Context, taskType, targetKey string,
	newPlanID domain.PlanID, now domain.Timestamp) ([]domain.PlanID, error) {
	if targetKey == "" || newPlanID == "" {
		return nil, nil
	}
	if taskType == "" || now.IsZero() {
		return nil, fmt.Errorf("%w: supersession needs a task type and an instant",
			persistence.ErrInvalidRecord)
	}
	superseded := make([]domain.PlanID, 0, 4)
	err := p.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM plans
			  WHERE task_type = ? AND target_key = ? AND id <> ?
			    AND task_id IS NULL AND superseded_by IS NULL
			    AND status IN ('proposed', 'approved')
			  ORDER BY created_at, id`, taskType, targetKey, newPlanID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id domain.PlanID
			if scanErr := rows.Scan(&id); scanErr != nil {
				_ = rows.Close()
				return scanErr
			}
			superseded = append(superseded, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if closeErr := rows.Close(); closeErr != nil {
			return closeErr
		}
		if len(superseded) == 0 {
			return nil
		}
		result, err := tx.ExecContext(ctx, `UPDATE plans
			  SET status = 'invalidated', superseded_by = ?, superseded_at = ?
			  WHERE task_type = ? AND target_key = ? AND id <> ?
			    AND task_id IS NULL AND superseded_by IS NULL
			    AND status IN ('proposed', 'approved')`,
			newPlanID, formatTime(now), taskType, targetKey, newPlanID)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if int(affected) != len(superseded) {
			return fmt.Errorf("supersession marked %d plans, selected %d", affected, len(superseded))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return superseded, nil
}

// GetPlan reads one plan and its content.
func (p *planRepo) GetPlan(ctx context.Context, id domain.PlanID) (persistence.StoredPlan, error) {
	row := p.r.read().QueryRowContext(ctx, `SELECT `+planColumns+` FROM plans WHERE id = ?`, id)
	return scanStoredPlan(row)
}

// FindPlanByIdempotencyKey reads the plan created with one caller key.
func (p *planRepo) FindPlanByIdempotencyKey(ctx context.Context, kind domain.PrincipalKind, principalID, key string) (persistence.StoredPlan, error) {
	row := p.r.read().QueryRowContext(ctx, `SELECT `+planColumns+`
		  FROM plans
		 WHERE created_by_kind = ? AND created_by_id = ? AND idempotency_key = ?`,
		string(kind), principalID, key)
	return scanStoredPlan(row)
}

// SetPlanStatus applies one lifecycle status under a compare-and-set.
func (p *planRepo) SetPlanStatus(ctx context.Context, id domain.PlanID, expected, next domain.PlanStatus) error {
	if !contract.PlanLifecycleIsKnown(next) {
		return fmt.Errorf("%w: undeclared plan status %q", persistence.ErrInvalidRecord, next)
	}
	return p.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE plans SET status = ? WHERE id = ? AND status = ?`, string(next), id, string(expected))
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fmt.Errorf("%w: plan %s is not in state %s", persistence.ErrConflict, id, expected)
		}
		return nil
	})
}

// BindPlanApproval sets plans.approval_id once.
func (p *planRepo) BindPlanApproval(ctx context.Context, id domain.PlanID, approvalID domain.ApprovalID) error {
	return p.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE plans SET approval_id = ? WHERE id = ? AND approval_id IS NULL`, approvalID, id)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fmt.Errorf("%w: plan %s already has an approval", persistence.ErrConflict, id)
		}
		return nil
	})
}

// DuePlans returns plans whose approval window closed.
func (p *planRepo) DuePlans(ctx context.Context, now domain.Timestamp, limit int) ([]persistence.StoredPlan, error) {
	rows, err := p.r.read().QueryContext(ctx, `SELECT `+planColumns+`
		  FROM plans
		 WHERE status IN ('proposed', 'approved') AND expires_at <= ?
		 ORDER BY expires_at, id
		 LIMIT ?`, formatTime(now), clampPlanLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanStoredPlans(rows)
}

// CreateApproval inserts one pending approval.
func (p *planRepo) CreateApproval(ctx context.Context, approval domain.Approval) error {
	if approval.ID == "" || approval.PlanID == "" || approval.PlanFingerprint == "" {
		return fmt.Errorf("%w: approval id, plan id and fingerprint are required", persistence.ErrInvalidRecord)
	}
	if approval.Status() != contract.ApprovalStatusPending {
		return fmt.Errorf("%w: a new approval must be pending", persistence.ErrInvalidRecord)
	}
	return p.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO approvals
			(id, plan_id, plan_fingerprint, risk, status, requested_by_kind, requested_by_id,
			 requested_at, expires_at, decided_by_kind, decided_by_id, decided_at,
			 decision_reason, step_up_method, step_up_at, self_approved, emergency_override,
			 created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'null', ?, ?)`,
			approval.ID, approval.PlanID, approval.PlanFingerprint, string(approval.Risk),
			string(approval.Status()), string(approval.RequestedBy.Kind), approval.RequestedBy.ID,
			formatTime(approval.RequestedAt), formatTime(approval.ExpiresAt),
			nil, nil, nil, "", nil, nil,
			formatTime(approval.RequestedAt), formatTime(approval.RequestedAt))
		return err
	})
}

// GetApproval reads one approval.
func (p *planRepo) GetApproval(ctx context.Context, id domain.ApprovalID) (persistence.StoredApproval, error) {
	row := p.r.read().QueryRowContext(ctx, `SELECT `+approvalColumns+` FROM approvals WHERE id = ?`, id)
	return scanStoredApproval(row)
}

// GetApprovalForPlan reads the newest approval of one plan.
func (p *planRepo) GetApprovalForPlan(ctx context.Context, planID domain.PlanID) (persistence.StoredApproval, error) {
	row := p.r.read().QueryRowContext(ctx, `SELECT `+approvalColumns+`
		  FROM approvals WHERE plan_id = ?
		 ORDER BY requested_at DESC, id DESC
		 LIMIT 1`, planID)
	return scanStoredApproval(row)
}

// SetApprovalStatus records one decision under a compare-and-set.
func (p *planRepo) SetApprovalStatus(ctx context.Context, approval domain.Approval, expected domain.ApprovalStatus, updatedAt domain.Timestamp) error {
	if !contract.ApprovalLifecycleIsKnown(approval.Status()) {
		return fmt.Errorf("%w: undeclared approval status %q", persistence.ErrInvalidRecord, approval.Status())
	}
	var decidedByKind, decidedByID, decidedAt, stepUpMethod, stepUpAt any
	if approval.DecidedBy != nil {
		decidedByKind = string(approval.DecidedBy.Kind)
		decidedByID = approval.DecidedBy.ID
	}
	if approval.DecidedAt != nil {
		decidedAt = formatTime(*approval.DecidedAt)
	}
	if approval.StepUp != nil {
		stepUpMethod = string(approval.StepUp.Method)
		stepUpAt = formatTime(approval.StepUp.SatisfiedAt)
	}
	override, err := marshalOptionalJSON(approval.EmergencyOverride, "null")
	if err != nil {
		return err
	}
	selfApproved := 0
	if approval.SelfApproved {
		selfApproved = 1
	}
	return p.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `UPDATE approvals SET
			status = ?, decided_by_kind = ?, decided_by_id = ?, decided_at = ?,
			decision_reason = ?, step_up_method = ?, step_up_at = ?, self_approved = ?,
			emergency_override = ?, updated_at = ?
			WHERE id = ? AND status = ?`,
			string(approval.Status()), decidedByKind, decidedByID, decidedAt,
			approval.DecisionReason, stepUpMethod, stepUpAt, selfApproved,
			override, formatTime(updatedAt), approval.ID, string(expected))
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fmt.Errorf("%w: approval %s is not in state %s", persistence.ErrConflict, approval.ID, expected)
		}
		return nil
	})
}

// DueApprovals returns pending approvals whose window closed.
func (p *planRepo) DueApprovals(ctx context.Context, now domain.Timestamp, limit int) ([]persistence.StoredApproval, error) {
	rows, err := p.r.read().QueryContext(ctx, `SELECT `+approvalColumns+`
		  FROM approvals
		 WHERE status = 'pending' AND expires_at <= ?
		 ORDER BY expires_at, id
		 LIMIT ?`, formatTime(now), clampPlanLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	approvals := make([]persistence.StoredApproval, 0, 16)
	for rows.Next() {
		approval, err := scanStoredApproval(rows)
		if err != nil {
			return nil, err
		}
		approvals = append(approvals, approval)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return approvals, nil
}

// scanStoredPlan reads one plan row in planColumns order.
func scanStoredPlan(scanner interface{ Scan(...any) error }) (persistence.StoredPlan, error) {
	var (
		id, taskType, risk, status, fingerprint string
		targetsJSON, stepsJSON, impactJSON      string
		provenanceJSON, targetKey               string
		requiresApproval, dryRunOnly            int
		createdByKind, createdByID              string
		createdAt, expiresAt                    string
		approvalID, taskID, idempotencyKey      sql.NullString
		supersededBy, supersededAt              sql.NullString
	)
	if err := scanner.Scan(&id, &taskType, &risk, &status, &fingerprint, &targetsJSON, &stepsJSON,
		&impactJSON, &requiresApproval, &dryRunOnly, &createdByKind, &createdByID,
		&createdAt, &expiresAt, &approvalID, &taskID, &idempotencyKey,
		&targetKey, &supersededBy, &supersededAt, &provenanceJSON); err != nil {
		return persistence.StoredPlan{}, mapError(err)
	}
	if !contract.PlanLifecycleIsKnown(domain.PlanStatus(status)) {
		return persistence.StoredPlan{}, fmt.Errorf("%w: undeclared plan status %q", persistence.ErrCorrupt, status)
	}
	if _, err := contract.ParseRiskLevel(risk); err != nil {
		return persistence.StoredPlan{}, fmt.Errorf("%w: undeclared plan risk %q", persistence.ErrCorrupt, risk)
	}
	principal, err := domain.NewPrincipal(domain.PrincipalKind(createdByKind), createdByID)
	if err != nil {
		return persistence.StoredPlan{}, fmt.Errorf("%w: plan creator: %w", persistence.ErrCorrupt, err)
	}
	targets, err := decodeScopes(targetsJSON)
	if err != nil {
		return persistence.StoredPlan{}, err
	}
	steps, err := decodePlanSteps(stepsJSON)
	if err != nil {
		return persistence.StoredPlan{}, err
	}
	impact, err := decodePlanImpact(impactJSON)
	if err != nil {
		return persistence.StoredPlan{}, err
	}
	provenance, err := decodePlanImpactProvenance(provenanceJSON)
	if err != nil {
		return persistence.StoredPlan{}, err
	}
	created, err := parseTime(createdAt)
	if err != nil {
		return persistence.StoredPlan{}, err
	}
	expires, err := parseTime(expiresAt)
	if err != nil {
		return persistence.StoredPlan{}, err
	}
	plan := persistence.StoredPlan{
		ID:               id,
		TaskType:         taskType,
		Risk:             domain.RiskLevel(risk),
		Status:           domain.PlanStatus(status),
		Fingerprint:      fingerprint,
		TargetKey:        targetKey,
		Targets:          targets,
		Steps:            steps,
		RequiresApproval: requiresApproval == 1,
		DryRunOnly:       dryRunOnly == 1,
		CreatedBy:        principal,
		CreatedAt:        created,
		ExpiresAt:        expires,
		Impact:           impact,
		ImpactProvenance: provenance,
		IdempotencyKey:   idempotencyKey.String,
	}
	if approvalID.Valid && approvalID.String != "" {
		value := approvalID.String
		plan.ApprovalID = &value
	}
	if taskID.Valid && taskID.String != "" {
		value := taskID.String
		plan.TaskID = &value
	}
	if supersededBy.Valid && supersededBy.String != "" {
		value := domain.PlanID(supersededBy.String)
		plan.SupersededBy = &value
	}
	if supersededAt.Valid && supersededAt.String != "" {
		value, parseErr := parseTime(supersededAt.String)
		if parseErr != nil {
			return persistence.StoredPlan{}, parseErr
		}
		plan.SupersededAt = &value
	}
	return plan, nil
}

// scanStoredPlans reads every row of a plan query.
func scanStoredPlans(rows *sql.Rows) ([]persistence.StoredPlan, error) {
	plans := make([]persistence.StoredPlan, 0, 16)
	for rows.Next() {
		plan, err := scanStoredPlan(rows)
		if err != nil {
			return nil, err
		}
		plans = append(plans, plan)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return plans, nil
}

// scanStoredApproval reads one approval row in approvalColumns order.
func scanStoredApproval(scanner interface{ Scan(...any) error }) (persistence.StoredApproval, error) {
	var (
		id, planID, planFingerprint, risk, status string
		requestedByKind, requestedByID            string
		requestedAt, expiresAt                    string
		decidedByKind, decidedByID, decidedAt     sql.NullString
		decisionReason                            string
		stepUpMethod, stepUpAt                    sql.NullString
		selfApproved                              int
		emergencyOverride, createdAt, updatedAt   string
	)
	if err := scanner.Scan(&id, &planID, &planFingerprint, &risk, &status,
		&requestedByKind, &requestedByID, &requestedAt, &expiresAt,
		&decidedByKind, &decidedByID, &decidedAt, &decisionReason,
		&stepUpMethod, &stepUpAt, &selfApproved, &emergencyOverride,
		&createdAt, &updatedAt); err != nil {
		return persistence.StoredApproval{}, mapError(err)
	}
	if !contract.ApprovalLifecycleIsKnown(domain.ApprovalStatus(status)) {
		return persistence.StoredApproval{}, fmt.Errorf("%w: undeclared approval status %q", persistence.ErrCorrupt, status)
	}
	if _, err := contract.ParseRiskLevel(risk); err != nil {
		return persistence.StoredApproval{}, fmt.Errorf("%w: undeclared approval risk %q", persistence.ErrCorrupt, risk)
	}
	requestedBy, err := domain.NewPrincipal(domain.PrincipalKind(requestedByKind), requestedByID)
	if err != nil {
		return persistence.StoredApproval{}, fmt.Errorf("%w: approval requester: %w", persistence.ErrCorrupt, err)
	}
	requested, err := parseTime(requestedAt)
	if err != nil {
		return persistence.StoredApproval{}, err
	}
	expires, err := parseTime(expiresAt)
	if err != nil {
		return persistence.StoredApproval{}, err
	}
	created, err := parseTime(createdAt)
	if err != nil {
		return persistence.StoredApproval{}, err
	}
	updated, err := parseTime(updatedAt)
	if err != nil {
		return persistence.StoredApproval{}, err
	}
	approval := persistence.StoredApproval{
		ID:              id,
		PlanID:          planID,
		PlanFingerprint: planFingerprint,
		Risk:            domain.RiskLevel(risk),
		Status:          domain.ApprovalStatus(status),
		RequestedBy:     requestedBy,
		RequestedAt:     requested,
		ExpiresAt:       expires,
		DecisionReason:  decisionReason,
		SelfApproved:    selfApproved == 1,
		CreatedAt:       created,
		UpdatedAt:       updated,
	}
	if decidedByKind.Valid && decidedByID.Valid {
		principal, err := domain.NewPrincipal(domain.PrincipalKind(decidedByKind.String), decidedByID.String)
		if err != nil {
			return persistence.StoredApproval{}, fmt.Errorf("%w: approval decider: %w", persistence.ErrCorrupt, err)
		}
		approval.DecidedBy = &principal
	}
	if decidedAt.Valid && decidedAt.String != "" {
		instant, err := parseTime(decidedAt.String)
		if err != nil {
			return persistence.StoredApproval{}, err
		}
		approval.DecidedAt = &instant
	}
	if stepUpMethod.Valid && stepUpAt.Valid && stepUpAt.String != "" {
		instant, err := parseTime(stepUpAt.String)
		if err != nil {
			return persistence.StoredApproval{}, err
		}
		approval.StepUp = &domain.StepUpEvidence{
			Method:      domain.StepUpMethod(stepUpMethod.String),
			SatisfiedAt: instant,
		}
	}
	if emergencyOverride != "" && emergencyOverride != "null" {
		var override domain.EmergencyOverride
		if err := unmarshalJSON(emergencyOverride, &override); err != nil {
			return persistence.StoredApproval{}, fmt.Errorf("%w: approval override: %w", persistence.ErrCorrupt, err)
		}
		approval.EmergencyOverride = &override
	}
	return approval, nil
}

// marshalPlanSteps renders the immutable plan step list in the stored shape.
func marshalPlanSteps(steps []domain.PlanStep) (string, error) {
	entries := make([]struct {
		StepID         string   `json:"step_id"`
		Operation      string   `json:"operation"`
		DependsOn      []string `json:"depends_on"`
		FailurePolicy  string   `json:"failure_policy"`
		ParametersHash string   `json:"parameters_hash"`
		Reversible     bool     `json:"reversible"`
		Parameters     []string `json:"parameters"`
	}, 0, len(steps))
	for _, step := range steps {
		dependencies := append([]string(nil), step.DependsOn...)
		if dependencies == nil {
			dependencies = []string{}
		}
		parameters := append([]string(nil), step.ParameterNames...)
		if parameters == nil {
			parameters = []string{}
		}
		entries = append(entries, struct {
			StepID         string   `json:"step_id"`
			Operation      string   `json:"operation"`
			DependsOn      []string `json:"depends_on"`
			FailurePolicy  string   `json:"failure_policy"`
			ParametersHash string   `json:"parameters_hash"`
			Reversible     bool     `json:"reversible"`
			Parameters     []string `json:"parameters"`
		}{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      dependencies,
			FailurePolicy:  string(step.FailurePolicy),
			ParametersHash: step.ParametersHash,
			Reversible:     step.Reversible,
			Parameters:     parameters,
		})
	}
	return marshalJSON(entries, "[]")
}

// marshalPlanImpact renders the frozen impact snapshot.
func marshalPlanImpact(impact domain.ImpactSnapshot) (string, error) {
	document := planImpactJSON{
		CapturedAt:           formatTime(impact.CapturedAt),
		DirectlyChanged:      make([]impactedResourceJSON, 0, len(impact.DirectlyChanged)),
		IndirectlyAffected:   make([]impactedResourceJSON, 0, len(impact.IndirectlyAffected)),
		DepthLimitReached:    impact.DepthLimitReached,
		BlockedRelationships: make([]resourceRelationshipJSON, 0, len(impact.BlockedRelationships)),
	}
	if !impact.CapturedAt.IsZero() {
		document.CapturedAt = formatTime(impact.CapturedAt)
	}
	for _, resource := range impact.DirectlyChanged {
		document.DirectlyChanged = append(document.DirectlyChanged, impactedResourceJSON{
			ResourceID: resource.ResourceID,
			Kind:       string(resource.Kind),
			Confidence: string(resource.Confidence),
			Path:       nonNilResourceIDs(resource.Path),
		})
	}
	for _, resource := range impact.IndirectlyAffected {
		document.IndirectlyAffected = append(document.IndirectlyAffected, impactedResourceJSON{
			ResourceID: resource.ResourceID,
			Kind:       string(resource.Kind),
			Confidence: string(resource.Confidence),
			Path:       nonNilResourceIDs(resource.Path),
		})
	}
	for _, relationship := range impact.BlockedRelationships {
		entry := resourceRelationshipJSON{
			FromResourceID:   relationship.FromResourceID,
			ToResourceID:     relationship.ToResourceID,
			RelationshipType: string(relationship.RelationshipType),
			Visibility:       string(relationship.Visibility),
			Source:           string(relationship.Source),
			Confidence:       relationship.Confidence,
		}
		if relationship.ObservedAt != nil {
			entry.ObservedAt = formatTime(*relationship.ObservedAt)
		}
		if relationship.ConfirmedAt != nil {
			entry.ConfirmedAt = formatTime(*relationship.ConfirmedAt)
		}
		document.BlockedRelationships = append(document.BlockedRelationships, entry)
	}
	return marshalJSON(document, "{}")
}

// decodePlanImpact reads a stored impact snapshot. A legacy `{}` row is a valid empty snapshot.
func decodePlanImpact(raw string) (domain.ImpactSnapshot, error) {
	var document planImpactJSON
	if err := unmarshalJSON(raw, &document); err != nil {
		return domain.ImpactSnapshot{}, fmt.Errorf("%w: plan impact: %w", persistence.ErrCorrupt, err)
	}
	impact := domain.ImpactSnapshot{
		DirectlyChanged:      make([]domain.ImpactedResource, 0, len(document.DirectlyChanged)),
		IndirectlyAffected:   make([]domain.ImpactedResource, 0, len(document.IndirectlyAffected)),
		DepthLimitReached:    document.DepthLimitReached,
		BlockedRelationships: make([]domain.ResourceRelationship, 0, len(document.BlockedRelationships)),
	}
	if document.CapturedAt != "" {
		instant, err := parseTime(document.CapturedAt)
		if err != nil {
			return domain.ImpactSnapshot{}, err
		}
		impact.CapturedAt = instant
	}
	for _, resource := range document.DirectlyChanged {
		impact.DirectlyChanged = append(impact.DirectlyChanged, domain.ImpactedResource{
			ResourceID: resource.ResourceID,
			Kind:       domain.ResourceKind(resource.Kind),
			Confidence: domain.ImpactConfidence(resource.Confidence),
			Path:       append([]domain.ResourceID(nil), resource.Path...),
		})
	}
	for _, resource := range document.IndirectlyAffected {
		impact.IndirectlyAffected = append(impact.IndirectlyAffected, domain.ImpactedResource{
			ResourceID: resource.ResourceID,
			Kind:       domain.ResourceKind(resource.Kind),
			Confidence: domain.ImpactConfidence(resource.Confidence),
			Path:       append([]domain.ResourceID(nil), resource.Path...),
		})
	}
	for _, relationship := range document.BlockedRelationships {
		entry := domain.ResourceRelationship{
			FromResourceID:   relationship.FromResourceID,
			ToResourceID:     relationship.ToResourceID,
			RelationshipType: domain.RelationshipType(relationship.RelationshipType),
			Visibility:       domain.ResourceVisibility(relationship.Visibility),
			Source:           domain.RelationshipSource(relationship.Source),
			Confidence:       relationship.Confidence,
		}
		if relationship.ObservedAt != "" {
			instant, err := parseTime(relationship.ObservedAt)
			if err != nil {
				return domain.ImpactSnapshot{}, err
			}
			entry.ObservedAt = &instant
		}
		if relationship.ConfirmedAt != "" {
			instant, err := parseTime(relationship.ConfirmedAt)
			if err != nil {
				return domain.ImpactSnapshot{}, err
			}
			entry.ConfirmedAt = &instant
		}
		impact.BlockedRelationships = append(impact.BlockedRelationships, entry)
	}
	return impact, nil
}

// marshalPlanImpactProvenance renders the reproducible analysis input and content version.
func marshalPlanImpactProvenance(provenance domain.PlanImpactProvenance) (string, error) {
	document := planImpactProvenanceJSON{
		Source:       string(provenance.Source),
		Seeds:        make([]string, 0, len(provenance.Seeds)),
		Depth:        provenance.Depth,
		Types:        make([]string, 0, len(provenance.Types)),
		GraphVersion: provenance.GraphVersion,
	}
	document.Seeds = append(document.Seeds, provenance.Seeds...)
	for _, kind := range provenance.Types {
		document.Types = append(document.Types, string(kind))
	}
	return marshalJSON(document, "{}")
}

// decodePlanImpactProvenance reads a stored provenance document. A legacy `{}` row is valid.
func decodePlanImpactProvenance(raw string) (domain.PlanImpactProvenance, error) {
	var document planImpactProvenanceJSON
	if err := unmarshalJSON(raw, &document); err != nil {
		return domain.PlanImpactProvenance{}, fmt.Errorf("%w: plan impact provenance: %w", persistence.ErrCorrupt, err)
	}
	provenance := domain.PlanImpactProvenance{
		Source:       domain.PlanImpactSource(document.Source),
		Seeds:        make([]domain.ResourceID, 0, len(document.Seeds)),
		Depth:        document.Depth,
		Types:        make([]domain.RelationshipType, 0, len(document.Types)),
		GraphVersion: document.GraphVersion,
	}
	provenance.Seeds = append(provenance.Seeds, document.Seeds...)
	for _, kind := range document.Types {
		provenance.Types = append(provenance.Types, domain.RelationshipType(kind))
	}
	if err := provenance.Validate(); err != nil {
		return domain.PlanImpactProvenance{}, fmt.Errorf("%w: plan impact provenance: %w", persistence.ErrCorrupt, err)
	}
	return provenance, nil
}

type planImpactJSON struct {
	CapturedAt           string                     `json:"captured_at,omitempty"`
	DirectlyChanged      []impactedResourceJSON     `json:"directly_changed"`
	IndirectlyAffected   []impactedResourceJSON     `json:"indirectly_affected"`
	DepthLimitReached    bool                       `json:"depth_limit_reached"`
	BlockedRelationships []resourceRelationshipJSON `json:"blocked_relationships"`
}

type planImpactProvenanceJSON struct {
	Source       string   `json:"source,omitempty"`
	Seeds        []string `json:"seeds,omitempty"`
	Depth        int      `json:"depth,omitempty"`
	Types        []string `json:"types,omitempty"`
	GraphVersion string   `json:"graph_version,omitempty"`
}

type impactedResourceJSON struct {
	ResourceID string   `json:"resource_id"`
	Kind       string   `json:"kind"`
	Confidence string   `json:"confidence"`
	Path       []string `json:"path"`
}

type resourceRelationshipJSON struct {
	FromResourceID   string  `json:"from_resource_id"`
	ToResourceID     string  `json:"to_resource_id"`
	RelationshipType string  `json:"relationship_type"`
	Visibility       string  `json:"visibility"`
	Source           string  `json:"source"`
	Confidence       float64 `json:"confidence"`
	ObservedAt       string  `json:"observed_at,omitempty"`
	ConfirmedAt      string  `json:"confirmed_at,omitempty"`
}

func nonNilResourceIDs(ids []domain.ResourceID) []string {
	out := make([]string, 0, len(ids))
	out = append(out, ids...)
	return out
}

// marshalOptionalJSON renders an optional object, using fallback when the pointer is nil.
func marshalOptionalJSON(value any, fallback string) (string, error) {
	if value == nil {
		return fallback, nil
	}
	return marshalJSON(value, fallback)
}

// clampPlanLimit applies the sweep batch bound.
func clampPlanLimit(limit int) int {
	if limit <= 0 || limit > 100 {
		return 100
	}
	return limit
}
