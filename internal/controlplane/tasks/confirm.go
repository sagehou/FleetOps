package tasks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// WriteConfirmationTTL is the short validity window of one single-use write permit.
//
// The permit is additionally clamped to the task lease, the attempt lease and the attempt
// ceiling, so a permit can never outlive the execution window it belongs to.
const WriteConfirmationTTL = 30 * time.Second

const (
	maxConfirmationStepIDLength    = 64
	maxConfirmationOperationLength = 128
	maxConfirmationDigestLength    = 128
	maxConfirmationResources       = 10
	maxConfirmationSubOperation    = 15
)

// ConfirmTaskStep issues one short-lived, single-use write permit for one fixed step write.
//
// The permit is available only while the task is running in the current attempt with a live
// lease. Inside the same write transaction the service reloads the current grant snapshot,
// rechecks both the submitter and the executor, recomputes the plan binding and the complete
// modified resource set from the frozen plan, verifies the target against the current Resource
// Graph and refuses any operation whose effect set cannot be derived authoritatively.
func (s *Service) ConfirmTaskStep(ctx context.Context, actor app.Actor, input app.TaskStepConfirmationRequest) (app.TaskStepConfirmation, error) {
	if err := s.authorizeLeaseHolder(actor, input.AgentID); err != nil {
		return app.TaskStepConfirmation{}, err
	}
	requestedResources, err := validateConfirmationRequest(input)
	if err != nil {
		return app.TaskStepConfirmation{}, err
	}
	var result app.TaskStepConfirmation
	err = s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		now := s.Now()
		task, err := repos.Tasks().GetTask(ctx, input.TaskID)
		if err != nil {
			return err
		}
		if task.ClaimedByAgentID == nil || *task.ClaimedByAgentID != actor.Principal.ID {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the task is not leased to this Agent")
		}
		switch task.Status() {
		case contract.TaskStatusRunning:
			if task.CancellationRequested != nil {
				return app.NewAuthError(app.AuthCodeStateTransitionRejected, "the task stop was requested")
			}
		case contract.TaskStatusCancelling:
			return app.NewAuthError(app.AuthCodeStateTransitionRejected, "the task stop was requested")
		default:
			return app.NewAuthError(app.AuthCodeStateTransitionRejected, "the task must be running before confirming a write")
		}
		latest, err := repos.Tasks().LatestAttempt(ctx, input.TaskID)
		if err != nil {
			return err
		}
		if input.Attempt != latest.Attempt || latest.AgentID != actor.Principal.ID || latest.FinishedAt != nil ||
			task.LeaseExpiresAt == nil || !now.Before(*task.LeaseExpiresAt) ||
			!now.Before(latest.LeaseExpiresAt) || !now.Before(latest.ClaimedAt.Add(s.maxAttempt)) {
			return persistence.ErrLeaseLost
		}
		if task.PlanID == nil || strings.TrimSpace(string(*task.PlanID)) == "" {
			return app.NewAuthError(app.AuthCodePreconditionFailed, "the task has no approved plan")
		}
		storedPlan, err := repos.Tasks().GetStoredPlan(ctx, *task.PlanID)
		if err != nil {
			return err
		}
		plan, err := planFromStorage(storedPlan)
		if err != nil {
			return err
		}
		if plan.Fingerprint != task.PlanFingerprint || plan.TaskType != task.Type ||
			input.PlanFingerprint != task.PlanFingerprint {
			return app.NewAuthError(app.AuthCodePlanFingerprintMismatch,
				"the task does not match its approved plan fingerprint")
		}
		binding, err := domain.PlanBindingDigest(&plan)
		if err != nil {
			return fmt.Errorf("derive the plan binding: %w", err)
		}
		if input.PlanBindingDigest != binding {
			return app.NewAuthError(app.AuthCodePlanFingerprintMismatch,
				"the request does not match the approved plan binding")
		}

		stepIndex := -1
		for index := range task.Steps {
			if task.Steps[index].StepID == input.StepID {
				stepIndex = index
				break
			}
		}
		if stepIndex < 0 {
			return app.NewAuthError(app.AuthCodeNotFound, "the task has no such step")
		}
		taskStep := task.Steps[stepIndex]
		if taskStep.Operation != task.Type || input.Operation != taskStep.Operation {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the operation does not match the approved step")
		}
		if taskStep.ParametersHash == "" || input.ParametersHash != taskStep.ParametersHash {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the parameter hash does not match the approved step")
		}
		planStepFound := false
		for _, step := range plan.Steps {
			if step.StepID != taskStep.StepID {
				continue
			}
			if step.Operation != taskStep.Operation || step.ParametersHash != taskStep.ParametersHash {
				return app.NewAuthError(app.AuthCodePermissionDenied,
					"the approved plan step does not match the task step")
			}
			planStepFound = true
			break
		}
		if !planStepFound {
			return app.NewAuthError(app.AuthCodePreconditionFailed, "the approved plan has no matching step")
		}
		operation, known := domain.ControlledOperationFor(taskStep.Operation)
		if !known || !domain.OperationHasSingleResourceEffect(taskStep.Operation) {
			return app.NewAuthError(app.AuthCodePreconditionFailed,
				"the operation effect set cannot be derived from the frozen plan")
		}
		if input.SubOperation != 0 {
			return validationError("sub_operation", "the fixed operation declares only sub-operation 0")
		}
		nodeID, resources, err := taskTargetResources(task)
		if err != nil {
			return app.NewAuthError(app.AuthCodePreconditionFailed, err.Error())
		}
		if len(resources) != len(task.Steps) || stepIndex >= len(resources) {
			return app.NewAuthError(app.AuthCodePreconditionFailed,
				"the approved targets do not match the ordered steps")
		}
		expected := []domain.ResourceID{resources[stepIndex]}
		if !slices.Equal(requestedResources, expected) {
			return app.NewAuthError(app.AuthCodePermissionDenied,
				"the confirmed resource set does not match the approved write set")
		}

		// Authorization is re-read inside the write transaction: a revocation committed before
		// this writer is observed here and refuses the permit.
		snapshot, err := loadClaimSnapshot(ctx, repos, actor, nil, now)
		if err != nil {
			return err
		}
		if err := snapshot.checkHeld(ctx, repos, task); err != nil {
			return err
		}

		// Drift check against the current Resource Graph: the target must still be the same
		// kind, on the same node, active and not tombstoned.
		current, err := repos.ResourceGraph().GraphResources(ctx, expected)
		if err != nil {
			return err
		}
		if len(current) != 1 {
			return app.NewAuthError(app.AuthCodePreconditionFailed,
				"the approved target is not currently observed in the Resource Graph")
		}
		graphResource := current[0]
		if graphResource.Visibility != contract.ResourceVisibilityActive ||
			graphResource.Kind != operation.TargetKind ||
			graphResource.NodeID == nil || *graphResource.NodeID != nodeID {
			return app.NewAuthError(app.AuthCodePreconditionFailed,
				"the approved target drifted from the frozen plan")
		}
		if _, tombstoneErr := repos.ResourceGraph().Tombstone(ctx, expected[0]); tombstoneErr == nil {
			return app.NewAuthError(app.AuthCodePreconditionFailed, "the approved target was tombstoned")
		} else if !errors.Is(tombstoneErr, persistence.ErrNotFound) {
			return tombstoneErr
		}

		existing, err := repos.Tasks().GetTaskStepConfirmation(ctx, input.TaskID, input.Attempt, input.StepID, input.SubOperation)
		if err == nil {
			if existing.AgentID != input.AgentID || existing.Operation != input.Operation ||
				existing.ParametersHash != input.ParametersHash ||
				existing.PlanFingerprint != input.PlanFingerprint ||
				existing.PlanBindingDigest != input.PlanBindingDigest ||
				!slices.Equal(existing.ResourceIDs, expected) {
				return app.NewAuthError(app.AuthCodeConflict,
					"the confirmation key was reused with different content")
			}
			if !now.Before(existing.ExpiresAt) {
				return app.NewAuthError(app.AuthCodePreconditionFailed, "the write confirmation expired")
			}
			result = app.TaskStepConfirmation{
				ConfirmationID: existing.ConfirmationID,
				BindingDigest:  existing.BindingDigest,
				ExpiresAt:      existing.ExpiresAt,
				AuditID:        existing.AuditID,
			}
			return nil
		} else if !errors.Is(err, persistence.ErrNotFound) {
			return err
		}

		expires := now.Add(WriteConfirmationTTL)
		if task.LeaseExpiresAt != nil && task.LeaseExpiresAt.Before(expires) {
			expires = *task.LeaseExpiresAt
		}
		if latest.LeaseExpiresAt.Before(expires) {
			expires = latest.LeaseExpiresAt
		}
		if ceiling := latest.ClaimedAt.Add(s.maxAttempt); ceiling.Before(expires) {
			expires = ceiling
		}
		if task.ExpiresAt != nil && task.ExpiresAt.Before(expires) {
			expires = *task.ExpiresAt
		}
		if !expires.After(now) {
			return persistence.ErrLeaseLost
		}
		bindingDigest, err := writeConfirmationBindingDigest(input, expected)
		if err != nil {
			return err
		}
		confirmationID, err := s.newID()
		if err != nil {
			return fmt.Errorf("generate write confirmation id: %w", err)
		}
		auditID, err := s.appendAuditEvent(ctx, repos, actor,
			domain.AuditActionTaskWriteConfirmed, contract.AuditOutcomeSuccess, task, nil, map[string]any{
				"step_id":         input.StepID,
				"sub_operation":   input.SubOperation,
				"operation":       input.Operation,
				"confirmation_id": confirmationID,
				"binding_digest":  bindingDigest,
				"expires_at":      formatTimestamp(expires),
				"resource_ids":    append([]domain.ResourceID(nil), expected...),
			})
		if err != nil {
			return err
		}
		if err := repos.Tasks().CreateTaskStepConfirmation(ctx, persistence.TaskStepConfirmation{
			TaskID:            input.TaskID,
			Attempt:           input.Attempt,
			StepID:            input.StepID,
			SubOperation:      input.SubOperation,
			AgentID:           input.AgentID,
			Operation:         input.Operation,
			ParametersHash:    input.ParametersHash,
			PlanFingerprint:   input.PlanFingerprint,
			PlanBindingDigest: input.PlanBindingDigest,
			ResourceIDs:       append([]domain.ResourceID(nil), expected...),
			ConfirmationID:    confirmationID,
			BindingDigest:     bindingDigest,
			AuditID:           auditID,
			IssuedAt:          now,
			ExpiresAt:         expires,
		}); err != nil {
			return err
		}
		result = app.TaskStepConfirmation{
			ConfirmationID: confirmationID,
			BindingDigest:  bindingDigest,
			ExpiresAt:      expires,
			AuditID:        auditID,
		}
		return nil
	})
	if err != nil {
		return app.TaskStepConfirmation{}, mapStoreError(err)
	}
	return result, nil
}

// validateConfirmationRequest validates the request shape and returns canonical resource ids.
func validateConfirmationRequest(input app.TaskStepConfirmationRequest) ([]domain.ResourceID, error) {
	switch {
	case input.TaskID == "":
		return nil, validationError("task_id", "a task id is required")
	case input.StepID == "" || len(input.StepID) > maxConfirmationStepIDLength:
		return nil, validationError("step_id", "a valid step id is required")
	case input.AgentID == "":
		return nil, validationError("agent_id", "an agent id is required")
	case input.Attempt < 1:
		return nil, validationError("attempt", "attempt must be at least 1")
	case input.Operation == "" || len(input.Operation) > maxConfirmationOperationLength:
		return nil, validationError("operation", "a valid operation name is required")
	case input.ParametersHash == "" || len(input.ParametersHash) > maxConfirmationDigestLength:
		return nil, validationError("parameters_hash", "a parameters hash is required")
	case input.PlanFingerprint == "" || len(input.PlanFingerprint) > maxConfirmationDigestLength:
		return nil, validationError("plan_fingerprint", "a plan fingerprint is required")
	case input.PlanBindingDigest == "" || len(input.PlanBindingDigest) > maxConfirmationDigestLength:
		return nil, validationError("plan_binding_digest", "a plan binding digest is required")
	case input.SubOperation < 0 || input.SubOperation > maxConfirmationSubOperation:
		return nil, validationError("sub_operation", "sub_operation is outside the declared range")
	case len(input.ResourceIDs) == 0 || len(input.ResourceIDs) > maxConfirmationResources:
		return nil, validationError("resource_ids", "between 1 and 10 resource ids are required")
	}
	resources := append([]domain.ResourceID(nil), input.ResourceIDs...)
	for _, id := range resources {
		if strings.TrimSpace(string(id)) == "" {
			return nil, validationError("resource_ids", "a resource id is required")
		}
	}
	slices.Sort(resources)
	for index := 1; index < len(resources); index++ {
		if resources[index] == resources[index-1] {
			return nil, validationError("resource_ids", "a resource id is listed twice")
		}
	}
	return resources, nil
}

// taskTargetResources extracts the single node target and ordered resource targets of a task.
func taskTargetResources(task domain.Task) (domain.NodeID, []domain.ResourceID, error) {
	var nodeID domain.NodeID
	resources := make([]domain.ResourceID, 0, len(task.Targets))
	for _, target := range task.Targets {
		switch target.Type {
		case contract.ScopeTypeNode:
			if nodeID != "" && nodeID != target.ID {
				return "", nil, errors.New("the task names more than one node")
			}
			nodeID = target.ID
		case contract.ScopeTypeResource:
			resources = append(resources, domain.ResourceID(target.ID))
		default:
			return "", nil, fmt.Errorf("unsupported target scope %q", target.Type)
		}
	}
	if nodeID == "" || len(resources) == 0 {
		return "", nil, errors.New("the task has no node and resource targets")
	}
	return nodeID, resources, nil
}

type writeConfirmationBinding struct {
	TaskID            string   `json:"task_id"`
	Attempt           int      `json:"attempt"`
	StepID            string   `json:"step_id"`
	SubOperation      int      `json:"sub_operation"`
	AgentID           string   `json:"agent_id"`
	Operation         string   `json:"operation"`
	ParametersHash    string   `json:"parameters_hash"`
	PlanFingerprint   string   `json:"plan_fingerprint"`
	PlanBindingDigest string   `json:"plan_binding_digest"`
	ResourceIDs       []string `json:"resource_ids"`
}

func writeConfirmationBindingDigest(input app.TaskStepConfirmationRequest, resources []domain.ResourceID) (string, error) {
	ids := make([]string, 0, len(resources))
	for _, id := range resources {
		ids = append(ids, string(id))
	}
	encoded, err := json.Marshal(writeConfirmationBinding{
		TaskID:            string(input.TaskID),
		Attempt:           input.Attempt,
		StepID:            input.StepID,
		SubOperation:      input.SubOperation,
		AgentID:           string(input.AgentID),
		Operation:         input.Operation,
		ParametersHash:    input.ParametersHash,
		PlanFingerprint:   input.PlanFingerprint,
		PlanBindingDigest: input.PlanBindingDigest,
		ResourceIDs:       ids,
	})
	if err != nil {
		return "", fmt.Errorf("canonicalize write confirmation binding: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
