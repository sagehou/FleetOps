package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Write confirmation enforcement (Issue #291).
//
// Every host write goes through a per-attempt gate attached to the executor context by the task
// loop. The gate persists the local intent, asks the Control Plane for a short-lived single-use
// permit, validates the permit binding and expiry, persists it, and only then returns it to the
// executor. A missing gate, a refused permit, an expired permit or a persistence failure stops
// before any privileged helper call.
var (
	// ErrWriteConfirmationRequired reports that an executor ran without the task loop's gate.
	ErrWriteConfirmationRequired = errors.New("a write confirmation gate is required")
	// ErrWriteConfirmationRefused reports that no usable permit was issued for this write.
	ErrWriteConfirmationRefused = errors.New("the write confirmation was refused")
	// ErrWriteConfirmationExpired reports that a permit was already expired when checked.
	ErrWriteConfirmationExpired = errors.New("the write confirmation has expired")
)

// WriteConfirmationRequest describes one fixed host write the executor is about to perform.
type WriteConfirmationRequest struct {
	StepID            string
	SubOperation      int64
	Operation         string
	ParametersHash    string
	PlanBindingDigest string
	ResourceIDs       []string
}

// WriteConfirmationGate requests one single-use write permit.
type WriteConfirmationGate interface {
	ConfirmWrite(ctx context.Context, request WriteConfirmationRequest) (adapters.WriteConfirmation, error)
}

type writeConfirmationContextKey struct{}

// WithWriteConfirmationGate attaches the task-loop gate to an execution context.
func WithWriteConfirmationGate(ctx context.Context, gate WriteConfirmationGate) context.Context {
	return context.WithValue(ctx, writeConfirmationContextKey{}, gate)
}

// RequestWriteConfirmation asks the attached gate for one write permit. Without a gate the call
// fails closed so an executor can never fall back to an unconfirmed host write.
func RequestWriteConfirmation(ctx context.Context, request WriteConfirmationRequest) (adapters.WriteConfirmation, error) {
	gate, ok := ctx.Value(writeConfirmationContextKey{}).(WriteConfirmationGate)
	if !ok || gate == nil {
		return adapters.WriteConfirmation{}, ErrWriteConfirmationRequired
	}
	return gate.ConfirmWrite(ctx, request)
}

type writeConfirmationSession struct {
	client        telemetry.TaskClient
	writes        state.TaskWriteStore
	agentID       string
	task          generated.Task
	attempt       int64
	now           func() time.Time
	logger        *slog.Logger
	onUnsafeLease func()
}

var _ WriteConfirmationGate = (*writeConfirmationSession)(nil)

// ConfirmWrite persists the write intent, requests and validates the Control Plane permit, and
// persists the permit before returning it to the executor.
func (s *writeConfirmationSession) ConfirmWrite(ctx context.Context, request WriteConfirmationRequest) (adapters.WriteConfirmation, error) {
	if s == nil || s.client == nil || s.writes == nil || s.task.ID == "" || s.attempt <= 0 {
		return adapters.WriteConfirmation{}, ErrWriteConfirmationRequired
	}
	if err := ctx.Err(); err != nil {
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: execution context is no longer active", ErrWriteConfirmationRefused)
	}
	operation := strings.TrimSpace(request.Operation)
	stepID := strings.TrimSpace(request.StepID)
	if operation == "" || stepID == "" || request.SubOperation < 0 {
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: invalid write identity", ErrWriteConfirmationRefused)
	}
	if operation != s.task.Type {
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: operation does not match the task", ErrWriteConfirmationRefused)
	}
	if s.task.PlanFingerprint == nil || strings.TrimSpace(*s.task.PlanFingerprint) == "" ||
		s.task.PlanBindingDigest == nil || strings.TrimSpace(*s.task.PlanBindingDigest) == "" {
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: task has no approved plan binding", ErrWriteConfirmationRefused)
	}
	if request.PlanBindingDigest != "" && request.PlanBindingDigest != *s.task.PlanBindingDigest {
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: plan binding digest does not match the task", ErrWriteConfirmationRefused)
	}
	stepFound := false
	for _, step := range s.task.Steps {
		if step.StepID != stepID {
			continue
		}
		stepFound = true
		if step.Operation != operation || step.ParametersHash == nil ||
			strings.TrimSpace(*step.ParametersHash) == "" || request.ParametersHash != *step.ParametersHash {
			return adapters.WriteConfirmation{}, fmt.Errorf("%w: step binding does not match the task", ErrWriteConfirmationRefused)
		}
		break
	}
	if !stepFound {
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: task has no such step", ErrWriteConfirmationRefused)
	}
	if len(request.ResourceIDs) == 0 || len(request.ResourceIDs) > 10 {
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: between 1 and 10 resource ids are required", ErrWriteConfirmationRefused)
	}
	taskResources := make(map[string]struct{}, len(s.task.Targets))
	for _, target := range s.task.Targets {
		if target.ScopeType == generated.ScopeTypeResource && target.ScopeID != nil {
			taskResources[*target.ScopeID] = struct{}{}
		}
	}
	resources := append([]string(nil), request.ResourceIDs...)
	slices.Sort(resources)
	for index, id := range resources {
		if id == "" || len(id) > 128 {
			return adapters.WriteConfirmation{}, fmt.Errorf("%w: invalid resource id", ErrWriteConfirmationRefused)
		}
		if index > 0 && resources[index-1] == id {
			return adapters.WriteConfirmation{}, fmt.Errorf("%w: duplicated resource id", ErrWriteConfirmationRefused)
		}
		if _, ok := taskResources[id]; !ok {
			return adapters.WriteConfirmation{}, fmt.Errorf("%w: resource is not part of the approved task", ErrWriteConfirmationRefused)
		}
	}
	now := s.now().UTC()
	writeRequest := state.TaskWriteRequest{
		TaskID:            string(s.task.ID),
		Attempt:           s.attempt,
		StepID:            stepID,
		SubOperation:      request.SubOperation,
		Operation:         operation,
		ParametersHash:    request.ParametersHash,
		PlanFingerprint:   *s.task.PlanFingerprint,
		PlanBindingDigest: *s.task.PlanBindingDigest,
		ResourceIDs:       resources,
		Now:               now,
	}
	if err := s.writes.BeginWrite(ctx, writeRequest); err != nil {
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: persist the local write request: %w", ErrWriteConfirmationRefused, err)
	}
	if err := ctx.Err(); err != nil {
		_ = s.writes.MarkRefused(context.Background(), writeRequest, "context_cancelled", s.now())
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: execution stopped before confirmation", ErrWriteConfirmationRefused)
	}
	confirmCtx, cancel := context.WithTimeout(ctx, telemetry.DefaultRequestTimeout)
	response, err := s.client.ConfirmTaskStep(confirmCtx, string(s.task.ID), stepID,
		generated.TaskStepConfirmationRequest{
			TaskID:            generated.TaskID(string(s.task.ID)),
			StepID:            stepID,
			AgentID:           generated.AgentIdentityID(s.agentID),
			Attempt:           s.attempt,
			Operation:         operation,
			ParametersHash:    request.ParametersHash,
			PlanFingerprint:   *s.task.PlanFingerprint,
			PlanBindingDigest: *s.task.PlanBindingDigest,
			SubOperation:      request.SubOperation,
			ResourceIds:       generatedResourceIDs(resources),
		})
	cancel()
	if err != nil {
		reason := "confirmation_refused"
		if errors.Is(err, telemetry.ErrTaskLeaseLost) {
			reason = "lease_lost"
			if s.onUnsafeLease != nil {
				s.onUnsafeLease()
			}
		}
		_ = s.writes.MarkRefused(context.Background(), writeRequest, reason, s.now())
		s.log("write confirmation refused", "task_id", string(s.task.ID), "step_id", stepID,
			"sub_operation", request.SubOperation, "operation", operation, "reason", reason)
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: %w", ErrWriteConfirmationRefused, err)
	}
	confirmedAt := s.now().UTC()
	if response.ConfirmationID == "" || response.BindingDigest == "" || response.AuditID == "" ||
		response.ExpiresAt.IsZero() {
		_ = s.writes.MarkRefused(context.Background(), writeRequest, "confirmation_incomplete", confirmedAt)
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: the permit is incomplete", ErrWriteConfirmationRefused)
	}
	expectedDigest, digestErr := domain.TaskStepConfirmationBindingDigest(domain.TaskStepConfirmationBinding{
		TaskID:            string(s.task.ID),
		Attempt:           s.attempt,
		StepID:            stepID,
		SubOperation:      request.SubOperation,
		AgentID:           s.agentID,
		Operation:         operation,
		ParametersHash:    request.ParametersHash,
		PlanFingerprint:   *s.task.PlanFingerprint,
		PlanBindingDigest: *s.task.PlanBindingDigest,
		ResourceIDs:       resources,
	})
	if digestErr != nil || response.BindingDigest != expectedDigest {
		_ = s.writes.MarkRefused(context.Background(), writeRequest, "binding_mismatch", confirmedAt)
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: the permit binding does not match this write", ErrWriteConfirmationRefused)
	}
	if !confirmedAt.Before(response.ExpiresAt) {
		_ = s.writes.MarkRefused(context.Background(), writeRequest, "confirmation_expired", confirmedAt)
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: the permit is already expired", ErrWriteConfirmationExpired)
	}
	confirmation := state.TaskWriteConfirmation{
		ConfirmationID: response.ConfirmationID,
		BindingDigest:  response.BindingDigest,
		ExpiresAt:      response.ExpiresAt.UTC(),
		AuditID:        string(response.AuditID),
	}
	if err := s.writes.MarkConfirmed(ctx, writeRequest, confirmation, confirmedAt); err != nil {
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: persist the write confirmation: %w", ErrWriteConfirmationRefused, err)
	}
	if !s.now().UTC().Before(response.ExpiresAt) {
		return adapters.WriteConfirmation{}, fmt.Errorf("%w: the permit expired while it was being persisted", ErrWriteConfirmationExpired)
	}
	s.log("write confirmation recorded", "task_id", string(s.task.ID), "step_id", stepID,
		"sub_operation", request.SubOperation, "operation", operation,
		"confirmation_id", response.ConfirmationID, "audit_id", response.AuditID)
	return adapters.WriteConfirmation{
		ConfirmationID: response.ConfirmationID,
		BindingDigest:  response.BindingDigest,
		ExpiresAt:      response.ExpiresAt.UTC(),
		AuditID:        string(response.AuditID),
		Attempt:        s.attempt,
		SubOperation:   request.SubOperation,
		ResourceIDs:    resources,
	}, nil
}

func (s *writeConfirmationSession) log(message string, args ...any) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info(message, args...)
}

func generatedResourceIDs(values []string) []generated.ResourceID {
	out := make([]generated.ResourceID, 0, len(values))
	for _, value := range values {
		out = append(out, generated.ResourceID(value))
	}
	return out
}
