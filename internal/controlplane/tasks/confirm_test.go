package tasks_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// seedConfirmableRunningTask builds a plan whose single step has exactly one resource target,
// submits it, claims it and records the running checkpoint that must precede confirmation.
func seedConfirmableRunningTask(t *testing.T, h *harness, planID, taskType, stepID, operation, resourceID string) app.TaskStepConfirmationRequest {
	t.Helper()
	return seedConfirmableRunningTaskWith(t, h, operator(), planID, taskType, stepID, operation, resourceID)
}

func seedConfirmableRunningTaskWith(t *testing.T, h *harness, submitter app.Actor,
	planID, taskType, stepID, operation, resourceID string) app.TaskStepConfirmationRequest {
	t.Helper()
	targets := fmt.Sprintf(`[{"scope_type":"node","scope_id":%q},{"scope_type":"resource","scope_id":%q}]`,
		testNodeID, resourceID)
	steps := fmt.Sprintf(`[{"step_id":%q,"operation":%q,"depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`,
		stepID, operation)
	h.insertPlanWithOperation(t, planID, "approved", taskType, targets, steps)
	submitted, err := h.engine.SubmitTask(t.Context(), submitter, planID,
		h.planFingerprint(t, planID), "submit-"+planID)
	if err != nil {
		t.Fatalf("submit confirmation task: %v", err)
	}
	task := submitted.Value
	actor := resolvedAgentActor(t, h)
	claim, err := h.engine.ClaimTask(t.Context(), actor, systemdClaim())
	if err != nil || claim.Task == nil || claim.Task.ID != task.ID {
		t.Fatalf("claim confirmation task: %v (claim=%+v)", err, claim)
	}
	if _, err := h.engine.ReportTaskProgress(t.Context(), actor, app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: claim.Attempt, Progress: 10,
	}); err != nil {
		t.Fatalf("start confirmation task: %v", err)
	}
	return app.TaskStepConfirmationRequest{
		TaskID:            task.ID,
		StepID:            stepID,
		AgentID:           testAgentID,
		Attempt:           claim.Attempt,
		Operation:         operation,
		ParametersHash:    "sha256:params",
		PlanFingerprint:   claim.Task.PlanFingerprint,
		PlanBindingDigest: claim.Task.PlanBindingDigest,
		SubOperation:      0,
		ResourceIDs:       []domain.ResourceID{resourceID},
	}
}

func requireTaskAuthCode(t *testing.T, err error, code string) {
	t.Helper()
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != code {
		t.Fatalf("error = %v, want auth code %s", err, code)
	}
}

func writeConfirmationEvents(t *testing.T, events []domain.AuditEvent) []domain.AuditEvent {
	t.Helper()
	matched := make([]domain.AuditEvent, 0, 1)
	for _, event := range events {
		if event.Action == domain.AuditActionTaskWriteConfirmed {
			matched = append(matched, event)
		}
	}
	return matched
}

func requireNoConfirmationRow(t *testing.T, h *harness, request app.TaskStepConfirmationRequest) {
	t.Helper()
	_, err := h.store.Tasks().GetTaskStepConfirmation(t.Context(), request.TaskID,
		request.Attempt, request.StepID, request.SubOperation)
	if !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("unexpected write confirmation row: %v", err)
	}
}

func TestWriteConfirmationIssuesReplaysAndSurvivesRestart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	request := seedConfirmableRunningTask(t, h, testPlanID,
		domain.OperationSystemdRestart, "restart", domain.OperationSystemdRestart, testSystemdResource)
	actor := resolvedAgentActor(t, h)

	first, err := h.engine.ConfirmTaskStep(ctx, actor, request)
	if err != nil {
		t.Fatalf("issue write confirmation: %v", err)
	}
	if first.ConfirmationID == "" || first.AuditID == "" || !strings.HasPrefix(first.BindingDigest, "sha256:") ||
		len(first.BindingDigest) != len("sha256:")+64 {
		t.Fatalf("confirmation = %+v, want ids and a sha256 binding digest", first)
	}
	if want := testNow.Add(tasks.WriteConfirmationTTL); !first.ExpiresAt.Equal(want) {
		t.Fatalf("expires_at = %s, want %s", first.ExpiresAt, want)
	}
	replay, err := h.engine.ConfirmTaskStep(ctx, actor, request)
	if err != nil || replay != first {
		t.Fatalf("replay = %+v, %v; want %+v", replay, err, first)
	}
	events := writeConfirmationEvents(t, h.auditEvents(t, request.TaskID))
	if len(events) != 1 {
		t.Fatalf("write confirmation audit events = %d, want 1", len(events))
	}
	event := events[0]
	if event.Outcome != contract.AuditOutcomeSuccess || event.TaskID == nil || *event.TaskID != request.TaskID ||
		event.Actor.Principal.ID != testAgentID {
		t.Fatalf("confirmation audit attribution = %+v", event)
	}
	for key, want := range map[string]string{
		"step_id": "restart", "operation": domain.OperationSystemdRestart,
		"confirmation_id": first.ConfirmationID, "binding_digest": first.BindingDigest,
	} {
		if got, _ := event.Detail[key].(string); got != want {
			t.Fatalf("audit detail %s = %q, want %q", key, got, want)
		}
	}

	reopened := reopenClaimReplayHarness(t, h)
	reopenedActor := resolvedAgentActor(t, reopened)
	afterRestart, err := reopened.engine.ConfirmTaskStep(ctx, reopenedActor, request)
	if err != nil || afterRestart != first {
		t.Fatalf("confirmation after restart = %+v, %v; want %+v", afterRestart, err, first)
	}
	if got := len(writeConfirmationEvents(t, reopened.auditEvents(t, request.TaskID))); got != 1 {
		t.Fatalf("confirmation audit events after restart = %d, want 1", got)
	}
}

func TestWriteConfirmationRefusesKeyReuseWithDifferentContent(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	request := seedConfirmableRunningTask(t, h, testPlanID,
		domain.OperationSystemdRestart, "restart", domain.OperationSystemdRestart, testSystemdResource)
	now := h.clock.Now()
	if err := h.store.Tasks().CreateTaskStepConfirmation(ctx, persistence.TaskStepConfirmation{
		TaskID: request.TaskID, Attempt: request.Attempt, StepID: request.StepID, SubOperation: 0,
		AgentID: testAgentID, Operation: "systemd.unit.stop", ParametersHash: request.ParametersHash,
		PlanFingerprint: request.PlanFingerprint, PlanBindingDigest: request.PlanBindingDigest,
		ResourceIDs: []domain.ResourceID{testSystemdResource}, ConfirmationID: "existing-id",
		BindingDigest: "sha256:existing", AuditID: "existing-audit", IssuedAt: now,
		ExpiresAt: now.Add(tasks.WriteConfirmationTTL),
	}); err != nil {
		t.Fatalf("seed existing confirmation: %v", err)
	}
	_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
	requireTaskAuthCode(t, err, app.AuthCodeConflict)
}

func TestWriteConfirmationRefusesUnprovableEffectSet(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	if domain.OperationHasSingleResourceEffect(domain.OperationComposeRestart) ||
		domain.OperationHasSingleResourceEffect(domain.OperationSystemdDaemonReload) ||
		domain.OperationHasSingleResourceEffect(domain.OperationSystemdDropinApply) ||
		!domain.OperationHasSingleResourceEffect(domain.OperationSystemdRestart) ||
		!domain.OperationHasSingleResourceEffect(domain.OperationDockerRestart) {
		t.Fatal("single-resource effect classification is wrong")
	}
	h := newHarness(t)
	ensureTestOperationPermission(t, h, domain.OperationSystemdDaemonReload)
	setAgentHostWritePermissions(t, h, domain.PermissionSystemdUnitWrite, domain.PermissionSystemdDaemonReload)
	submitter := operator()
	submitter.Permissions = append(submitter.Permissions, domain.PermissionSystemdDaemonReload)
	request := seedConfirmableRunningTaskWith(t, h, submitter, testPlanID,
		domain.OperationSystemdDaemonReload, "reload", domain.OperationSystemdDaemonReload, testSystemdResource)
	_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
	requireTaskAuthCode(t, err, app.AuthCodePreconditionFailed)
	requireNoConfirmationRow(t, h, request)
}

func TestWriteConfirmationRefusesExpiredLeaseRevokedAndCancelling(t *testing.T) {
	t.Parallel()
	t.Run("expired confirmation", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		request := seedConfirmableRunningTask(t, h, testPlanID,
			domain.OperationSystemdRestart, "restart", domain.OperationSystemdRestart, testSystemdResource)
		actor := resolvedAgentActor(t, h)
		if _, err := h.engine.ConfirmTaskStep(ctx, actor, request); err != nil {
			t.Fatalf("issue confirmation: %v", err)
		}
		h.clock.Advance(tasks.WriteConfirmationTTL)
		_, err := h.engine.ConfirmTaskStep(ctx, actor, request)
		requireTaskAuthCode(t, err, app.AuthCodePreconditionFailed)
		if got := len(writeConfirmationEvents(t, h.auditEvents(t, request.TaskID))); got != 1 {
			t.Fatalf("expired replay wrote another confirmation audit: %d", got)
		}
	})
	t.Run("lease expired", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		request := seedConfirmableRunningTask(t, h, testPlanID,
			domain.OperationSystemdRestart, "restart", domain.OperationSystemdRestart, testSystemdResource)
		h.clock.Advance(tasks.DefaultLease + time.Second)
		_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
		requireTaskAuthCode(t, err, app.AuthCodeStateTransitionRejected)
		requireNoConfirmationRow(t, h, request)
	})
	t.Run("grant revoked after authentication", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		request := seedConfirmableRunningTask(t, h, testPlanID,
			domain.OperationSystemdRestart, "restart", domain.OperationSystemdRestart, testSystemdResource)
		actor := resolvedAgentActor(t, h)
		setAgentHostWritePermissions(t, h)
		_, err := h.engine.ConfirmTaskStep(ctx, actor, request)
		requireTaskAuthCode(t, err, app.AuthCodePermissionDenied)
		requireNoConfirmationRow(t, h, request)
		if got := len(writeConfirmationEvents(t, h.auditEvents(t, request.TaskID))); got != 0 {
			t.Fatalf("revoked confirmation wrote %d success audits", got)
		}
	})
	t.Run("cancellation requested", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		request := seedConfirmableRunningTask(t, h, testPlanID,
			domain.OperationSystemdRestart, "restart", domain.OperationSystemdRestart, testSystemdResource)
		if _, err := h.engine.CancelTask(ctx, operator(), request.TaskID,
			app.CancellationReason{Code: "operator_request"}); err != nil {
			t.Fatalf("cancel task: %v", err)
		}
		_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
		requireTaskAuthCode(t, err, app.AuthCodeStateTransitionRejected)
		requireNoConfirmationRow(t, h, request)
	})
	t.Run("wrong agent", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		request := seedConfirmableRunningTask(t, h, testPlanID,
			domain.OperationSystemdRestart, "restart", domain.OperationSystemdRestart, testSystemdResource)
		_, err := h.engine.ConfirmTaskStep(ctx, agentActor(testOtherAgent), request)
		requireTaskAuthCode(t, err, app.AuthCodePermissionDenied)
		requireNoConfirmationRow(t, h, request)
	})
}

func TestWriteConfirmationRefusesTargetMismatchAndGraphDrift(t *testing.T) {
	t.Parallel()
	t.Run("unapproved resource set", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		request := seedConfirmableRunningTask(t, h, testPlanID,
			domain.OperationSystemdRestart, "restart", domain.OperationSystemdRestart, testSystemdResource)
		request.ResourceIDs = []domain.ResourceID{"another-resource"}
		_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
		requireTaskAuthCode(t, err, app.AuthCodePermissionDenied)
		requireNoConfirmationRow(t, h, request)
	})
	t.Run("duplicate or self-extended sub operation", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		request := seedConfirmableRunningTask(t, h, testPlanID,
			domain.OperationSystemdRestart, "restart", domain.OperationSystemdRestart, testSystemdResource)
		actor := resolvedAgentActor(t, h)
		duplicate := request
		duplicate.ResourceIDs = []domain.ResourceID{testSystemdResource, testSystemdResource}
		_, err := h.engine.ConfirmTaskStep(ctx, actor, duplicate)
		requireTaskAuthCode(t, err, app.AuthCodeValidationFailed)
		extended := request
		extended.SubOperation = 1
		_, err = h.engine.ConfirmTaskStep(ctx, actor, extended)
		requireTaskAuthCode(t, err, app.AuthCodeValidationFailed)
		requireNoConfirmationRow(t, h, request)
	})
	for _, drift := range []struct {
		name     string
		update   string
		args     []any
		wantCode string
	}{
		{name: "visibility stale", update: `UPDATE resources SET visibility = 'stale' WHERE id = ?`,
			args: []any{testSystemdResource}, wantCode: app.AuthCodePreconditionFailed},
		{name: "other node", update: `UPDATE resources SET node_id = ? WHERE id = ?`,
			args: []any{testOtherNodeID, testSystemdResource}, wantCode: app.AuthCodePermissionDenied},
	} {
		t.Run(drift.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			h := newHarness(t)
			request := seedConfirmableRunningTask(t, h, testPlanID,
				domain.OperationSystemdRestart, "restart", domain.OperationSystemdRestart, testSystemdResource)
			if _, err := h.store.Database().Writer().ExecContext(ctx, drift.update, drift.args...); err != nil {
				t.Fatalf("apply drift: %v", err)
			}
			_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
			requireTaskAuthCode(t, err, drift.wantCode)
			requireNoConfirmationRow(t, h, request)
		})
	}
}

// Guard the persisted JSON shape of the resource set the database stores for one permit.
func TestWriteConfirmationPersistsCanonicalResourceSet(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	request := seedConfirmableRunningTask(t, h, testPlanID,
		domain.OperationSystemdRestart, "restart", domain.OperationSystemdRestart, testSystemdResource)
	if _, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request); err != nil {
		t.Fatalf("issue confirmation: %v", err)
	}
	row, err := h.store.Tasks().GetTaskStepConfirmation(ctx, request.TaskID, request.Attempt, request.StepID, 0)
	if err != nil {
		t.Fatalf("read confirmation: %v", err)
	}
	encoded, err := json.Marshal(row.ResourceIDs)
	if err != nil || string(encoded) != `["`+testSystemdResource+`"]` || row.IssuedAt.IsZero() || !row.ExpiresAt.After(row.IssuedAt) {
		t.Fatalf("stored confirmation = %+v (resources=%s, err=%v)", row, encoded, err)
	}
}
