package tasks_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/resourcegraph"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// seedConfirmableRunningTask builds a plan whose single step has exactly one resource target,
// submits it, claims it and records the running checkpoint that must precede confirmation.
func seedConfirmableRunningTask(t *testing.T, h *harness) app.TaskStepConfirmationRequest {
	t.Helper()
	return seedConfirmableRunningTaskWith(t, h, operator(),
		domain.OperationSystemdRestart, "restart", domain.OperationSystemdRestart, testSystemdResource)
}

func seedConfirmableRunningTaskWith(t *testing.T, h *harness, submitter app.Actor,
	taskType, stepID, operation, resourceID string) app.TaskStepConfirmationRequest {
	t.Helper()
	planID := testPlanID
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
	request := seedConfirmableRunningTask(t, h)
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
	request := seedConfirmableRunningTask(t, h)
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
	request := seedConfirmableRunningTaskWith(t, h, submitter,
		domain.OperationSystemdDaemonReload, "reload", domain.OperationSystemdDaemonReload, testSystemdResource)
	_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
	requireTaskAuthCode(t, err, app.AuthCodePreconditionFailed)
	requireNoConfirmationRow(t, h, request)
}

func TestWriteConfirmationRefusesExpiredLeaseRevokedAndCancelling(t *testing.T) {
	t.Parallel()
	t.Run("claimed task must be running", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		targets := fmt.Sprintf(`[{"scope_type":"node","scope_id":%q},{"scope_type":"resource","scope_id":%q}]`,
			testNodeID, testSystemdResource)
		steps := `[{"step_id":"restart","operation":"systemd.unit.restart","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
		h.insertPlanWithOperation(t, testPlanID, "approved", domain.OperationSystemdRestart, targets, steps)
		task := h.submit(t, testPlanID)
		claim, err := h.engine.ClaimTask(ctx, resolvedAgentActor(t, h), systemdClaim())
		if err != nil || claim.Task == nil {
			t.Fatalf("claim task: %v", err)
		}
		request := app.TaskStepConfirmationRequest{
			TaskID: task.ID, StepID: "restart", AgentID: testAgentID, Attempt: claim.Attempt,
			Operation: domain.OperationSystemdRestart, ParametersHash: "sha256:params",
			PlanFingerprint: claim.Task.PlanFingerprint, PlanBindingDigest: claim.Task.PlanBindingDigest,
			SubOperation: 0, ResourceIDs: []domain.ResourceID{testSystemdResource},
		}
		_, err = h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
		requireTaskAuthCode(t, err, app.AuthCodeStateTransitionRejected)
		requireNoConfirmationRow(t, h, request)
	})
	t.Run("attempt mismatch", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		request := seedConfirmableRunningTask(t, h)
		request.Attempt = 2
		_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
		requireTaskAuthCode(t, err, app.AuthCodeStateTransitionRejected)
		requireNoConfirmationRow(t, h, request)
	})
	t.Run("expired confirmation", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		request := seedConfirmableRunningTask(t, h)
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
		request := seedConfirmableRunningTask(t, h)
		h.clock.Advance(tasks.DefaultLease + time.Second)
		_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
		requireTaskAuthCode(t, err, app.AuthCodeStateTransitionRejected)
		requireNoConfirmationRow(t, h, request)
	})
	t.Run("grant revoked after authentication", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		request := seedConfirmableRunningTask(t, h)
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
		request := seedConfirmableRunningTask(t, h)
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
		request := seedConfirmableRunningTask(t, h)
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
		request := seedConfirmableRunningTask(t, h)
		request.ResourceIDs = []domain.ResourceID{"another-resource"}
		_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
		requireTaskAuthCode(t, err, app.AuthCodePermissionDenied)
		requireNoConfirmationRow(t, h, request)
	})
	t.Run("duplicate or self-extended sub operation", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		request := seedConfirmableRunningTask(t, h)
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
			request := seedConfirmableRunningTask(t, h)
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
	request := seedConfirmableRunningTask(t, h)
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

const testSecondSystemdResource = "task-fixture-systemd-second-unit"

func seedSecondSystemdResource(t *testing.T, h *harness) {
	t.Helper()
	observed := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	if _, err := h.store.Database().Writer().ExecContext(t.Context(), `INSERT INTO resources
		(id, kind, node_id, display_name, visibility, provenance_source,
		 provenance_observed_at, updated_at)
		VALUES (?, 'systemd_unit', ?, 'second.service', 'active', 'agent_discovery', ?, ?)`,
		testSecondSystemdResource, testNodeID, observed, observed); err != nil {
		t.Fatalf("seed second systemd resource: %v", err)
	}
}

func TestWriteConfirmationMapsMultiStepTargetsInPlanOrder(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	seedSecondSystemdResource(t, h)
	targets := fmt.Sprintf(`[{"scope_type":"node","scope_id":%q},{"scope_type":"resource","scope_id":%q},{"scope_type":"resource","scope_id":%q}]`,
		testNodeID, testSystemdResource, testSecondSystemdResource)
	steps := `[{"step_id":"z-first","operation":"systemd.unit.restart","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:first","parameters":["resource_id"]},` +
		`{"step_id":"a-second","operation":"systemd.unit.restart","depends_on":["z-first"],"failure_policy":"stop_dependents","parameters_hash":"sha256:second","parameters":["resource_id"]}]`
	h.insertPlanWithOperation(t, testPlanID, "approved", domain.OperationSystemdRestart, targets, steps)
	task := h.submit(t, testPlanID)
	actor := resolvedAgentActor(t, h)
	claim, err := h.engine.ClaimTask(ctx, actor, systemdClaim())
	if err != nil || claim.Task == nil || claim.Task.ID != task.ID {
		t.Fatalf("claim multi-step task: %v (claim=%+v)", err, claim)
	}
	if _, err := h.engine.ReportTaskProgress(ctx, actor, app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: claim.Attempt, Progress: 10,
	}); err != nil {
		t.Fatalf("start multi-step task: %v", err)
	}
	base := app.TaskStepConfirmationRequest{
		TaskID: task.ID, StepID: "a-second", AgentID: testAgentID, Attempt: claim.Attempt,
		Operation: domain.OperationSystemdRestart, ParametersHash: "sha256:second",
		PlanFingerprint: claim.Task.PlanFingerprint, PlanBindingDigest: claim.Task.PlanBindingDigest,
		SubOperation: 0, ResourceIDs: []domain.ResourceID{testSecondSystemdResource},
	}
	// a-second is declared second, so its authoritative target is the second resource even
	// though storage returns task steps ordered by identifier.
	wrong := base
	wrong.ResourceIDs = []domain.ResourceID{testSystemdResource}
	if _, err := h.engine.ConfirmTaskStep(ctx, actor, wrong); true {
		requireTaskAuthCode(t, err, app.AuthCodePermissionDenied)
	}
	confirmation, err := h.engine.ConfirmTaskStep(ctx, actor, base)
	if err != nil {
		t.Fatalf("confirm second declared step: %v", err)
	}
	row, err := h.store.Tasks().GetTaskStepConfirmation(ctx, base.TaskID, base.Attempt, base.StepID, 0)
	if err != nil || len(row.ResourceIDs) != 1 || row.ResourceIDs[0] != testSecondSystemdResource ||
		row.BindingDigest != confirmation.BindingDigest {
		t.Fatalf("stored multi-step confirmation = %+v, err=%v", row, err)
	}
}

type confirmImpactStub struct {
	snapshot domain.ImpactSnapshot
	err      error
	calls    int
}

func (s *confirmImpactStub) AnalyzeImpact(context.Context, app.Actor, app.ImpactRequest) (app.ImpactAnalysis, error) {
	return app.ImpactAnalysis{Snapshot: s.snapshot}, s.err
}

func (s *confirmImpactStub) VerifyImpactComplete(_ context.Context, actor app.Actor, _ app.ImpactRequest) (domain.ImpactSnapshot, error) {
	return s.verify(actor)
}

func (s *confirmImpactStub) VerifyImpactCompleteForTask(_ context.Context, actor app.Actor, _ app.ImpactRequest) (domain.ImpactSnapshot, error) {
	return s.verify(actor)
}

func (s *confirmImpactStub) verify(actor app.Actor) (domain.ImpactSnapshot, error) {
	s.calls++
	if actor.Principal.Kind != domain.PrincipalKindUser {
		return domain.ImpactSnapshot{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot read the resource graph")
	}
	if s.err != nil {
		return domain.ImpactSnapshot{}, s.err
	}
	return s.snapshot, nil
}

type confirmPlanTargetJSON struct {
	Type domain.ScopeType `json:"scope_type"`
	ID   string           `json:"scope_id"`
}

type confirmPlanStepJSON struct {
	StepID         string                       `json:"step_id"`
	Operation      string                       `json:"operation"`
	DependsOn      []string                     `json:"depends_on"`
	FailurePolicy  domain.TaskStepFailurePolicy `json:"failure_policy"`
	ParametersHash string                       `json:"parameters_hash"`
	Reversible     bool                         `json:"reversible"`
	Parameters     []string                     `json:"parameters"`
}

type confirmPlanImpactJSON struct {
	CapturedAt         string `json:"captured_at,omitempty"`
	DirectlyChanged    []any  `json:"directly_changed"`
	IndirectlyAffected []any  `json:"indirectly_affected"`
	DepthLimitReached  bool   `json:"depth_limit_reached"`
	Blocked            []any  `json:"blocked_relationships"`
}

func insertConfirmationImpactPlan(t *testing.T, h *harness,
	impact domain.ImpactSnapshot, provenance domain.PlanImpactProvenance) {
	planID := testPlanID
	t.Helper()
	targets := []domain.ResourceScope{
		{Type: contract.ScopeTypeNode, ID: testNodeID},
		{Type: contract.ScopeTypeResource, ID: testSystemdResource},
	}
	steps := []domain.PlanStep{{
		StepID: "restart", Operation: domain.OperationSystemdRestart,
		DependsOn: []string{}, FailurePolicy: contract.TaskStepFailurePolicyStopDependents,
		ParametersHash: "sha256:params", ParameterNames: []string{domain.OperationParameterResourceID},
	}}
	plan := &domain.Plan{TaskType: domain.OperationSystemdRestart, Risk: contract.RiskLevelHigh,
		Targets: targets, Steps: steps, Impact: impact}
	plan.TargetKey = domain.PlanTargetsDigest(targets)
	fingerprint, err := domain.PlanFingerprint(plan)
	if err != nil {
		t.Fatalf("fingerprint impact plan: %v", err)
	}
	rawTargets := make([]confirmPlanTargetJSON, 0, len(targets))
	for _, target := range targets {
		rawTargets = append(rawTargets, confirmPlanTargetJSON{Type: target.Type, ID: target.ID})
	}
	rawSteps := make([]confirmPlanStepJSON, 0, len(steps))
	for _, step := range steps {
		rawSteps = append(rawSteps, confirmPlanStepJSON{
			StepID: step.StepID, Operation: step.Operation, DependsOn: step.DependsOn,
			FailurePolicy: step.FailurePolicy, ParametersHash: step.ParametersHash,
			Reversible: step.Reversible, Parameters: step.ParameterNames,
		})
	}
	impactDoc := confirmPlanImpactJSON{
		DirectlyChanged: []any{}, IndirectlyAffected: []any{}, Blocked: []any{},
		DepthLimitReached: impact.DepthLimitReached,
	}
	if !impact.CapturedAt.IsZero() {
		impactDoc.CapturedAt = testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	}
	for _, item := range impact.DirectlyChanged {
		impactDoc.DirectlyChanged = append(impactDoc.DirectlyChanged, map[string]any{
			"resource_id": item.ResourceID, "kind": string(item.Kind),
			"confidence": string(item.Confidence), "path": item.Path,
		})
	}
	for _, item := range impact.IndirectlyAffected {
		impactDoc.IndirectlyAffected = append(impactDoc.IndirectlyAffected, map[string]any{
			"resource_id": item.ResourceID, "kind": string(item.Kind),
			"confidence": string(item.Confidence), "path": item.Path,
		})
	}
	provenanceDoc := map[string]any{
		"source": string(provenance.Source), "depth": provenance.Depth,
		"types": provenance.Types, "graph_version": provenance.GraphVersion,
	}
	if len(provenance.Seeds) > 0 {
		provenanceDoc["seeds"] = provenance.Seeds
	}
	marshal := func(value any) string {
		encoded, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			t.Fatalf("marshal fixture: %v", marshalErr)
		}
		return string(encoded)
	}
	instant := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	expires := testNow.Add(2 * time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	if _, err := h.store.Database().Writer().ExecContext(t.Context(), `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 dry_run_only, created_by_kind, created_by_id, created_at, expires_at, target_key,
		 impact_provenance)
		VALUES (?, ?, 'high', 'approved', ?, ?, ?, ?, 0, 0, 'user', ?, ?, ?, ?, ?)`,
		planID, domain.OperationSystemdRestart, fingerprint, marshal(rawTargets), marshal(rawSteps),
		marshal(impactDoc), testUserID, instant, expires, plan.TargetKey, marshal(provenanceDoc)); err != nil {
		t.Fatalf("insert impact plan: %v", err)
	}
}

func TestWriteConfirmationRejectsUnverifiableImpact(t *testing.T) {
	t.Parallel()
	emptyImpact := domain.ImpactSnapshot{}
	emptyDigest := domain.ImpactSnapshotDigest(emptyImpact)
	run := func(t *testing.T, h *harness) app.TaskStepConfirmationRequest {
		t.Helper()
		planID := testPlanID
		task := h.submit(t, planID)
		actor := resolvedAgentActor(t, h)
		claim, err := h.engine.ClaimTask(t.Context(), actor, systemdClaim())
		if err != nil || claim.Task == nil || claim.Task.ID != task.ID {
			t.Fatalf("claim impact task: %v", err)
		}
		if _, err := h.engine.ReportTaskProgress(t.Context(), actor, app.TaskProgress{
			TaskID: task.ID, AgentID: testAgentID, Attempt: claim.Attempt, Progress: 10,
		}); err != nil {
			t.Fatalf("start impact task: %v", err)
		}
		return app.TaskStepConfirmationRequest{
			TaskID: task.ID, StepID: "restart", AgentID: testAgentID, Attempt: claim.Attempt,
			Operation: domain.OperationSystemdRestart, ParametersHash: "sha256:params",
			PlanFingerprint: claim.Task.PlanFingerprint, PlanBindingDigest: claim.Task.PlanBindingDigest,
			SubOperation: 0, ResourceIDs: []domain.ResourceID{testSystemdResource},
		}
	}

	t.Run("indirect frozen impact", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		seedSecondSystemdResource(t, h)
		setAgentHostWritePermissions(t, h, domain.PermissionSystemdUnitWrite,
			domain.PermissionResourcesRead, domain.PermissionGraphRead)
		impact := domain.ImpactSnapshot{
			IndirectlyAffected: []domain.ImpactedResource{{
				ResourceID: testSecondSystemdResource, Kind: contract.ResourceKindSystemdUnit,
				Confidence: contract.ImpactConfidenceActive,
				Path:       []domain.ResourceID{testSystemdResource, testSecondSystemdResource},
			}},
		}
		insertConfirmationImpactPlan(t, h, impact, domain.PlanImpactProvenance{
			Source: domain.PlanImpactSourceEmpty, GraphVersion: domain.ImpactSnapshotDigest(impact),
		})
		request := run(t, h)
		_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
		requireTaskAuthCode(t, err, app.AuthCodePreconditionFailed)
		requireNoConfirmationRow(t, h, request)
	})

	t.Run("direct change outside targets", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		seedSecondSystemdResource(t, h)
		impact := domain.ImpactSnapshot{
			DirectlyChanged: []domain.ImpactedResource{{
				ResourceID: testSecondSystemdResource, Kind: contract.ResourceKindSystemdUnit,
				Confidence: contract.ImpactConfidenceActive, Path: []domain.ResourceID{testSecondSystemdResource},
			}},
		}
		insertConfirmationImpactPlan(t, h, impact, domain.PlanImpactProvenance{
			Source: domain.PlanImpactSourceEmpty, GraphVersion: domain.ImpactSnapshotDigest(impact),
		})
		request := run(t, h)
		_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
		requireTaskAuthCode(t, err, app.AuthCodePreconditionFailed)
	})

	t.Run("caller provenance cannot be verified", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		h := newHarness(t)
		insertConfirmationImpactPlan(t, h, emptyImpact, domain.PlanImpactProvenance{
			Source: domain.PlanImpactSourceCaller, GraphVersion: emptyDigest,
		})
		request := run(t, h)
		_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
		requireTaskAuthCode(t, err, app.AuthCodePreconditionFailed)
	})

	t.Run("graph snapshot drift", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		stub := &confirmImpactStub{snapshot: emptyImpact}
		h := newHarnessWith(t, func(cfg *tasks.Config) { cfg.Impact = stub })
		insertConfirmationImpactPlan(t, h, emptyImpact, domain.PlanImpactProvenance{
			Source: domain.PlanImpactSourceGraph, Seeds: []domain.ResourceID{testSystemdResource},
			Depth: 1, GraphVersion: emptyDigest,
		})
		request := run(t, h)
		if stub.calls == 0 {
			t.Fatal("submission did not verify the graph impact")
		}
		callsBefore := stub.calls
		stub.snapshot = domain.ImpactSnapshot{
			IndirectlyAffected: []domain.ImpactedResource{{
				ResourceID: testSystemdResource, Kind: contract.ResourceKindSystemdUnit,
				Confidence: contract.ImpactConfidenceActive, Path: []domain.ResourceID{testSystemdResource},
			}},
		}
		_, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request)
		requireTaskAuthCode(t, err, app.AuthCodePreconditionFailed)
		if stub.calls <= callsBefore {
			t.Fatal("confirmation did not re-verify the graph impact")
		}
		requireNoConfirmationRow(t, h, request)
	})

	t.Run("graph source verifies matching snapshot", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		stub := &confirmImpactStub{snapshot: emptyImpact}
		h := newHarnessWith(t, func(cfg *tasks.Config) { cfg.Impact = stub })
		insertConfirmationImpactPlan(t, h, emptyImpact, domain.PlanImpactProvenance{
			Source: domain.PlanImpactSourceGraph, Seeds: []domain.ResourceID{testSystemdResource},
			Depth: 1, GraphVersion: emptyDigest,
		})
		request := run(t, h)
		if _, err := h.engine.ConfirmTaskStep(ctx, resolvedAgentActor(t, h), request); err != nil {
			t.Fatalf("confirm with matching graph impact: %v", err)
		}
	})
}

type countingDenials struct {
	mu    sync.Mutex
	count int
}

func (d *countingDenials) RecordDenial(context.Context, app.Actor, []domain.ResourceScope, string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.count++
	return nil
}

func (d *countingDenials) Count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.count
}

// wireRealConfirmationImpact swaps the harness engine onto the real Resource Graph service so the
// graph-source path exercises the production human-only and visibility rules.
func wireRealConfirmationImpact(t *testing.T, h *harness) (*resourcegraph.Service, *countingDenials) {
	t.Helper()
	denials := &countingDenials{}
	graph, err := resourcegraph.New(resourcegraph.Config{
		Store: h.store, Clock: h.clock, Denials: denials,
	})
	if err != nil {
		t.Fatalf("build resource graph service: %v", err)
	}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: h.store, Clock: h.clock})
	if err != nil {
		t.Fatalf("build audit service for impact harness: %v", err)
	}
	engine, err := tasks.New(tasks.Config{
		Store: h.store, AuditTx: auditService, Tx: h.store, ReadTx: h.store,
		Clock: h.clock, Events: h.events, Impact: graph,
	})
	if err != nil {
		t.Fatalf("build task engine with resource graph: %v", err)
	}
	h.engine = engine
	return graph, denials
}

func TestWriteConfirmationVerifiesGraphImpactWithRealService(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	graph, denials := wireRealConfirmationImpact(t, h)
	analysis, err := graph.AnalyzeImpact(ctx, operator(), app.ImpactRequest{
		Targets: []domain.ResourceID{testSystemdResource}, Depth: domain.DefaultImpactDepth,
	})
	if err != nil {
		t.Fatalf("analyze real graph impact: %v", err)
	}
	impact := analysis.Snapshot
	insertConfirmationImpactPlan(t, h, impact, domain.PlanImpactProvenance{
		Source: domain.PlanImpactSourceGraph, Seeds: []domain.ResourceID{testSystemdResource},
		Depth: domain.DefaultImpactDepth, GraphVersion: domain.ImpactSnapshotDigest(impact),
	})
	task := h.submit(t, testPlanID)
	actor := resolvedAgentActor(t, h)
	claim, err := h.engine.ClaimTask(ctx, actor, systemdClaim())
	if err != nil || claim.Task == nil || claim.Task.ID != task.ID {
		t.Fatalf("claim graph impact task: %v (claim=%+v)", err, claim)
	}
	if _, err := h.engine.ReportTaskProgress(ctx, actor, app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: claim.Attempt, Progress: 10,
	}); err != nil {
		t.Fatalf("start graph impact task: %v", err)
	}
	request := app.TaskStepConfirmationRequest{
		TaskID: task.ID, StepID: "restart", AgentID: testAgentID, Attempt: claim.Attempt,
		Operation: domain.OperationSystemdRestart, ParametersHash: "sha256:params",
		PlanFingerprint: claim.Task.PlanFingerprint, PlanBindingDigest: claim.Task.PlanBindingDigest,
		SubOperation: 0, ResourceIDs: []domain.ResourceID{testSystemdResource},
	}
	if _, err := h.engine.ConfirmTaskStep(ctx, actor, request); err != nil {
		t.Fatalf("confirm with real resource graph: %v", err)
	}
	if got := denials.Count(); got != 0 {
		t.Fatalf("real graph verification recorded %d denial audits", got)
	}
}

func TestWriteConfirmationConcurrentRequestsShareOnePermit(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	request := seedConfirmableRunningTask(t, h)
	actor := resolvedAgentActor(t, h)
	const workers = 4
	results := make([]app.TaskStepConfirmation, workers)
	failures := make([]error, workers)
	var wait sync.WaitGroup
	for i := 0; i < workers; i++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			results[index], failures[index] = h.engine.ConfirmTaskStep(ctx, actor, request)
		}(i)
	}
	wait.Wait()
	for i, err := range failures {
		if err != nil {
			t.Fatalf("concurrent confirmation %d: %v", i, err)
		}
		if results[i] != results[0] || results[i].ConfirmationID == "" {
			t.Fatalf("concurrent confirmation %d = %+v, want %+v", i, results[i], results[0])
		}
	}
	events := writeConfirmationEvents(t, h.auditEvents(t, request.TaskID))
	if len(events) != 1 {
		t.Fatalf("concurrent write confirmation audits = %d, want 1", len(events))
	}
}
