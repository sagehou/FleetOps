package tasks_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

func insertObservationPlan(t *testing.T, h *harness) (domain.Task, domain.ResourceID) {
	t.Helper()
	ctx := context.Background()
	risk := contract.RiskLevelHigh
	unitID := resourceid.Unit(testNodeID, "nginx.service")
	targets := []domain.ResourceScope{
		{Type: contract.ScopeTypeNode, ID: testNodeID},
		{Type: contract.ScopeTypeResource, ID: unitID},
	}
	targetsJSON := `[{"scope_type":"node","scope_id":"` + testNodeID + `"},{"scope_type":"resource","scope_id":"` + unitID + `"}]`
	steps := `[{"step_id":"restart","operation":"` + domain.OperationSystemdRestart + `","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	plan := &domain.Plan{
		TaskType: domain.OperationSystemdRestart, Risk: risk, Targets: targets,
		RequiresApproval: true, Impact: domain.ImpactSnapshot{},
	}
	plan.Steps = []domain.PlanStep{{
		StepID: "restart", Operation: domain.OperationSystemdRestart, DependsOn: []string{},
		FailurePolicy: contract.TaskStepFailurePolicyStopDependents, ParametersHash: "sha256:params",
	}}
	plan.TargetKey = domain.PlanTargetsDigest(targets)
	fingerprint, err := domain.PlanFingerprint(plan)
	if err != nil {
		t.Fatal(err)
	}
	provenance := `{"source":"empty","graph_version":"` + domain.ImpactSnapshotDigest(domain.ImpactSnapshot{}) + `"}`
	instant := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	window, err := domain.ApprovalWindow(risk)
	if err != nil {
		t.Fatal(err)
	}
	expires := testNow.Add(window.Duration()).UTC().Format("2006-01-02T15:04:05.000000000Z")
	planID := testSecondPlan
	approvalID := "ab" + planID[2:8] + "-cccc-4ccc-8ccc-" + planID[24:]
	if _, err := h.store.Database().Writer().ExecContext(ctx, `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 dry_run_only, created_by_kind, created_by_id, created_at, expires_at, target_key,
		 impact_provenance, approval_id)
		VALUES (?, 'systemd.unit.restart', ?, 'approved', ?, ?, ?, '{}', 1, 0, 'user', ?, ?, ?, ?, ?, ?)`,
		planID, string(risk), fingerprint, targetsJSON, steps, testUserID, instant, expires,
		plan.TargetKey, provenance, approvalID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.Database().Writer().ExecContext(ctx, `INSERT INTO approvals
		(id, plan_id, plan_fingerprint, risk, status, requested_by_kind, requested_by_id,
		 requested_at, expires_at, decided_by_kind, decided_by_id, decided_at,
		 decision_reason, step_up_method, step_up_at, self_approved, emergency_override,
		 created_at, updated_at)
		VALUES (?, ?, ?, ?, 'granted', 'user', ?, ?, ?, 'user', ?, ?, 'fixture', 'totp', ?, 0, 'null', ?, ?)`,
		approvalID, planID, fingerprint, string(risk), testUserID, instant, expires,
		testUserID, instant, instant, instant, instant); err != nil {
		t.Fatal(err)
	}
	nodeDomainID := domain.NodeID(testNodeID)
	report := domain.InventoryReport{
		BatchID: "observation-inventory", NodeID: testNodeID, AgentID: testAgentID,
		CollectedAt: h.clock.Now(), Platform: domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{
			{ID: testNodeID, Kind: contract.ResourceKindNode, NodeID: &nodeDomainID,
				DisplayName: "test-node", Visibility: contract.ResourceVisibilityActive,
				Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: h.clock.Now()}},
			{ID: unitID, Kind: contract.ResourceKindSystemdUnit, NodeID: &nodeDomainID,
				DisplayName: "nginx.service", Visibility: contract.ResourceVisibilityActive,
				Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: h.clock.Now()}},
		},
	}
	if _, err := h.store.Telemetry().ApplyInventoryReport(ctx, report, h.clock.Now(), domain.RelationshipPolicy{}); err != nil {
		t.Fatalf("seed observation inventory: %v", err)
	}
	task := h.submitUnknown(t, planID)
	return task, unitID
}

func TestUnknownObservationRequestClaimReportAndDuplicate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	task, unitID := insertObservationPlan(t, h)
	before := h.clock.Now()
	if _, err := h.engine.SweepUnknownOutcomes(ctx, before); err != nil {
		t.Fatal(err)
	}
	observations, err := h.store.Tasks().ListUnknownObservations(ctx, task.ID)
	if err != nil || len(observations) != 1 {
		t.Fatalf("observations = %+v err=%v", observations, err)
	}
	request := observations[0]
	if request.Status != domain.ObservationStatusPending || request.Validator != domain.ObservationValidatorSystemdUnit ||
		request.Attempt != 1 || request.AgentID != testAgentID || request.NodeID != testNodeID ||
		request.PlanFingerprint != task.PlanFingerprint || len(request.TargetResourceIDs) != 1 ||
		request.TargetResourceIDs[0] != unitID || !request.ValidUntil.After(request.RequestedAt) {
		t.Fatalf("request = %+v", request)
	}
	if _, err := h.engine.SweepUnknownOutcomes(ctx, before); err != nil {
		t.Fatal(err)
	}
	observations, err = h.store.Tasks().ListUnknownObservations(ctx, task.ID)
	if err != nil || len(observations) != 1 {
		t.Fatalf("a pending observation must not be duplicated: %+v err=%v", observations, err)
	}
	agent := resolvedAgentActor(t, h)
	pendingResult := app.ObservationResult{
		RequestID: request.ID, TaskID: task.ID, Attempt: 1, PlanFingerprint: task.PlanFingerprint,
		NodeID: testNodeID, AgentID: testAgentID, Status: domain.ObservationResultUnavailable,
		ErrorCode: "capability_unavailable", ObservedAt: h.clock.Now(),
	}
	if _, err := h.engine.ReportUnknownObservation(ctx, agent, request.ID, pendingResult); !isAuthCode(err, app.AuthCodeStateTransitionRejected) {
		t.Fatalf("report before claim = %v, want state_transition_rejected", err)
	}
	claimed, err := h.engine.ClaimUnknownObservations(ctx, agent, testAgentID)
	if err != nil || len(claimed) != 1 || claimed[0].Status != domain.ObservationStatusDispatched {
		t.Fatalf("claimed = %+v err=%v", claimed, err)
	}
	claimedAgain, err := h.engine.ClaimUnknownObservations(ctx, agent, testAgentID)
	if err != nil || len(claimedAgain) != 0 {
		t.Fatalf("second claim = %+v err=%v", claimedAgain, err)
	}
	now := h.clock.Now()
	result := app.ObservationResult{
		RequestID: request.ID, TaskID: task.ID, Attempt: 1, PlanFingerprint: task.PlanFingerprint,
		NodeID: testNodeID, AgentID: testAgentID, Status: domain.ObservationResultObserved,
		ObservedAt: now,
		Findings: []domain.ObservationFinding{{
			TargetResourceID: unitID, Kind: "systemd_unit", Found: true,
			State:      map[string]string{"active_state": "active", "unit_file_state": "enabled"},
			ObservedAt: now,
		}},
	}
	invalid := result
	invalid.Findings = append([]domain.ObservationFinding(nil), result.Findings...)
	invalid.Findings[0].TargetResourceID = "00000000-0000-4000-8000-000000000000"
	if _, err := h.engine.ReportUnknownObservation(ctx, agent, request.ID, invalid); !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("out-of-target finding = %v, want validation_failed", err)
	}
	invalidCode := result
	invalidCode.ErrorCode = "Bad:Code"
	if _, err := h.engine.ReportUnknownObservation(ctx, agent, request.ID, invalidCode); !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("invalid error code = %v, want validation_failed", err)
	}
	wrongBinding := result
	wrongBinding.Attempt = 2
	if _, err := h.engine.ReportUnknownObservation(ctx, agent, request.ID, wrongBinding); !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("wrong attempt binding = %v, want validation_failed", err)
	}
	wrongNode := result
	wrongNode.NodeID = "99999999-9999-4999-8999-999999999999"
	if _, err := h.engine.ReportUnknownObservation(ctx, agent, request.ID, wrongNode); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("cross-node result = %v, want permission_denied", err)
	}
	ack, err := h.engine.ReportUnknownObservation(ctx, agent, request.ID, result)
	if err != nil || !ack.Accepted || ack.Duplicate || ack.Status != domain.ObservationStatusCompleted {
		t.Fatalf("report = %+v err=%v", ack, err)
	}
	duplicate, err := h.engine.ReportUnknownObservation(ctx, agent, request.ID, result)
	if err != nil || !duplicate.Accepted || !duplicate.Duplicate || duplicate.Status != domain.ObservationStatusCompleted {
		t.Fatalf("duplicate report = %+v err=%v", duplicate, err)
	}
	zoned := result
	zoned.ObservedAt = result.ObservedAt.In(time.FixedZone("UTC+1", 3600))
	zoned.Findings = append([]domain.ObservationFinding(nil), result.Findings...)
	zoned.Findings[0].ObservedAt = result.Findings[0].ObservedAt.In(time.FixedZone("UTC+1", 3600))
	duplicateZoned, err := h.engine.ReportUnknownObservation(ctx, agent, request.ID, zoned)
	if err != nil || !duplicateZoned.Duplicate {
		t.Fatalf("same-instant duplicate with offset = %+v err=%v", duplicateZoned, err)
	}
	changed := result
	changed.Findings[0].State = map[string]string{"active_state": "inactive"}
	if _, err := h.engine.ReportUnknownObservation(ctx, agent, request.ID, changed); !isAuthCode(err, app.AuthCodeConflict) {
		t.Fatalf("changed duplicate = %v, want conflict", err)
	}
	stored, err := h.engine.GetTask(ctx, operator(), task.ID)
	if err != nil || stored.Status() != contract.TaskStatusUnknown {
		t.Fatalf("observation changed the task: %+v err=%v", stored, err)
	}
	other := resolvedAgentActor(t, h)
	other.Principal.ID = "99999999-9999-4999-8999-999999999999"
	if _, err := h.engine.ClaimUnknownObservations(ctx, other, other.Principal.ID); err == nil {
		t.Fatal("wrong Agent claimed observations")
	}
	evidenceService := newEvidenceService(t, h)
	snapshot, err := evidenceService.Collect(ctx, steppedUpOperator(h.clock.Now()), app.EvidenceCollectRequest{
		TaskID: task.ID, Scope: []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
		CutoffAt: h.clock.Now(),
	})
	if err != nil {
		t.Fatalf("collect evidence with observation: %v", err)
	}
	foundObservation := false
	for _, item := range snapshot.Items {
		if item.Kind == domain.EvidenceKindResourceSnapshot && item.Observation != nil {
			if item.Observation.ObservationID != request.ID || item.SourceID != request.ID ||
				item.Observation.NodeID != testNodeID || item.Observation.Attempt != 1 ||
				item.Observation.CompletedAt.IsZero() || item.Observation.Status != domain.ObservationResultObserved ||
				len(item.Observation.Findings) != 1 || !item.Observation.Findings[0].Found ||
				item.Observation.Findings[0].State["active_state"] != "active" ||
				item.ContentDigest == "" || item.CollectedAt != item.Observation.CompletedAt ||
				domain.ItemNodeID(item) != testNodeID {
				t.Fatalf("observation evidence item = %+v", item)
			}
			foundObservation = true
		}
	}
	if !foundObservation {
		t.Fatalf("evidence snapshot does not contain the stored observation: %+v", snapshot.Items)
	}
	if _, err := evidenceService.Verify(ctx, steppedUpOperator(h.clock.Now()), snapshot.ID); err != nil {
		t.Fatalf("verify observation evidence snapshot: %v", err)
	}
	if _, err := h.store.Database().Writer().ExecContext(ctx,
		`UPDATE unknown_observations SET status = 'expired' WHERE id = ?`, request.ID); err == nil {
		t.Fatal("terminal observation row was updated")
	}
	reconciled, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{Outcome: domain.TaskOutcomeSucceeded, Evidence: snapshot.ID,
			Note: "the read-only field observation confirmed the unit is active"})
	if err != nil || reconciled.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("reconcile from observation evidence = %+v err=%v", reconciled, err)
	}
}

func TestUnknownObservationExpiryBackoffBudgetAndLateResult(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	task, unitID := insertObservationPlan(t, h)
	if _, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	agent := resolvedAgentActor(t, h)
	claimed, err := h.engine.ClaimUnknownObservations(ctx, agent, testAgentID)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim = %+v err=%v", claimed, err)
	}
	request := claimed[0]
	h.clock.Advance(domain.ObservationValidityWindow + 1e9)
	late := app.ObservationResult{
		RequestID: request.ID, TaskID: task.ID, Attempt: 1, PlanFingerprint: task.PlanFingerprint,
		NodeID: testNodeID, AgentID: testAgentID, Status: domain.ObservationResultObserved,
		ObservedAt: h.clock.Now(),
		Findings: []domain.ObservationFinding{{
			TargetResourceID: unitID, Kind: "systemd_unit", Found: true,
			State: map[string]string{"active_state": "active"}, ObservedAt: h.clock.Now(),
		}},
	}
	if _, err := h.engine.ReportUnknownObservation(ctx, agent, request.ID, late); !isAuthCode(err, app.AuthCodeStateTransitionRejected) {
		t.Fatalf("late result = %v, want state_transition_rejected", err)
	}
	expired, err := h.store.Tasks().GetUnknownObservation(ctx, request.ID)
	if err != nil || expired.Status != domain.ObservationStatusExpired {
		t.Fatalf("expired observation = %+v err=%v", expired, err)
	}
	// The automatic sweep records the second local check but must respect the remote backoff.
	if _, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	observations, err := h.store.Tasks().ListUnknownObservations(ctx, task.ID)
	if err != nil || len(observations) != 1 {
		t.Fatalf("backoff created another observation: %+v err=%v", observations, err)
	}
	h.clock.Advance(domain.ObservationRetryBackoff)
	if _, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	observations, err = h.store.Tasks().ListUnknownObservations(ctx, task.ID)
	if err != nil || len(observations) != 2 {
		t.Fatalf("observations after backoff = %+v err=%v", observations, err)
	}
	h.clock.Advance(domain.ObservationRetryBackoff * 2)
	if _, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	observations, err = h.store.Tasks().ListUnknownObservations(ctx, task.ID)
	if err != nil || len(observations) != domain.MaxRemoteUnknownObservations {
		t.Fatalf("remote budget exceeded: %+v err=%v", observations, err)
	}
}

func TestObservationRemoteBudgetSurvivesLocalCheckExhaustion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	task, _ := insertObservationPlan(t, h)
	for attempt := 0; attempt < domain.MaxAutomaticUnknownChecks; attempt++ {
		if _, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err != nil {
			t.Fatal(err)
		}
	}
	records, err := h.store.Tasks().ListReconciliations(ctx, task.ID)
	if err != nil || len(records) != domain.MaxAutomaticUnknownChecks {
		t.Fatalf("local checks = %d err=%v", len(records), err)
	}
	observations, err := h.store.Tasks().ListUnknownObservations(ctx, task.ID)
	if err != nil || len(observations) != 1 {
		t.Fatalf("first remote observation = %+v err=%v", observations, err)
	}
	agent := resolvedAgentActor(t, h)
	if claimed, err := h.engine.ClaimUnknownObservations(ctx, agent, testAgentID); err != nil || len(claimed) != 1 {
		t.Fatalf("claim = %+v err=%v", claimed, err)
	}
	h.clock.Advance(domain.ObservationValidityWindow + 1e9)
	if _, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(domain.ObservationRetryBackoff)
	if _, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	observations, err = h.store.Tasks().ListUnknownObservations(ctx, task.ID)
	if err != nil || len(observations) != domain.MaxRemoteUnknownObservations {
		t.Fatalf("remote observations after local budget exhausted = %+v err=%v", observations, err)
	}
}

func TestUnknownObservationQuerySkipsIneligibleTasks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	// A node-only task has no exact resource target and cannot be observed remotely.
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	h.submitUnknown(t, testPlanID)
	eligibleTask, _ := insertObservationPlan(t, h)
	now := h.clock.Now()
	tasks, err := h.store.Tasks().UnknownObservationTasks(ctx, now, 100)
	if err != nil || len(tasks) != 1 || tasks[0].ID != eligibleTask.ID {
		t.Fatalf("eligible observation tasks = %+v err=%v", tasks, err)
	}
	insertRow := func(id, status string, requestedAt, validUntil, completedAt any) {
		t.Helper()
		if _, err := h.store.Database().Writer().ExecContext(ctx, `INSERT INTO unknown_observations
			(id, task_id, attempt, node_id, agent_id, plan_fingerprint, operation, validator,
			 target_resource_ids, status, requested_at, valid_until, completed_at, result_status,
			 created_at, updated_at)
			VALUES (?, ?, 1, ?, ?, ?, 'systemd.unit.restart', 'systemd_unit_state', '["target"]',
			 ?, ?, ?, ?, '', ?, ?)`,
			id, eligibleTask.ID, testNodeID, testAgentID, eligibleTask.PlanFingerprint, status,
			requestedAt, validUntil, completedAt, requestedAt, requestedAt); err != nil {
			t.Fatalf("insert observation %s: %v", id, err)
		}
	}
	clearRows := func() {
		t.Helper()
		if _, err := h.store.Database().Writer().ExecContext(ctx,
			`DELETE FROM unknown_observations WHERE task_id = ?`, eligibleTask.ID); err != nil {
			t.Fatal(err)
		}
	}
	oldCompleted := now.Add(-domain.ObservationRetryBackoff * 2).Format(time.RFC3339Nano)
	oldValidUntil := now.Add(-domain.ObservationRetryBackoff).Format(time.RFC3339Nano)
	insertRow("00000000-0000-4000-8000-000000000001", "expired",
		oldCompleted, oldValidUntil, oldCompleted)
	tasks, err = h.store.Tasks().UnknownObservationTasks(ctx, now, 100)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("one old terminal observation should not exhaust budget: %+v err=%v", tasks, err)
	}
	insertRow("00000000-0000-4000-8000-000000000002", "expired",
		oldCompleted, oldValidUntil, oldCompleted)
	tasks, err = h.store.Tasks().UnknownObservationTasks(ctx, now, 100)
	if err != nil || len(tasks) != 0 {
		t.Fatalf("budget-exhausted task still eligible: %+v err=%v", tasks, err)
	}
	clearRows()
	insertRow("00000000-0000-4000-8000-000000000003", "pending",
		now.Format(time.RFC3339Nano), now.Add(time.Minute).Format(time.RFC3339Nano), nil)
	tasks, err = h.store.Tasks().UnknownObservationTasks(ctx, now, 100)
	if err != nil || len(tasks) != 0 {
		t.Fatalf("active pending observation task still eligible: %+v err=%v", tasks, err)
	}
	clearRows()
	recent := now.Add(-time.Second).Format(time.RFC3339Nano)
	insertRow("00000000-0000-4000-8000-000000000004", "expired",
		recent, now.Format(time.RFC3339Nano), recent)
	tasks, err = h.store.Tasks().UnknownObservationTasks(ctx, now, 100)
	if err != nil || len(tasks) != 0 {
		t.Fatalf("backoff task still eligible: %+v err=%v", tasks, err)
	}
	clearRows()
	if _, err := h.store.Database().Writer().ExecContext(ctx, `UPDATE agent_identities
		SET status = 'revoked', revoked_at = ?, updated_at = ? WHERE id = ?`,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), testAgentID); err != nil {
		t.Fatal(err)
	}
	tasks, err = h.store.Tasks().UnknownObservationTasks(ctx, now, 100)
	if err != nil || len(tasks) != 0 {
		t.Fatalf("revoked-Agent task still eligible: %+v err=%v", tasks, err)
	}
}
