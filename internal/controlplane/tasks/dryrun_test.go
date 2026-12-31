package tasks_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/resourcegraph"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Dry Run plan, frozen impact and idempotent execution acceptance tests (Issue #42).
//
// The graph tests use the real Resource Graph service over the same migrated SQLite store as the
// Task Engine, so "the plan froze #41's analysis" is proved by a real traversal rather than by a
// fake snapshot. The lifecycle and precheck tests use the real task service and audit chain.

const (
	dryRunContainer domain.ResourceID = "container-a"
	dryRunService   domain.ResourceID = "service-b"
)

// newDryRunHarness wires the real #41 analyzer and seeds one node, one container and one service.
func newDryRunHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarnessWith(t, func(cfg *tasks.Config) {
		graph, err := resourcegraph.New(resourcegraph.Config{
			Store: cfg.Store,
			Clock: cfg.Clock,
		})
		if err != nil {
			t.Fatalf("build resource graph service: %v", err)
		}
		cfg.Impact = graph
	})
	seedDryRunGraph(t, h)
	return h
}

// seedDryRunGraph writes the resources through the ordinary inventory path.
func seedDryRunGraph(t *testing.T, h *harness) {
	t.Helper()
	ctx := context.Background()
	report := domain.InventoryReport{
		BatchID:     "dryrun-graph-seed",
		NodeID:      testNodeID,
		AgentID:     testAgentID,
		CollectedAt: testNow,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{
			dryRunResource(testNodeID, contract.ResourceKindNode),
			dryRunResource(dryRunContainer, contract.ResourceKindContainer),
			dryRunResource(dryRunService, contract.ResourceKindSystemdUnit),
		},
	}
	if _, err := h.store.Telemetry().ApplyInventoryReport(ctx, report, testNow, domain.RelationshipPolicy{}); err != nil {
		t.Fatalf("seed dry-run graph: %v", err)
	}
}

// dryRunResource builds one active inventory resource.
func dryRunResource(id domain.ResourceID, kind domain.ResourceKind) domain.Resource {
	owner := testNodeID
	return domain.Resource{
		ID:          id,
		Kind:        kind,
		NodeID:      &owner,
		DisplayName: string(kind) + " " + id,
		Visibility:  contract.ResourceVisibilityActive,
		Provenance: domain.ResourceProvenance{
			Source:     contract.RelationshipSourceAgentDiscovery,
			ObservedAt: testNow,
		},
	}
}

// addDryRunDependency records service-b depending on the container. In change-propagation order the
// container is the dependency, so a container change reaches the service downstream.
func addDryRunDependency(t *testing.T, h *harness) {
	t.Helper()
	if _, err := h.store.ResourceGraph().ApplyRelationships(context.Background(),
		[]domain.RelationshipObservation{{
			FromResourceID: dryRunService,
			ToResourceID:   dryRunContainer,
			Type:           contract.RelationshipTypeDependsOn,
			Source:         contract.RelationshipSourceAgentDiscovery,
			Visibility:     contract.ResourceVisibilityUnverified,
			ObservedAt:     h.clock.Now(),
		}}, h.clock.Now()); err != nil {
		t.Fatalf("record dry-run dependency: %v", err)
	}
}

// createDryRunResourcePlan creates a controlled container.restart plan against one observed
// container and its node.
func createDryRunResourcePlan(t *testing.T, h *harness, key string) domain.Plan {
	t.Helper()
	ensureTestHostPermission(t, h, domain.PermissionDockerContainerWrite)
	result, err := h.engine.CreatePlan(context.Background(), planCreator(), app.PlanInput{
		TaskType: domain.OperationDockerRestart,
		Targets:  []domain.ResourceScope{
			{Type: contract.ScopeTypeNode, ID: testNodeID},
			{Type: contract.ScopeTypeResource, ID: dryRunContainer},
		},
		Steps: []app.PlanStepInput{{
			StepID:     "restart",
			Operation:  domain.OperationDockerRestart,
			DependsOn:  []string{},
			Parameters: map[string]any{
				domain.OperationParameterResourceID: dryRunContainer,
			},
		}},
		IdempotencyKey: "dryrun-plan-" + key,
	})
	if err != nil {
		t.Fatalf("create dry-run resource plan: %v", err)
	}
	return result.Value
}

// createDryRunNodePlan creates a controlled systemd unit restart plan against one observed unit
// and its node.
func createDryRunNodePlan(t *testing.T, h *harness, key string) domain.Plan {
	t.Helper()
	result, err := h.engine.CreatePlan(context.Background(), planCreator(), app.PlanInput{
		TaskType: domain.OperationSystemdRestart,
		Targets:  []domain.ResourceScope{
			{Type: contract.ScopeTypeNode, ID: testNodeID},
			{Type: contract.ScopeTypeResource, ID: testSystemdResource},
		},
		Steps: []app.PlanStepInput{{
			StepID:     "restart",
			Operation:  domain.OperationSystemdRestart,
			DependsOn:  []string{},
			Parameters: map[string]any{
				domain.OperationParameterResourceID: testSystemdResource,
			},
		}},
		IdempotencyKey: "dryrun-plan-" + key,
	})
	if err != nil {
		t.Fatalf("create dry-run node plan: %v", err)
	}
	return result.Value
}

// TestDryRunPlanIsImmutableAndVersioned proves a plan row cannot be rewritten and that a material
// change becomes a new plan, never in-place versioning.
func TestDryRunPlanIsImmutableAndVersioned(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)

	first, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("dryrun-immutable-one"))
	if err != nil {
		t.Fatalf("create first plan: %v", err)
	}
	statements := []string{
		`UPDATE plans SET impact = '{"depth_limit_reached":true}' WHERE id = ?`,
		`UPDATE plans SET impact_provenance = '{"source":"graph"}' WHERE id = ?`,
		`UPDATE plans SET fingerprint = 'sha256:rewritten' WHERE id = ?`,
	}
	for _, statement := range statements {
		if _, err := h.store.Database().Writer().ExecContext(ctx, statement, first.Value.ID); err == nil {
			t.Fatalf("immutability trigger did not refuse: %s", statement)
		}
	}

	changedInput := packagePlanInput("dryrun-immutable-two", testNodeID, "1.2", "nginx")
	second, err := h.engine.CreatePlan(ctx, planCreator(), changedInput)
	if err != nil {
		t.Fatalf("create changed plan: %v", err)
	}
	if second.Value.ID == first.Value.ID {
		t.Fatal("a changed plan reused the original plan id")
	}
	if second.Value.Fingerprint == first.Value.Fingerprint {
		t.Fatal("a changed plan reused the original fingerprint")
	}
	stored, err := h.engine.GetPlan(ctx, planCreator(), first.Value.ID)
	if err != nil {
		t.Fatalf("read first plan: %v", err)
	}
	if stored.Fingerprint != first.Value.Fingerprint {
		t.Fatalf("the original plan content changed: %+v", stored)
	}
	if stored.Status() != contract.PlanStatusInvalidated {
		t.Fatalf("the older plan status = %q, want invalidated", stored.Status())
	}
	if stored.SupersededBy == nil || *stored.SupersededBy != second.Value.ID {
		t.Fatalf("the older plan was not marked superseded by the new version: %+v", stored.SupersededBy)
	}
}

// TestDryRunImpactSnapshotIsCapturedAndReproducible proves the plan freezes the real #41 snapshot
// and that replaying the same graph at a later instant produces the same plan fingerprint.
func TestDryRunImpactSnapshotIsCapturedAndReproducible(t *testing.T) {
	t.Parallel()
	h := newDryRunHarness(t)

	first := createDryRunResourcePlan(t, h, "one")
	if first.ImpactProvenance.Source != domain.PlanImpactSourceGraph {
		t.Fatalf("impact source = %q, want graph", first.ImpactProvenance.Source)
	}
	if len(first.Impact.DirectlyChanged) != 1 ||
		first.Impact.DirectlyChanged[0].ResourceID != dryRunContainer {
		t.Fatalf("direct impact = %+v, want the target container", first.Impact.DirectlyChanged)
	}
	if first.ImpactProvenance.GraphVersion != domain.ImpactSnapshotDigest(first.Impact) {
		t.Fatalf("graph version is not the snapshot digest")
	}

	h.clock.Advance(time.Hour)
	second := createDryRunResourcePlan(t, h, "two")
	if first.Fingerprint != second.Fingerprint {
		t.Fatalf("the same graph produced fingerprints %q and %q", first.Fingerprint, second.Fingerprint)
	}
	if first.Impact.CapturedAt.Equal(second.Impact.CapturedAt) {
		t.Fatal("the second capture did not record its own instant")
	}
	if first.ImpactProvenance.GraphVersion != second.ImpactProvenance.GraphVersion {
		t.Fatal("the same graph produced different graph versions")
	}
}

// TestDryRunExecutionBindsOnePlanOnce proves the plan-to-task binding is single-use and that a
// duplicate submission returns the original task.
func TestDryRunExecutionBindsOnePlanOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	plan := createDryRunNodePlan(t, h, "bind")
	approveTestPlan(t, h, plan)

	first, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "dryrun-bind-one")
	if err != nil {
		t.Fatalf("first submit: %v", err)
	}
	second, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "dryrun-bind-two")
	if err != nil {
		t.Fatalf("duplicate submit: %v", err)
	}
	if !second.Replayed || second.Value.ID != first.Value.ID {
		t.Fatalf("duplicate submit = %+v, want the original task", second)
	}
	if first.Value.PlanFingerprint != plan.Fingerprint {
		t.Fatalf("task fingerprint = %q, want %q", first.Value.PlanFingerprint, plan.Fingerprint)
	}
	stored, err := h.store.Tasks().FindTaskByPlan(ctx, plan.ID)
	if err != nil {
		t.Fatalf("find task by plan: %v", err)
	}
	if stored.ID != first.Value.ID {
		t.Fatalf("plan is bound to %q, want %q", stored.ID, first.Value.ID)
	}
}

// TestDryRunExpiredPlanIsRefused proves an approved but expired plan cannot create a task.
func TestDryRunExpiredPlanIsRefused(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	plan := createDryRunNodePlan(t, h, "expired")
	approveTestPlan(t, h, plan)
	h.clock.Advance(25 * time.Hour)

	_, err := h.engine.SubmitTask(context.Background(), planCreator(), plan.ID, plan.Fingerprint, "dryrun-expired")
	if !isAuthCode(err, app.AuthCodeApprovalExpired) {
		t.Fatalf("error = %v, want approval_expired", err)
	}
}

// TestDryRunExecutionRefusesImpactDrift proves a graph change between approval and submission is
// refused with the impact drift reason instead of executing against a stale snapshot.
func TestDryRunExecutionRefusesImpactDrift(t *testing.T) {
	t.Parallel()
	h := newDryRunHarness(t)
	plan := createDryRunResourcePlan(t, h, "impact-drift")
	approveTestPlan(t, h, plan)
	addDryRunDependency(t, h)

	// A submitter without container write authority must not invalidate
	// someone else's plan or consume its approval through a drift check.
	_, denied := h.engine.SubmitTask(t.Context(), operator(), plan.ID, plan.Fingerprint, "unauthorized-drift")
	if !isPermissionDenied(denied) || hasAuditReason(t, h, plan.ID, "impact_snapshot_drift") {
		t.Fatalf("unauthorized preflight reached drift handling: %v", denied)
	}
	stored, readErr := h.store.Plans().GetPlan(t.Context(), plan.ID)
	if readErr != nil || stored.Status != contract.PlanStatusApproved || stored.TaskID != nil {
		t.Fatalf("unauthorized drift check changed plan: %v", readErr)
	}
	approval, readErr := h.store.Plans().GetApprovalForPlan(t.Context(), plan.ID)
	if readErr != nil || approval.Status != contract.ApprovalStatusGranted {
		t.Fatalf("unauthorized drift check revoked approval: %v", readErr)
	}

	_, err := h.engine.SubmitTask(context.Background(), dockerPlanCreator(), plan.ID, plan.Fingerprint, "dryrun-impact-drift")
	if !isAuthCode(err, app.AuthCodePreconditionFailed) {
		t.Fatalf("error = %v, want precondition_failed", err)
	}
	if !hasAuditReason(t, h, plan.ID, "impact_snapshot_drift") {
		t.Fatal("the impact drift refusal was not audited with its reason")
	}
}

// TestDryRunExecutionRefusesFingerprintDrift proves submission re-derives the plan fingerprint.
func TestDryRunExecutionRefusesFingerprintDrift(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	insertDryRunFingerprintDriftPlan(t, h)

	_, err := h.engine.SubmitTask(context.Background(), planCreator(), testPlanID, "sha256:wrong", "dryrun-fingerprint-drift")
	if !isAuthCode(err, app.AuthCodePreconditionFailed) {
		t.Fatalf("error = %v, want precondition_failed", err)
	}
	if !hasAuditReason(t, h, testPlanID, "plan_fingerprint_drift") {
		t.Fatal("the fingerprint drift refusal was not audited with its reason")
	}
}

// TestDryRunExecutionRefusesTargetDrift proves a target that stopped being executable is refused.
func TestDryRunExecutionRefusesTargetDrift(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newDryRunHarness(t)
	plan := createDryRunNodePlan(t, h, "target-drift")
	approveTestPlan(t, h, plan)

	node, err := h.store.Nodes().GetNode(ctx, testNodeID)
	if err != nil {
		t.Fatalf("read node: %v", err)
	}
	if err := node.ApplyTrigger("retired", h.clock.Now()); err != nil {
		t.Fatalf("retire node: %v", err)
	}
	if err := h.store.Nodes().UpdateNodeStatus(ctx, node); err != nil {
		t.Fatalf("store retired node: %v", err)
	}

	_, err = h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "dryrun-target-drift")
	if !isAuthCode(err, app.AuthCodePreconditionFailed) {
		t.Fatalf("error = %v, want precondition_failed", err)
	}
	if !hasAuditReason(t, h, plan.ID, "plan_target_drift") {
		t.Fatal("the target drift refusal was not audited with its reason")
	}
}

// TestDryRunExecutionChecksAreAudited proves the frozen impact version travels with a successful
// submission and a refusal is a denied audit event.
func TestDryRunExecutionChecksAreAudited(t *testing.T) {
	t.Parallel()
	h := newDryRunHarness(t)
	plan := createDryRunResourcePlan(t, h, "audit")
	approveTestPlan(t, h, plan)

	if _, err := h.engine.SubmitTask(context.Background(), dockerPlanCreator(), plan.ID, plan.Fingerprint, "dryrun-audit-submit"); err != nil {
		t.Fatalf("submit audited plan: %v", err)
	}
	events := auditEventsForPlan(t, h, plan.ID)
	created := eventByAction(events, domain.AuditActionPlanCreated)
	taskCreated := eventByAction(events, domain.AuditActionTaskCreated)
	if created == nil || taskCreated == nil {
		t.Fatalf("missing audit events: %+v", auditActionsForPlan(t, h, plan.ID))
	}
	if created.Detail["impact_source"] != string(domain.PlanImpactSourceGraph) ||
		created.Detail["impact_graph_version"] != plan.ImpactProvenance.GraphVersion {
		t.Fatalf("plan.created detail = %v", created.Detail)
	}
	if taskCreated.Detail["impact_graph_version"] != plan.ImpactProvenance.GraphVersion {
		t.Fatalf("task.created detail = %v", taskCreated.Detail)
	}

	refused := createDryRunNodePlan(t, h, "audit-refused")
	approveTestPlan(t, h, refused)
	node, err := h.store.Nodes().GetNode(context.Background(), testNodeID)
	if err != nil {
		t.Fatalf("read node: %v", err)
	}
	if err := node.ApplyTrigger("retired", h.clock.Now()); err != nil {
		t.Fatalf("retire node: %v", err)
	}
	if err := h.store.Nodes().UpdateNodeStatus(context.Background(), node); err != nil {
		t.Fatalf("store retired node: %v", err)
	}
	if _, err := h.engine.SubmitTask(context.Background(), planCreator(), refused.ID, refused.Fingerprint, "dryrun-audit-refused"); !isAuthCode(err, app.AuthCodePreconditionFailed) {
		t.Fatalf("refusal error = %v", err)
	}
	refusals := auditEventsForPlan(t, h, refused.ID)
	event := eventByAction(refusals, domain.AuditActionPlanExecutionRefused)
	if event == nil || event.Outcome != contract.AuditOutcomeDenied {
		t.Fatalf("refusal audit = %+v", refusals)
	}
	if event.Detail["reason_code"] != "plan_target_drift" {
		t.Fatalf("refusal detail = %v", event.Detail)
	}
}

// TestDryRunExecutionRefusesMissingProvenance proves a pre-migration plan cannot execute on a
// fail-open shortcut. The legacy row has no analysis input, so the service refuses it before any
// fingerprint or target comparison.
func TestDryRunExecutionRefusesMissingProvenance(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	insertLegacyReadyPlan(t, h, testPlanID)

	_, err := h.engine.SubmitTask(ctx, planCreator(), testPlanID, "sha256:legacy", "dryrun-legacy-plan")
	if !isAuthCode(err, app.AuthCodePreconditionFailed) {
		t.Fatalf("error = %v, want precondition_failed", err)
	}
	if !hasAuditReason(t, h, testPlanID, "plan_provenance_missing") {
		t.Fatal("the missing-provenance refusal was not audited with its reason")
	}
}

// TestDryRunPlanImmutabilityCoversEveryColumn updates each non-lifecycle column and proves the
// schema refuses it. The lifecycle status and the write-once task binding remain the only moves.
func TestDryRunPlanImmutabilityCoversEveryColumn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	created, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("immutability-all-columns"))
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	planID := created.Value.ID
	targetKey := domain.PlanTargetsDigest([]domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}})
	otherApprovalID := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	updates := []struct {
		name      string
		statement string
		args      []any
	}{
		{"id", "UPDATE plans SET id = ? WHERE id = ?", []any{testSecondPlan, planID}},
		{"task_type", "UPDATE plans SET task_type = 'systemd.other' WHERE id = ?", []any{planID}},
		{"risk", "UPDATE plans SET risk = 'low' WHERE id = ?", []any{planID}},
		{"fingerprint", "UPDATE plans SET fingerprint = 'sha256:changed' WHERE id = ?", []any{planID}},
		{"targets", `UPDATE plans SET targets = '[{"scope_type":"node","scope_id":"` + testOtherNodeID + `"}]' WHERE id = ?`, []any{planID}},
		{"steps", `UPDATE plans SET steps = '[{"step_id":"other","operation":"systemd.status","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:other"}]' WHERE id = ?`, []any{planID}},
		{"impact", `UPDATE plans SET impact = '{"depth_limit_reached":true}' WHERE id = ?`, []any{planID}},
		{"impact_provenance", `UPDATE plans SET impact_provenance = '{"source":"graph"}' WHERE id = ?`, []any{planID}},
		{"target_key", "UPDATE plans SET target_key = ? WHERE id = ?", []any{targetKey, planID}},
		{"expires_at", "UPDATE plans SET expires_at = '2030-01-01T00:00:00.000000000Z' WHERE id = ?", []any{planID}},
		{"requires_approval", "UPDATE plans SET requires_approval = 0 WHERE id = ?", []any{planID}},
		{"dry_run_only", "UPDATE plans SET dry_run_only = 1 WHERE id = ?", []any{planID}},
		{"created_by_kind", "UPDATE plans SET created_by_kind = 'agent' WHERE id = ?", []any{planID}},
		{"created_by_id", "UPDATE plans SET created_by_id = ? WHERE id = ?", []any{testOtherNodeID, planID}},
		{"created_at", "UPDATE plans SET created_at = '2026-01-01T00:00:00.000000000Z' WHERE id = ?", []any{planID}},
		{"idempotency_key", "UPDATE plans SET idempotency_key = 'another-key' WHERE id = ?", []any{planID}},
		{"approval_id", "UPDATE plans SET approval_id = ? WHERE id = ?", []any{otherApprovalID, planID}},
	}
	for _, update := range updates {
		if _, err := h.store.Database().Writer().ExecContext(ctx, update.statement, update.args...); err == nil {
			t.Errorf("plan column %s was mutable", update.name)
		}
	}

	// task_id is write-once: the first binding is allowed and a second one is refused.
	if _, err := h.store.Database().Writer().ExecContext(ctx,
		"UPDATE plans SET task_id = ? WHERE id = ?", testSecondPlan, planID); err != nil {
		t.Fatalf("first task binding was refused: %v", err)
	}
	if _, err := h.store.Database().Writer().ExecContext(ctx,
		"UPDATE plans SET task_id = ? WHERE id = ?", "cccccccc-dddd-4eee-8fff-aaaaaaaaaaaa", planID); err == nil {
		t.Fatal("a plan was rebound to a second task")
	}

	// The lifecycle remains writable; the immutability rule is not a whole-row UPDATE ban.
	if _, err := h.store.Database().Writer().ExecContext(ctx,
		"UPDATE plans SET status = 'approved' WHERE id = ?", planID); err != nil {
		t.Fatalf("lifecycle update was refused: %v", err)
	}
}

// TestDryRunNewVersionSupersedesOlderPlan proves one task type and target set has one executable
// version: creating the newer plan invalidates the older one and submission of the old plan is
// refused with a structured reason.
func TestDryRunNewVersionSupersedesOlderPlan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newDryRunHarness(t)
	older := createDryRunResourcePlan(t, h, "supersede-old")
	newer := createDryRunResourcePlan(t, h, "supersede-new")
	approveTestPlan(t, h, newer)

	storedOlder, err := h.engine.GetPlan(ctx, planCreator(), older.ID)
	if err != nil {
		t.Fatalf("read older plan: %v", err)
	}
	if storedOlder.Status() != contract.PlanStatusInvalidated {
		t.Fatalf("older plan status = %q, want invalidated", storedOlder.Status())
	}
	if storedOlder.SupersededBy == nil || *storedOlder.SupersededBy != newer.ID {
		t.Fatalf("older plan successor = %v, want %s", storedOlder.SupersededBy, newer.ID)
	}
	if storedOlder.SupersededAt == nil {
		t.Fatal("older plan has no supersession instant")
	}
	if !containsAction(auditActionsForPlan(t, h, older.ID), domain.AuditActionPlanSuperseded) {
		t.Fatal("the older plan was not audited as superseded")
	}
	storedNewer, err := h.engine.GetPlan(ctx, planCreator(), newer.ID)
	if err != nil {
		t.Fatalf("read newer plan: %v", err)
	}
	if storedNewer.Status() != contract.PlanStatusApproved || storedNewer.SupersededBy != nil {
		t.Fatalf("newer plan = status %q successor %v, want approved and unsuperseded",
			storedNewer.Status(), storedNewer.SupersededBy)
	}

	if _, err := h.engine.SubmitTask(ctx, dockerPlanCreator(), older.ID, older.Fingerprint, "dryrun-old-version"); !isAuthCode(err, app.AuthCodePlanNotExecutable) {
		t.Fatalf("old version submit error = %v, want plan_not_executable", err)
	}
	if !hasAuditReason(t, h, older.ID, "plan_superseded") {
		t.Fatal("the superseded refusal was not audited with its reason")
	}
	if _, err := h.engine.SubmitTask(ctx, dockerPlanCreator(), newer.ID, newer.Fingerprint, "dryrun-new-version"); err != nil {
		t.Fatalf("new version submit: %v", err)
	}

	// The successor marker is write-once.
	if _, err := h.store.Database().Writer().ExecContext(ctx,
		"UPDATE plans SET superseded_by = ? WHERE id = ?", testSecondPlan, older.ID); err == nil {
		t.Fatal("a superseded plan was repointed at another successor")
	}
	if _, err := h.store.Database().Writer().ExecContext(ctx,
		"UPDATE plans SET superseded_at = '2030-01-01T00:00:00.000000000Z' WHERE id = ?", older.ID); err == nil {
		t.Fatal("a supersession instant was rewritten")
	}
}

// insertLegacyReadyPlan writes an approved pre-migration row without impact provenance.
func insertLegacyReadyPlan(t *testing.T, h *harness, planID domain.PlanID) {
	t.Helper()
	steps := `[{"step_id":"restart","operation":"` + domain.OperationSystemdRestart + `","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	targets := `[{"scope_type":"node","scope_id":"` + testNodeID + `"}]`
	instant := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	expires := testNow.Add(2 * time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	if _, err := h.store.Database().Writer().ExecContext(context.Background(), `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 dry_run_only, created_by_kind, created_by_id, created_at, expires_at)
		VALUES (?, 'systemd.unit.restart', 'high', 'approved', 'sha256:legacy', ?, ?, '{}', 1, 0,
		        'user', ?, ?, ?)`,
		planID, targets, steps, testUserID, instant, expires); err != nil {
		t.Fatalf("insert legacy plan: %v", err)
	}
}

// insertDryRunFingerprintDriftPlan stores an approved plan whose fingerprint does not match its
// content. It simulates a corrupted or rewritten row that the content trigger could not catch.
func insertDryRunFingerprintDriftPlan(t *testing.T, h *harness) {
	t.Helper()
	steps := `[{"step_id":"restart","operation":"` + domain.OperationSystemdRestart + `","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	targets := `[{"scope_type":"node","scope_id":"` + testNodeID + `"}]`
	instant := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	expires := testNow.Add(2 * time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	provenance := `{"source":"caller","graph_version":"` +
		domain.ImpactSnapshotDigest(domain.ImpactSnapshot{}) + `"}`
	if _, err := h.store.Database().Writer().ExecContext(context.Background(), `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, impact_provenance,
		 requires_approval, created_by_kind, created_by_id, created_at, expires_at)
		VALUES (?, 'systemd.unit.restart', 'high', 'approved', 'sha256:wrong', ?, ?, '{}', ?, 1, 'user', ?, ?, ?)`,
		testPlanID, targets, steps, provenance, testUserID, instant, expires); err != nil {
		t.Fatalf("insert fingerprint-drift plan: %v", err)
	}
}

// eventByAction returns the first audit event with one action.
func eventByAction(events []domain.AuditEvent, action string) *domain.AuditEvent {
	for index := range events {
		if events[index].Action == action {
			return &events[index]
		}
	}
	return nil
}

// hasAuditReason reports whether the plan has an execution-refusal event with the stable reason.
func hasAuditReason(t *testing.T, h *harness, planID domain.PlanID, reason string) bool {
	t.Helper()
	for _, event := range auditEventsForPlan(t, h, planID) {
		if event.Action == domain.AuditActionPlanExecutionRefused && event.Detail["reason_code"] == reason {
			return true
		}
	}
	return false
}
