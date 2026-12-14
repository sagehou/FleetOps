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

// createDryRunResourcePlan creates a low-risk, policy-approved plan against one resource.
func createDryRunResourcePlan(t *testing.T, h *harness, key string) domain.Plan {
	t.Helper()
	result, err := h.engine.CreatePlan(context.Background(), planCreator(), app.PlanInput{
		TaskType: "docker.container.inspect",
		Targets: []domain.ResourceScope{{
			Type: contract.ScopeTypeResource,
			ID:   dryRunContainer,
		}},
		Steps: []app.PlanStepInput{{
			StepID:     "inspect",
			Operation:  "docker.container.inspect",
			DependsOn:  []string{},
			Parameters: map[string]any{},
		}},
		IdempotencyKey: "dryrun-plan-" + key,
	})
	if err != nil {
		t.Fatalf("create dry-run resource plan: %v", err)
	}
	return result.Value
}

// createDryRunNodePlan creates a low-risk plan against one node.
func createDryRunNodePlan(t *testing.T, h *harness, key string) domain.Plan {
	t.Helper()
	result, err := h.engine.CreatePlan(context.Background(), planCreator(), app.PlanInput{
		TaskType: "systemd.status",
		Targets: []domain.ResourceScope{{
			Type: contract.ScopeTypeNode,
			ID:   testNodeID,
		}},
		Steps: []app.PlanStepInput{{
			StepID:     "status",
			Operation:  "systemd.status",
			DependsOn:  []string{},
			Parameters: map[string]any{},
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

	changedInput := highRiskPlanInput("dryrun-immutable-two")
	changedInput.Parameters = map[string]any{"mode": "immediate"}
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
	if stored.Fingerprint != first.Value.Fingerprint || stored.Status() != contract.PlanStatusProposed {
		t.Fatalf("the original plan changed: %+v", stored)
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
	addDryRunDependency(t, h)

	_, err := h.engine.SubmitTask(context.Background(), planCreator(), plan.ID, plan.Fingerprint, "dryrun-impact-drift")
	if !isAuthCode(err, app.AuthCodePreconditionFailed) {
		t.Fatalf("error = %v, want precondition_failed", err)
	}
	if !hasAuditReason(t, h, plan.ID, domain.AuditActionPlanExecutionRefused, "impact_snapshot_drift") {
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
	if !hasAuditReason(t, h, testPlanID, domain.AuditActionPlanExecutionRefused, "plan_fingerprint_drift") {
		t.Fatal("the fingerprint drift refusal was not audited with its reason")
	}
}

// TestDryRunExecutionRefusesTargetDrift proves a target that stopped being executable is refused.
func TestDryRunExecutionRefusesTargetDrift(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newDryRunHarness(t)
	plan := createDryRunNodePlan(t, h, "target-drift")

	node, err := h.store.Nodes().GetNode(ctx, testNodeID)
	if err != nil {
		t.Fatalf("read node: %v", err)
	}
	if err := node.ApplyTrigger("retired", h.clock.Now()); err != nil {
		t.Fatalf("retire node: %v", err)
	}
	if err := h.store.Nodes().UpdateNodeStatus(ctx, *node); err != nil {
		t.Fatalf("store retired node: %v", err)
	}

	_, err = h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "dryrun-target-drift")
	if !isAuthCode(err, app.AuthCodePreconditionFailed) {
		t.Fatalf("error = %v, want precondition_failed", err)
	}
	if !hasAuditReason(t, h, plan.ID, domain.AuditActionPlanExecutionRefused, "plan_target_drift") {
		t.Fatal("the target drift refusal was not audited with its reason")
	}
}

// TestDryRunExecutionChecksAreAudited proves the frozen impact version travels with a successful
// submission and a refusal is a denied audit event.
func TestDryRunExecutionChecksAreAudited(t *testing.T) {
	t.Parallel()
	h := newDryRunHarness(t)
	plan := createDryRunResourcePlan(t, h, "audit")

	if _, err := h.engine.SubmitTask(context.Background(), planCreator(), plan.ID, plan.Fingerprint, "dryrun-audit-submit"); err != nil {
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
	node, err := h.store.Nodes().GetNode(context.Background(), testNodeID)
	if err != nil {
		t.Fatalf("read node: %v", err)
	}
	if err := node.ApplyTrigger("retired", h.clock.Now()); err != nil {
		t.Fatalf("retire node: %v", err)
	}
	if err := h.store.Nodes().UpdateNodeStatus(context.Background(), *node); err != nil {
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

// insertDryRunFingerprintDriftPlan stores an approved plan whose fingerprint does not match its
// content. It simulates a corrupted or rewritten row that the content trigger could not catch.
func insertDryRunFingerprintDriftPlan(t *testing.T, h *harness) {
	t.Helper()
	steps := `[{"step_id":"restart","operation":"systemd.restart","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	targets := `[{"scope_type":"node","scope_id":"` + testNodeID + `"}]`
	instant := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	expires := testNow.Add(2 * time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	provenance := `{"source":"caller","graph_version":"` +
		domain.ImpactSnapshotDigest(domain.ImpactSnapshot{}) + `"}`
	if _, err := h.store.Database().Writer().ExecContext(context.Background(), `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, impact_provenance,
		 requires_approval, created_by_kind, created_by_id, created_at, expires_at)
		VALUES (?, 'systemd.restart', 'high', 'approved', 'sha256:wrong', ?, ?, '{}', ?, 1, 'user', ?, ?, ?)`,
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

// hasAuditReason reports whether the plan has a refusal event with the stable reason.
func hasAuditReason(t *testing.T, h *harness, planID domain.PlanID, action, reason string) bool {
	t.Helper()
	for _, event := range auditEventsForPlan(t, h, planID) {
		if event.Action == action && event.Detail["reason_code"] == reason {
			return true
		}
	}
	return false
}
