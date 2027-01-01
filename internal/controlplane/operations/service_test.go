package operations_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	controlplaneagents "github.com/sagehou/FleetOps/internal/controlplane/agents"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/operations"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/harness/fixtures"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

const (
	opUserID     = "11111111-1111-4111-8111-111111111111"
	opNodeID     = "22222222-2222-4222-8222-222222222222"
	opOtherNode  = "33333333-3333-4333-8333-333333333333"
	opAgentID    = "44444444-4444-4444-8444-444444444444"
	opOtherAgent = "55555555-5555-4555-8555-555555555555"
	opGroupID    = "88888888-8888-4888-8888-888888888888"
)

var opNow = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

type opClock struct{ now time.Time }

func (c *opClock) Now() domain.Timestamp { return c.now.UTC() }

// testDenials writes authz.denied through the real audit repository, mirroring the production
// denial recorder the HTTP and MCP adapters use.
type testDenials struct {
	store *sqlitestore.Store
	clock *opClock
}

func (d *testDenials) RecordDenial(ctx context.Context, actor app.Actor, target []domain.ResourceScope, reason string) error {
	eventID, err := idgen.UUID()
	if err != nil {
		return err
	}
	now := d.clock.Now()
	event := domain.AuditEvent{
		ID:          eventID,
		OccurredAt:  now,
		RecordedAt:  now,
		Action:      domain.AuditActionAuthorizationDenied,
		Outcome:     contract.AuditOutcomeDenied,
		Actor:       domain.AuditActor{Principal: actor.Principal, PrincipalKind: actor.Principal.Kind, OwningUserID: actor.OwningUserID},
		Target:      target,
		Transport:   domain.TransportREST,
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile: contract.RedactionProfileStandard, RulesApplied: []contract.RedactionRule{},
			RedactedFields: []string{}, RedactedFieldCount: 0,
		},
		Detail: map[string]any{"reason_code": reason},
	}
	_, err = d.store.Audit().AppendAuditEvent(ctx, event)
	return err
}

type harness struct {
	store   *sqlitestore.Store
	ops     *operations.Service
	plans   *tasks.Service
	audit   *controlplaneaudit.Service
	clock   *opClock
	agent   *controlplaneagents.Service
	ctx     context.Context
	nodeID  domain.NodeID
	other   domain.NodeID
	user    domain.UserID
	agentID domain.AgentIdentityID
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dir, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	clock := &opClock{now: opNow}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatalf("build audit: %v", err)
	}
	taskService, err := tasks.New(tasks.Config{Store: store, AuditTx: auditService, Tx: store, ReadTx: store, Clock: clock})
	if err != nil {
		t.Fatalf("build task service: %v", err)
	}
	agentService, err := controlplaneagents.New(controlplaneagents.Config{Store: store, Clock: clock, TaskRevoker: taskService})
	if err != nil {
		t.Fatalf("build agent service: %v", err)
	}
	operationService, err := operations.New(operations.Config{
		Store: store, Plans: taskService, Clock: clock, Denials: &testDenials{store: store, clock: clock},
	})
	if err != nil {
		t.Fatalf("build operation service: %v", err)
	}
	h := &harness{store: store, ops: operationService, plans: taskService, audit: auditService, clock: clock, agent: agentService, ctx: ctx,
		nodeID: opNodeID, other: opOtherNode, user: opUserID, agentID: opAgentID}
	h.seed(t)
	return h
}

func (h *harness) seed(t *testing.T) {
	t.Helper()
	ctx := h.ctx
	if err := h.store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: opUserID, Username: "op-owner", DisplayName: "Op Owner",
		Status: persistence.UserStatusActive, CreatedAt: opNow, UpdatedAt: opNow,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := h.store.Auth().SetRole(ctx, opUserID, domain.RoleOperator, opUserID, opNow); err != nil {
		t.Fatalf("set owner role: %v", err)
	}
	if err := h.store.Auth().SetScopes(ctx, opUserID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatalf("set owner scopes: %v", err)
	}
	group, err := domain.NewNodeGroup(opGroupID, "op-group", opNow)
	if err != nil {
		t.Fatalf("build group: %v", err)
	}
	if err := h.store.NodeGroups().CreateNodeGroup(ctx, *group); err != nil {
		t.Fatalf("create group: %v", err)
	}
	for _, nodeID := range []domain.NodeID{opNodeID, opOtherNode} {
		node, err := domain.NewNode(nodeID, "op-"+nodeID[:8], opNow)
		if err != nil {
			t.Fatalf("build node: %v", err)
		}
		if nodeID == opNodeID {
			groupID := domain.NodeGroupID(opGroupID)
			node.NodeGroupID = &groupID
		}
		if err := node.ApplyTrigger("enrollment_completed", opNow); err != nil {
			t.Fatalf("activate node: %v", err)
		}
		if err := h.store.Nodes().CreateNode(ctx, *node); err != nil {
			t.Fatalf("create node: %v", err)
		}
	}
	h.setNodeHeartbeat(t, opNow)
	for _, agent := range []struct {
		id     domain.AgentIdentityID
		nodeID domain.NodeID
	}{{opAgentID, opNodeID}, {opOtherAgent, opOtherNode}} {
		identity, err := domain.NewAgentIdentity(agent.id, agent.nodeID, "fingerprint-"+agent.id[:8],
			contract.AgentKeyAlgorithmMLDsaX65, opNow)
		if err != nil {
			t.Fatalf("build agent: %v", err)
		}
		identity.Capabilities = []domain.AgentCapability{
			{Kind: contract.AgentCapabilityKindDockerLifecycle},
			{Kind: contract.AgentCapabilityKindSystemdLifecycle},
		}
		if err := h.store.Agents().CreateAgentIdentity(ctx, *identity, opUserID); err != nil {
			t.Fatalf("create agent: %v", err)
		}
		if err := identity.ApplyTrigger("enrollment_consumed", opNow); err != nil {
			t.Fatalf("activate agent: %v", err)
		}
		if err := h.store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
			t.Fatalf("store active agent: %v", err)
		}
	}
	if err := fixtures.SeedTaskGrants(ctx, h.store.RBAC(), opUserID, opAgentID, opNow,
		domain.PermissionDockerContainerWrite, domain.PermissionSystemdUnitWrite); err != nil {
		t.Fatal(err)
	}
	h.seedResources(t)
}

func (h *harness) seedResources(t *testing.T) {
	t.Helper()
	containerID := resourceid.Container(opNodeID, "container-web-1")
	secondContainerID := resourceid.Container(opNodeID, "container-web-2")
	composeID := resourceid.Service(opNodeID, "shop", "web")
	unitID := resourceid.Unit(opNodeID, "nginx.service")
	protectedID := resourceid.Unit(opNodeID, "ssh.service")
	discoveredID := resourceid.Service(opNodeID, "shop", "db")
	node := opNodeID
	report := domain.InventoryReport{
		BatchID:     "inventory-ops",
		NodeID:      opNodeID,
		AgentID:     opAgentID,
		CollectedAt: opNow,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{
			{ID: containerID, Kind: contract.ResourceKindContainer, NodeID: &node, DisplayName: "web (nginx:latest)",
				Visibility: contract.ResourceVisibilityActive, Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: opNow}},
			{ID: secondContainerID, Kind: contract.ResourceKindContainer, NodeID: &node, DisplayName: "web2 (nginx:latest)",
				Visibility: contract.ResourceVisibilityActive, Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: opNow}},
			{ID: composeID, Kind: contract.ResourceKindComposeService, NodeID: &node, DisplayName: "shop/web",
				DiscoveryState: contract.DiscoveryStateManaged, Visibility: contract.ResourceVisibilityActive,
				Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: opNow}},
			{ID: discoveredID, Kind: contract.ResourceKindComposeService, NodeID: &node, DisplayName: "shop/db",
				DiscoveryState: contract.DiscoveryStateDiscovered, Visibility: contract.ResourceVisibilityActive,
				Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: opNow}},
			{ID: unitID, Kind: contract.ResourceKindSystemdUnit, NodeID: &node, DisplayName: "nginx.service",
				Visibility: contract.ResourceVisibilityActive, Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: opNow}},
			{ID: protectedID, Kind: contract.ResourceKindSystemdUnit, NodeID: &node, DisplayName: "ssh.service",
				Visibility: contract.ResourceVisibilityActive, Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: opNow}},
		},
	}
	if _, err := h.store.Telemetry().ApplyInventoryReport(h.ctx, report, opNow, domain.RelationshipPolicy{}); err != nil {
		t.Fatalf("apply inventory: %v", err)
	}
}

// setNodeHeartbeat writes the node heartbeat the execution preflight reads. CreateNode does not
// accept it, and UpdateNode deliberately leaves it to the telemetry path.
func (h *harness) setNodeHeartbeat(t *testing.T, at time.Time) {
	t.Helper()
	if _, err := h.store.Database().Writer().ExecContext(h.ctx,
		`UPDATE nodes SET last_heartbeat_at = ? WHERE id = ?`,
		at.UTC().Format("2006-01-02T15:04:05.000000000Z"), opNodeID); err != nil {
		t.Fatalf("set node heartbeat: %v", err)
	}
}

// denialEvents returns recorded authz.denied events.
func (h *harness) denialEvents(t *testing.T) []domain.AuditEvent {
	t.Helper()
	action := domain.AuditActionAuthorizationDenied
	events, err := h.store.Audit().ListAuditEvents(h.ctx, persistence.AuditEventFilter{Action: &action}, persistence.Page{Limit: 50})
	if err != nil {
		t.Fatalf("list denial audit events: %v", err)
	}
	return events.Items
}

func (h *harness) owner() app.Actor {
	return app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: opUserID, DisplayName: "Op Owner"},
		Permissions: domain.PermissionsForRole(domain.RoleOwner),
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportREST,
	}
}

func (h *harness) planContainer(t *testing.T) domain.Plan {
	t.Helper()
	target := resourceid.Container(opNodeID, "container-web-1")
	result, err := h.ops.PlanAction(h.ctx, h.owner(), app.ActionPlanInput{
		Operation: domain.OperationDockerRestart,
		NodeID:    opNodeID,
		Targets:   []domain.ResourceScope{{Type: contract.ScopeTypeResource, ID: target}},
	})
	if err != nil {
		t.Fatalf("plan action: %v", err)
	}
	return result.Value
}

func (h *harness) approve(t *testing.T, plan domain.Plan) {
	t.Helper()
	actor := h.owner()
	actor.StepUpMethod = contract.StepUpMethod("totp")
	actor.StepUpAt = h.clock.Now()
	if _, err := h.plans.DecideApproval(h.ctx, actor, plan.ID, domain.DecisionRequest{
		Approve:             true,
		Reason:              "approved for the test",
		ExpectedFingerprint: plan.Fingerprint,
	}); err != nil {
		t.Fatalf("approve plan: %v", err)
	}
}

// TestPlanActionBuildsTheApprovalPipeline covers the whole plan-side contract: an allowlisted
// operation, an observed target, a frozen fingerprint, medium risk and a pending approval.
func TestPlanActionBuildsTheApprovalPipeline(t *testing.T) {
	h := newHarness(t)
	plan := h.planContainer(t)
	if plan.TaskType != domain.OperationDockerRestart {
		t.Fatalf("task type = %q, want %q", plan.TaskType, domain.OperationDockerRestart)
	}
	if !plan.RequiresApproval || plan.Risk != contract.RiskLevelMedium {
		t.Fatalf("risk=%s requires_approval=%t, want medium/pending approval", plan.Risk, plan.RequiresApproval)
	}
	if plan.Status() != contract.PlanStatusProposed {
		t.Fatalf("status = %q, want proposed", plan.Status())
	}
	if plan.Fingerprint == "" || len(plan.Steps) != 1 || len(plan.Targets) != 2 {
		t.Fatalf("plan shape = fingerprint %q steps %d targets %d", plan.Fingerprint, len(plan.Steps), len(plan.Targets))
	}
	if plan.Steps[0].Operation != domain.OperationDockerRestart {
		t.Errorf("step operation = %q", plan.Steps[0].Operation)
	}
	if len(plan.Steps[0].ParameterNames) != 1 || plan.Steps[0].ParameterNames[0] != domain.OperationParameterResourceID {
		t.Errorf("step parameters = %v, want resource_id", plan.Steps[0].ParameterNames)
	}
	if plan.ApprovalID == nil {
		t.Fatal("a medium plan must carry a pending approval")
	}
}

// TestPlanActionRefusesUnknownOperation proves the catalogue is a closed set.
func TestPlanActionRefusesUnknownOperation(t *testing.T) {
	h := newHarness(t)
	target := resourceid.Container(opNodeID, "container-web-1")
	_, err := h.ops.PlanAction(h.ctx, h.owner(), app.ActionPlanInput{
		Operation: "docker.exec",
		NodeID:    opNodeID,
		Targets:   []domain.ResourceScope{{Type: contract.ScopeTypeResource, ID: target}},
	})
	if err == nil {
		t.Fatal("an undeclared operation must be refused")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeValidationFailed {
		t.Fatalf("err = %v, want validation_failed", err)
	}
}

// TestPlanActionRefusesUnobservedTarget keeps a plan from naming a resource nobody observed.
func TestPlanActionRefusesUnobservedTarget(t *testing.T) {
	h := newHarness(t)
	_, err := h.ops.PlanAction(h.ctx, h.owner(), app.ActionPlanInput{
		Operation: domain.OperationDockerRestart,
		NodeID:    opNodeID,
		Targets:   []domain.ResourceScope{{Type: contract.ScopeTypeResource, ID: "99999999-9999-4999-8999-999999999999"}},
	})
	if err == nil {
		t.Fatal("an unobserved target must be refused")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeNotFound {
		t.Fatalf("err = %v, want not_found", err)
	}
}

// TestPlanActionEnforcesNodeScope proves the actor's scope is checked before the target is read.
func TestPlanActionEnforcesNodeScope(t *testing.T) {
	h := newHarness(t)
	otherNode := domain.NodeID(opOtherNode)
	actor := h.owner()
	actor.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: otherNode}}
	target := resourceid.Container(opNodeID, "container-web-1")
	_, err := h.ops.PlanAction(h.ctx, actor, app.ActionPlanInput{
		Operation: domain.OperationDockerRestart,
		NodeID:    opNodeID,
		Targets:   []domain.ResourceScope{{Type: contract.ScopeTypeResource, ID: target}},
	})
	if err == nil {
		t.Fatal("a target outside the actor's node scope must be refused")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePermissionDenied {
		t.Fatalf("err = %v, want permission_denied", err)
	}
	denials := h.denialEvents(t)
	if len(denials) != 1 || denials[0].Detail["reason_code"] != "scope_not_granted" {
		t.Fatalf("denial events = %+v, want one scope_not_granted authz.denied", denials)
	}
	if len(denials[0].Target) != 1 || denials[0].Target[0].ID != opNodeID {
		t.Fatalf("denial target = %+v, want the refused node", denials[0].Target)
	}
}

// TestPermissionDenialsAreAudited covers both service-level permission checks: a caller without
// plans.create cannot plan, and a caller without tasks.operate cannot execute.
func TestPermissionDenialsAreAudited(t *testing.T) {
	h := newHarness(t)
	containerTarget := domain.ResourceScope{Type: contract.ScopeTypeResource, ID: resourceid.Container(opNodeID, "container-web-1")}
	noPlan := h.owner()
	noPlan.Permissions = []domain.Permission{domain.PermissionTasksOperate}
	_, err := h.ops.PlanAction(h.ctx, noPlan, app.ActionPlanInput{
		Operation: domain.OperationDockerRestart, NodeID: opNodeID,
		Targets: []domain.ResourceScope{containerTarget},
	})
	if err == nil {
		t.Fatal("a caller without plans.create must be refused")
	}
	noExecute := h.owner()
	noExecute.Permissions = []domain.Permission{domain.PermissionPlansCreate, domain.PermissionPlansRead}
	_, err = h.ops.ExecuteApprovedAction(h.ctx, noExecute, "plan-any", "sha256:any", "execute-key")
	if err == nil {
		t.Fatal("a caller without tasks.operate must be refused")
	}
	denials := h.denialEvents(t)
	if len(denials) != 2 {
		t.Fatalf("denial events = %d, want 2", len(denials))
	}
	for _, event := range denials {
		if event.Outcome != contract.AuditOutcomeDenied || event.Detail["reason_code"] != "permission_not_granted" {
			t.Fatalf("denial event = %+v", event)
		}
	}
}

// TestPlanActionRefusesProtectedAndUnmanagedTargets covers both server-side safety floors.
func TestPlanActionRefusesProtectedAndUnmanagedTargets(t *testing.T) {
	h := newHarness(t)
	cases := []struct {
		name      string
		operation string
		id        domain.ResourceID
	}{
		{"protected unit", domain.OperationSystemdRestart, resourceid.Unit(opNodeID, "ssh.service")},
		{"discovered compose service", domain.OperationComposeRestart, resourceid.Service(opNodeID, "shop", "db")},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := h.ops.PlanAction(h.ctx, h.owner(), app.ActionPlanInput{
				Operation: testCase.operation,
				NodeID:    opNodeID,
				Targets:   []domain.ResourceScope{{Type: contract.ScopeTypeResource, ID: testCase.id}},
			})
			if err == nil {
				t.Fatal("the target must be refused")
			}
		})
	}
}

// TestPlanActionAcceptsAManagedComposeService proves the stored discovery decision is read back
// and that a human-confirmed project is operable.
func TestPlanActionAcceptsAManagedComposeService(t *testing.T) {
	h := newHarness(t)
	target := resourceid.Service(opNodeID, "shop", "web")
	result, err := h.ops.PlanAction(h.ctx, h.owner(), app.ActionPlanInput{
		Operation: domain.OperationComposeRestart,
		NodeID:    opNodeID,
		Targets:   []domain.ResourceScope{{Type: contract.ScopeTypeResource, ID: target}},
	})
	if err != nil {
		t.Fatalf("plan managed compose service: %v", err)
	}
	if result.Value.TaskType != domain.OperationComposeRestart {
		t.Errorf("task type = %q", result.Value.TaskType)
	}
}

// TestPlanActionBatchesAreChained proves a batch is one ordered chain with one approval.
func TestPlanActionBatchesAreChained(t *testing.T) {
	h := newHarness(t)
	second := resourceid.Unit(opNodeID, "certbot.timer")
	node := opNodeID
	report := domain.InventoryReport{
		BatchID: "inventory-ops-second", NodeID: opNodeID, AgentID: opAgentID, CollectedAt: opNow,
		Platform: domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{{
			ID: second, Kind: contract.ResourceKindSystemdUnit, NodeID: &node, DisplayName: "certbot.timer",
			Visibility: contract.ResourceVisibilityActive,
			Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: opNow},
		}},
	}
	if _, err := h.store.Telemetry().ApplyInventoryReport(h.ctx, report, opNow.Add(time.Minute), domain.RelationshipPolicy{}); err != nil {
		t.Fatalf("seed second unit: %v", err)
	}
	first := resourceid.Unit(opNodeID, "nginx.service")
	result, err := h.ops.PlanAction(h.ctx, h.owner(), app.ActionPlanInput{
		Operation: domain.OperationSystemdRestart,
		NodeID:    opNodeID,
		Targets: []domain.ResourceScope{
			{Type: contract.ScopeTypeResource, ID: second},
			{Type: contract.ScopeTypeResource, ID: first},
		},
	})
	if err != nil {
		t.Fatalf("plan batch: %v", err)
	}
	if len(result.Value.Steps) != 2 {
		t.Fatalf("steps = %d, want 2", len(result.Value.Steps))
	}
	if len(result.Value.Steps[1].DependsOn) != 1 || result.Value.Steps[1].DependsOn[0] != result.Value.Steps[0].StepID {
		t.Fatalf("second step dependencies = %v, want the first step", result.Value.Steps[1].DependsOn)
	}
}

// TestExecuteRequiresApprovalAndBindsOnce covers the execution side of the acceptance rules.
func TestExecuteRequiresApprovalAndBindsOnce(t *testing.T) {
	h := newHarness(t)
	plan := h.planContainer(t)

	_, err := h.ops.ExecuteApprovedAction(h.ctx, h.owner(), plan.ID, plan.Fingerprint, "execute-before-approval")
	if err == nil {
		t.Fatal("an unapproved plan must not execute")
	}

	h.approve(t, plan)
	first, err := h.ops.ExecuteApprovedAction(h.ctx, h.owner(), plan.ID, plan.Fingerprint, "execute-approved-1")
	if err != nil {
		t.Fatalf("execute approved plan: %v", err)
	}
	second, err := h.ops.ExecuteApprovedAction(h.ctx, h.owner(), plan.ID, plan.Fingerprint, "execute-approved-2")
	if err != nil {
		t.Fatalf("duplicate execute: %v", err)
	}
	if first.Value.ID != second.Value.ID || !second.Replayed {
		t.Fatalf("duplicate execution returned task %s (replayed=%t), want the original %s",
			second.Value.ID, second.Replayed, first.Value.ID)
	}
	if first.Value.Type != domain.OperationDockerRestart {
		t.Errorf("task type = %q", first.Value.Type)
	}
	if first.Value.PlanID == nil || *first.Value.PlanID != plan.ID {
		t.Errorf("task plan id = %v, want %s", first.Value.PlanID, plan.ID)
	}
}

// TestExecuteRejectsFingerprintMismatch proves the submitted fingerprint is checked against the
// stored plan before a task exists.
func TestExecuteRejectsFingerprintMismatch(t *testing.T) {
	h := newHarness(t)
	plan := h.planContainer(t)
	h.approve(t, plan)
	_, err := h.ops.ExecuteApprovedAction(h.ctx, h.owner(), plan.ID, "sha256:not-the-plan", "fingerprint-mismatch")
	if err == nil {
		t.Fatal("a mismatched fingerprint must be refused")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePlanFingerprintMismatch {
		t.Fatalf("err = %v, want plan_fingerprint_mismatch", err)
	}
}

// TestOperationPlanAndExecutionAreAudited proves the shared audit chain records the actor,
// targets and result-bearing task transition.
func TestOperationPlanAndExecutionAreAudited(t *testing.T) {
	h := newHarness(t)
	plan := h.planContainer(t)
	h.approve(t, plan)
	task, err := h.ops.ExecuteApprovedAction(h.ctx, h.owner(), plan.ID, plan.Fingerprint, "audit-execute-1")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	events, err := h.store.Audit().ListAuditEvents(h.ctx, persistence.AuditEventFilter{}, persistence.Page{Limit: 50})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	actions := make(map[string]int, len(events.Items))
	for _, event := range events.Items {
		actions[event.Action]++
	}
	for _, expected := range []string{domain.AuditActionPlanCreated, domain.AuditActionApprovalGranted, domain.AuditActionTaskCreated} {
		if actions[expected] == 0 {
			t.Errorf("audit chain has no %s event", expected)
		}
	}
	granted, err := h.store.Tasks().GetTask(h.ctx, task.Value.ID)
	if err != nil || granted.ID != task.Value.ID {
		t.Fatalf("task not readable: %v", err)
	}
}

// TestControlledPlanValidationAlsoAppliesToTheGenericPlanRoute proves the REST plan path cannot
// create a malformed controlled plan that the MCP path would refuse: shape, node and kind are
// validated in CreatePlan itself, not only in the convenience service.
func TestControlledPlanValidationAlsoAppliesToTheGenericPlanRoute(t *testing.T) {
	h := newHarness(t)
	nodeTarget := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: opNodeID}
	step := app.PlanStepInput{
		StepID:        "target-1",
		Operation:     domain.OperationDockerRestart,
		FailurePolicy: contract.TaskStepFailurePolicyStopDependents,
		Parameters:    map[string]any{domain.OperationParameterResourceID: "ignored"},
	}

	_, err := h.plans.CreatePlan(h.ctx, h.owner(), app.PlanInput{
		TaskType: domain.OperationDockerRestart,
		Targets:  []domain.ResourceScope{nodeTarget},
		Steps:    []app.PlanStepInput{step},
	})
	if err == nil {
		t.Fatal("a controlled plan without a resource target must be refused")
	}

	wrongKind := resourceid.Unit(opNodeID, "nginx.service")
	_, err = h.plans.CreatePlan(h.ctx, h.owner(), app.PlanInput{
		TaskType: domain.OperationDockerRestart,
		Targets:  []domain.ResourceScope{nodeTarget, {Type: contract.ScopeTypeResource, ID: wrongKind}},
		Steps: []app.PlanStepInput{{
			StepID:        "target-1",
			Operation:     domain.OperationDockerRestart,
			FailurePolicy: contract.TaskStepFailurePolicyStopDependents,
			Parameters:    map[string]any{domain.OperationParameterResourceID: wrongKind},
		}},
	})
	if err == nil {
		t.Fatal("a controlled plan whose target kind does not match the operation must be refused")
	}
}

// TestApprovedPlanReachesTheAgentExecutorAndAudit is the full chain in one test: operation plan,
// human approval, task binding, Agent claim, typed execution against a fake Engine, structured
// result report and the audit record. It is the evidence that the operation service is an adapter
// over the same plan/task pipeline rather than a parallel execution path.
func TestApprovedPlanReachesTheAgentExecutorAndAudit(t *testing.T) {
	h := newHarness(t)
	plan := h.planContainer(t)
	h.approve(t, plan)
	executed, err := h.ops.ExecuteApprovedAction(h.ctx, h.owner(), plan.ID, plan.Fingerprint, "full-chain-execute")
	if err != nil {
		t.Fatalf("execute approved plan: %v", err)
	}
	owner := domain.UserID(opUserID)
	agentActor := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: opAgentID},
		OwningUserID:   &owner,
		Permissions:    []domain.Permission{domain.PermissionDockerContainerWrite, domain.PermissionSystemdUnitWrite},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindDockerLifecycle, contract.AgentCapabilityKindSystemdLifecycle},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: opNodeID}},
		Transport:      domain.TransportAgent,
	}
	claim, err := h.plans.ClaimTask(h.ctx, agentActor, app.ClaimInput{
		AgentID:               opAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindDockerLifecycle},
	})
	if err != nil {
		t.Fatalf("claim task: %v", err)
	}
	if claim.Task == nil || claim.Attempt == 0 {
		t.Fatalf("claim = %+v, want a leased task", claim)
	}
	if claim.Task.ID != executed.Value.ID {
		t.Fatalf("claimed task = %s, want %s", claim.Task.ID, executed.Value.ID)
	}
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "container-web-1", Name: "web", Status: "running"}}}
	executor, err := agent.NewOperationExecutor(agent.OperationExecutorOptions{
		NodeID:          opNodeID,
		Docker:          docker,
		DockerLifecycle: docker,
		StepTimeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("build executor: %v", err)
	}
	result, steps := executor.Execute(agent.WithWriteConfirmationGate(h.ctx, opsTestGate{}), generatedTaskFromDomain(t, *claim.Task), nil)
	if result.Outcome != string(domain.TaskOutcomeSucceeded) {
		t.Fatalf("executor outcome = %s (%+v)", result.Outcome, result.ExitSummary)
	}
	domainSteps := domainStepsFromGenerated(t, steps)
	stored, err := h.plans.ReportTaskResult(h.ctx, agentActor, app.TaskResultReport{
		TaskID:     claim.Task.ID,
		AgentID:    opAgentID,
		Attempt:    claim.Attempt,
		ReportedAt: h.clock.Now(),
		Result: domain.TaskResult{
			Outcome:        domain.TaskOutcome(result.Outcome),
			CompletedSteps: result.CompletedSteps,
			FailedSteps:    result.FailedSteps,
			ExitSummary:    result.ExitSummary,
		},
		Steps: domainSteps,
	})
	if err != nil {
		t.Fatalf("report result: %v", err)
	}
	if stored.Status() != contract.TaskStatusSucceeded || len(stored.Steps) != 1 || stored.Steps[0].Status() != contract.StepStatusSucceeded {
		t.Fatalf("stored task = %s steps %+v, want succeeded step", stored.Status(), stored.Steps)
	}
	events, err := h.store.Audit().ListAuditEvents(h.ctx, persistence.AuditEventFilter{TaskID: &stored.ID}, persistence.Page{Limit: 20})
	if err != nil {
		t.Fatalf("read task audit: %v", err)
	}
	foundTransition := false
	for _, event := range events.Items {
		if event.Action == domain.AuditActionTaskTransitioned && event.Detail["outcome"] == string(domain.TaskOutcomeSucceeded) {
			foundTransition = true
		}
	}
	if !foundTransition {
		t.Error("the successful task transition is not in the audit chain")
	}
}

func generatedTaskFromDomain(t *testing.T, task domain.Task) generated.Task {
	t.Helper()
	out := generated.Task{ID: generated.TaskID(task.ID), Type: task.Type}
	if task.PlanFingerprint != "" {
		fingerprint := task.PlanFingerprint
		out.PlanFingerprint = &fingerprint
	}
	for _, target := range task.Targets {
		id := target.ID
		out.Targets = append(out.Targets, generated.ResourceScope{
			ScopeType: generated.ScopeType(target.Type),
			ScopeID:   &id,
		})
	}
	for _, step := range task.Steps {
		hash := step.ParametersHash
		out.Steps = append(out.Steps, generated.TaskStep{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      append([]string(nil), step.DependsOn...),
			ParametersHash: &hash,
			FailurePolicy:  generated.TaskStepFailurePolicy(step.FailurePolicy),
			Status:         generated.StepStatusPending,
		})
	}
	return out
}

func domainStepsFromGenerated(t *testing.T, steps []generated.TaskStep) []domain.TaskStep {
	t.Helper()
	out := make([]domain.TaskStep, 0, len(steps))
	for _, step := range steps {
		hydrated, err := domain.HydrateTaskStep(step.StepID, contract.StepStatus(step.Status), step.Operation)
		if err != nil {
			t.Fatalf("hydrate step %s: %v", step.StepID, err)
		}
		hydrated.DependsOn = append([]string(nil), step.DependsOn...)
		hydrated.FailurePolicy = domain.TaskStepFailurePolicy(step.FailurePolicy)
		if step.StartedAt != nil {
			started := *step.StartedAt
			hydrated.StartedAt = &started
		}
		if step.FinishedAt != nil {
			finished := *step.FinishedAt
			hydrated.FinishedAt = &finished
		}
		hydrated.ResultSummary = step.ResultSummary
		out = append(out, *hydrated)
	}
	return out
}

// TestOperationParameterChangeInvalidatesTheApproval proves the step's resource binding is part of
// the fingerprint: a plan for a different target has a different binding and the first approval
// cannot authorize it.
func TestOperationParameterChangeInvalidatesTheApproval(t *testing.T) {
	h := newHarness(t)
	firstTarget := resourceid.Container(opNodeID, "container-web-1")
	secondTarget := resourceid.Container(opNodeID, "container-web-2")
	nodeTarget := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: opNodeID}
	build := func(target domain.ResourceID) domain.Plan {
		result, err := h.plans.CreatePlan(h.ctx, h.owner(), app.PlanInput{
			TaskType: domain.OperationDockerRestart,
			Targets:  []domain.ResourceScope{nodeTarget, {Type: contract.ScopeTypeResource, ID: target}},
			Steps: []app.PlanStepInput{{
				StepID:        "target-1",
				Operation:     domain.OperationDockerRestart,
				FailurePolicy: contract.TaskStepFailurePolicyStopDependents,
				Parameters:    map[string]any{domain.OperationParameterResourceID: target},
			}},
		})
		if err != nil {
			t.Fatalf("create plan for %s: %v", target, err)
		}
		return result.Value
	}
	first := build(firstTarget)
	second := build(secondTarget)
	if first.Fingerprint == second.Fingerprint {
		t.Fatal("a different target binding must change the fingerprint")
	}
	h.approve(t, first)
	if _, err := h.plans.SubmitTask(h.ctx, h.owner(), second.ID, first.Fingerprint, "parameter-mismatch-submit"); err == nil {
		t.Fatal("the first approval fingerprint must not authorize the changed plan")
	}
}

// TestControlledPlanRejectsAParameterValueThatDoesNotMatchTheTarget proves the approval cannot bind
// one resource while the executor resolves another: the raw value is checked before it is hashed.
func TestControlledPlanRejectsAParameterValueThatDoesNotMatchTheTarget(t *testing.T) {
	h := newHarness(t)
	target := resourceid.Container(opNodeID, "container-web-1")
	other := resourceid.Container(opNodeID, "container-web-2")
	nodeTarget := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: opNodeID}
	_, err := h.plans.CreatePlan(h.ctx, h.owner(), app.PlanInput{
		TaskType: domain.OperationDockerRestart,
		Targets:  []domain.ResourceScope{nodeTarget, {Type: contract.ScopeTypeResource, ID: target}},
		Steps: []app.PlanStepInput{{
			StepID:        "target-1",
			Operation:     domain.OperationDockerRestart,
			FailurePolicy: contract.TaskStepFailurePolicyStopDependents,
			Parameters:    map[string]any{domain.OperationParameterResourceID: other},
		}},
	})
	if err == nil {
		t.Fatal("a resource parameter that differs from the target must be refused")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeValidationFailed {
		t.Fatalf("err = %v, want validation_failed", err)
	}
}

// TestExecuteRefusesAnUnknownHeartbeat proves "online state unknown" is treated as offline rather
// than as permission to execute.
func TestExecuteRefusesAnUnknownHeartbeat(t *testing.T) {
	h := newHarness(t)
	plan := h.planContainer(t)
	h.approve(t, plan)
	if _, err := h.store.Database().Writer().ExecContext(h.ctx,
		`UPDATE nodes SET last_heartbeat_at = NULL WHERE id = ?`, opNodeID); err != nil {
		t.Fatalf("clear heartbeat: %v", err)
	}
	_, err := h.ops.ExecuteApprovedAction(h.ctx, h.owner(), plan.ID, plan.Fingerprint, "no-heartbeat-execute")
	if err == nil {
		t.Fatal("a node with no heartbeat must not execute an operation")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeDependencyUnavailable {
		t.Fatalf("err = %v, want dependency_unavailable", err)
	}

	h.setNodeHeartbeat(t, opNow.Add(-11*time.Minute))
	_, err = h.ops.ExecuteApprovedAction(h.ctx, h.owner(), plan.ID, plan.Fingerprint, "stale-heartbeat-execute")
	if err == nil {
		t.Fatal("a node with a stale heartbeat must not execute an operation")
	}
}

// adoptUnit records the #54 management decision directly in the repository. The operations
// service reads the same row, so this is the state an operator's adoption produces.
func (h *harness) adoptUnit(t *testing.T, unitName string) {
	t.Helper()
	resourceID := resourceid.Unit(opNodeID, unitName)
	if _, err := h.store.SystemdAdmin().SetUnitManagement(h.ctx, persistence.SystemdUnitManagement{
		NodeID: opNodeID, ResourceID: resourceID, UnitName: unitName,
		State:     domain.DiscoveryStateManaged,
		UpdatedBy: domain.Principal{Kind: contract.PrincipalKindUser, ID: opUserID},
		UpdatedAt: opNow,
	}); err != nil {
		t.Fatalf("adopt unit: %v", err)
	}
}

// TestAdministrativeSystemdVerbRequiresAdoption proves discovered is not managed for the #54
// vocabulary, while the #21 restart path keeps its existing contract.
func TestAdministrativeSystemdVerbRequiresAdoption(t *testing.T) {
	h := newHarness(t)
	target := resourceid.Unit(opNodeID, "nginx.service")
	_, err := h.ops.PlanAction(h.ctx, h.owner(), app.ActionPlanInput{
		Operation: domain.OperationSystemdEnable, NodeID: opNodeID,
		Targets: []domain.ResourceScope{{Type: contract.ScopeTypeResource, ID: target}},
	})
	if err == nil {
		t.Fatal("an unadopted unit was accepted")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePlanNotExecutable {
		t.Fatalf("err = %v, want plan_not_executable", err)
	}
	h.adoptUnit(t, "nginx.service")
	if _, err := h.ops.PlanAction(h.ctx, h.owner(), app.ActionPlanInput{
		Operation: domain.OperationSystemdEnable, NodeID: opNodeID,
		Targets: []domain.ResourceScope{{Type: contract.ScopeTypeResource, ID: target}},
	}); err != nil {
		t.Fatalf("plan enable after adoption: %v", err)
	}
}

// TestAdministrativeSystemdVerbReachesTheAgentExecutor is the full #54 chain for one fixed verb:
// plan, approval, task, claim, typed adapter call, read-back and result audit.
func TestAdministrativeSystemdVerbReachesTheAgentExecutor(t *testing.T) {
	h := newHarness(t)
	h.adoptUnit(t, "nginx.service")
	target := resourceid.Unit(opNodeID, "nginx.service")
	result, err := h.ops.PlanAction(h.ctx, h.owner(), app.ActionPlanInput{
		Operation: domain.OperationSystemdEnable, NodeID: opNodeID,
		Targets: []domain.ResourceScope{{Type: contract.ScopeTypeResource, ID: target}},
	})
	if err != nil {
		t.Fatalf("plan enable: %v", err)
	}
	plan := result.Value
	h.approve(t, plan)
	executed, err := h.ops.ExecuteApprovedAction(h.ctx, h.owner(), plan.ID, plan.Fingerprint, "enable-execute")
	if err != nil {
		t.Fatalf("execute enable: %v", err)
	}
	owner := domain.UserID(opUserID)
	agentActor := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: opAgentID},
		OwningUserID:   &owner,
		Permissions:    []domain.Permission{domain.PermissionDockerContainerWrite, domain.PermissionSystemdUnitWrite},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: opNodeID}},
		Transport:      domain.TransportAgent,
	}
	claim, err := h.plans.ClaimTask(h.ctx, agentActor, app.ClaimInput{
		AgentID:               opAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	if err != nil || claim.Task == nil {
		t.Fatalf("claim enable: %v %+v", err, claim)
	}
	systemd := &adapters.FakeSystemd{Units: []adapters.UnitState{{
		Name: "nginx.service", Kind: "service", ActiveState: "inactive", UnitFileState: "disabled",
	}}}
	executor, err := agent.NewOperationExecutor(agent.OperationExecutorOptions{
		NodeID:           opNodeID,
		Systemd:          systemd,
		SystemdLifecycle: systemd,
		SystemdScope:     adapters.UnitScope{Patterns: []string{"nginx.*", "certbot.*"}, Limit: 16},
		StepTimeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("build executor: %v", err)
	}
	execution, steps := executor.Execute(agent.WithWriteConfirmationGate(h.ctx, opsTestGate{}), generatedTaskFromDomain(t, *claim.Task), nil)
	if execution.Outcome != string(domain.TaskOutcomeSucceeded) {
		t.Fatalf("outcome = %s (%+v)", execution.Outcome, execution.ExitSummary)
	}
	if len(systemd.LifecycleCalls) != 1 || systemd.LifecycleCalls[0] != "enable:nginx.service" {
		t.Fatalf("lifecycle calls = %v", systemd.LifecycleCalls)
	}
	stored, err := h.plans.ReportTaskResult(h.ctx, agentActor, app.TaskResultReport{
		TaskID: claim.Task.ID, AgentID: opAgentID, Attempt: claim.Attempt, ReportedAt: h.clock.Now(),
		Result: domain.TaskResult{
			Outcome:        domain.TaskOutcome(execution.Outcome),
			CompletedSteps: execution.CompletedSteps, FailedSteps: execution.FailedSteps,
			ExitSummary: execution.ExitSummary,
		},
		Steps: domainStepsFromGenerated(t, steps),
	})
	if err != nil {
		t.Fatalf("report result: %v", err)
	}
	if stored.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("task status = %s", stored.Status())
	}
	if stored.ID != executed.Value.ID {
		t.Fatalf("task id = %s, want %s", stored.ID, executed.Value.ID)
	}
}

// opsTestGate grants the executor a syntactically complete permit; no privileged helper is used.
type opsTestGate struct{}

func (opsTestGate) ConfirmWrite(_ context.Context, request agent.WriteConfirmationRequest) (adapters.WriteConfirmation, error) {
	return adapters.WriteConfirmation{
		ConfirmationID: "test-confirmation", BindingDigest: "sha256:" + strings.Repeat("a", 64),
		ExpiresAt: time.Now().UTC().Add(time.Minute), AuditID: "audit-test",
		Attempt: 1, SubOperation: request.SubOperation, ResourceIDs: request.ResourceIDs,
	}, nil
}
