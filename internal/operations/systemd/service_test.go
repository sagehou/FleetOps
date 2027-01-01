package systemd_test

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
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/harness/fixtures"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/operations/systemd"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

const (
	adminUserID  = "11111111-1111-4111-8111-111111111111"
	adminNodeID  = "22222222-2222-4222-8222-222222222222"
	adminAgentID = "33333333-3333-4333-8333-333333333333"
)

var adminNow = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

type adminClock struct{ now time.Time }

func (c *adminClock) Now() domain.Timestamp { return c.now.UTC() }

type adminDenials struct {
	store *sqlitestore.Store
	clock *adminClock
}

func (d *adminDenials) RecordDenial(ctx context.Context, actor app.Actor, targets []domain.ResourceScope, reason string) error {
	eventID, err := idgen.UUID()
	if err != nil {
		return err
	}
	now := d.clock.Now()
	event := domain.AuditEvent{
		ID: eventID, OccurredAt: now, RecordedAt: now,
		Action: domain.AuditActionAuthorizationDenied, Outcome: contract.AuditOutcomeDenied,
		Actor:  domain.AuditActor{Principal: actor.Principal, PrincipalKind: actor.Principal.Kind, OwningUserID: actor.OwningUserID},
		Target: targets, Transport: domain.TransportREST, Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile: contract.RedactionProfileStandard, RulesApplied: []contract.RedactionRule{},
			RedactedFields: []string{}, RedactedFieldCount: 0,
		},
		Detail: map[string]any{"reason_code": reason},
	}
	_, err = d.store.Audit().AppendAuditEvent(ctx, event)
	return err
}

type adminHarness struct {
	store   *sqlitestore.Store
	service *systemd.Service
	plans   *tasks.Service
	clock   *adminClock
	ctx     context.Context
}

func newAdminHarness(t *testing.T) *adminHarness {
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
	clock := &adminClock{now: adminNow}
	audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatalf("build audit: %v", err)
	}
	plans, err := tasks.New(tasks.Config{Store: store, AuditTx: audit, Tx: store, ReadTx: store, Clock: clock})
	if err != nil {
		t.Fatalf("build task service: %v", err)
	}
	service, err := systemd.New(systemd.Config{
		Store: store, Plans: plans, AuditTx: audit, Clock: clock,
		Denials: &adminDenials{store: store, clock: clock},
	})
	if err != nil {
		t.Fatalf("build systemd admin service: %v", err)
	}
	h := &adminHarness{store: store, service: service, plans: plans, clock: clock, ctx: ctx}
	h.seed(t)
	return h
}

func (h *adminHarness) seed(t *testing.T) {
	t.Helper()
	ctx := h.ctx
	if err := h.store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: adminUserID, Username: "admin-owner", DisplayName: "Admin Owner",
		Status: persistence.UserStatusActive, CreatedAt: adminNow, UpdatedAt: adminNow,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := h.store.Auth().SetRole(ctx, adminUserID, domain.RoleOperator, adminUserID, adminNow); err != nil {
		t.Fatalf("set owner role: %v", err)
	}
	if err := h.store.Auth().SetScopes(ctx, adminUserID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatalf("set owner scopes: %v", err)
	}
	node, err := domain.NewNode(adminNodeID, "node-admin", adminNow)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := node.ApplyTrigger("enrollment_completed", adminNow); err != nil {
		t.Fatalf("activate node: %v", err)
	}
	if err := h.store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	if _, err := h.store.Database().Writer().ExecContext(ctx,
		`UPDATE nodes SET last_heartbeat_at = ? WHERE id = ?`,
		adminNow.UTC().Format("2006-01-02T15:04:05.000000000Z"), adminNodeID); err != nil {
		t.Fatalf("set node heartbeat: %v", err)
	}
	identity, err := domain.NewAgentIdentity(adminAgentID, adminNodeID, "fingerprint-admin",
		contract.AgentKeyAlgorithmMLDsaX65, adminNow)
	if err != nil {
		t.Fatalf("build agent: %v", err)
	}
	identity.Capabilities = []domain.AgentCapability{{Kind: contract.AgentCapabilityKindSystemdLifecycle}}
	if err := h.store.Agents().CreateAgentIdentity(ctx, *identity, adminUserID); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", adminNow); err != nil {
		t.Fatalf("activate agent: %v", err)
	}
	if err := h.store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store active agent: %v", err)
	}
	if err := fixtures.SeedTaskGrants(ctx, h.store.RBAC(), adminUserID, adminAgentID, adminNow,
		domain.PermissionSystemdDropinWrite); err != nil {
		t.Fatal(err)
	}
	nodeID := domain.NodeID(adminNodeID)
	report := domain.InventoryReport{
		BatchID: "inventory-admin", NodeID: adminNodeID, AgentID: adminAgentID, CollectedAt: adminNow,
		Platform: domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{
			{ID: resourceid.Unit(nodeID, "nginx.service"), Kind: contract.ResourceKindSystemdUnit,
				NodeID: &nodeID, DisplayName: "nginx.service", Visibility: contract.ResourceVisibilityActive,
				Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: adminNow}},
			{ID: resourceid.Unit(nodeID, "ssh.service"), Kind: contract.ResourceKindSystemdUnit,
				NodeID: &nodeID, DisplayName: "ssh.service", Visibility: contract.ResourceVisibilityActive,
				Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: adminNow}},
			{ID: resourceid.Unit(nodeID, "ignored.service"), Kind: contract.ResourceKindSystemdUnit,
				NodeID: &nodeID, DisplayName: "ignored.service", Visibility: contract.ResourceVisibilityActive,
				Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery, ObservedAt: adminNow}},
		},
	}
	if _, err := h.store.Telemetry().ApplyInventoryReport(ctx, report, adminNow, domain.RelationshipPolicy{}); err != nil {
		t.Fatalf("apply inventory: %v", err)
	}
}

func (h *adminHarness) actor() app.Actor {
	return app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: adminUserID, DisplayName: "Admin Owner"},
		Permissions: domain.PermissionsForRole(domain.RoleOwner),
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportREST,
	}
}

func (h *adminHarness) unit(name string) (domain.NodeID, domain.ResourceID) {
	return adminNodeID, resourceid.Unit(adminNodeID, name)
}

func (h *adminHarness) adopt(t *testing.T, name string) {
	t.Helper()
	nodeID, resourceID := h.unit(name)
	if _, err := h.service.SetManagement(h.ctx, h.actor(), systemd.ManagementInput{
		NodeID: nodeID, ResourceID: resourceID, State: domain.DiscoveryStateManaged,
	}); err != nil {
		t.Fatalf("adopt %s: %v", name, err)
	}
}

func (h *adminHarness) auditActions(t *testing.T) map[string]int {
	t.Helper()
	events, err := h.store.Audit().ListAuditEvents(h.ctx, persistence.AuditEventFilter{}, persistence.Page{Limit: 100})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	actions := make(map[string]int, len(events.Items))
	for _, event := range events.Items {
		actions[event.Action]++
	}
	return actions
}

// TestDropinPlanningRequiresAdoption proves the discovered default is not manageable.
func TestDropinPlanningRequiresAdoption(t *testing.T) {
	h := newAdminHarness(t)
	nodeID, resourceID := h.unit("nginx.service")
	_, err := h.service.PlanDropin(h.ctx, h.actor(), systemd.DropinPlanInput{
		NodeID: nodeID, ResourceID: resourceID, Name: "10-fleetops.conf",
		Content: "[Service]\nRestart=always\n",
	})
	if err == nil {
		t.Fatal("a discovered unit was accepted")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePlanNotExecutable {
		t.Fatalf("err = %v, want plan_not_executable", err)
	}
}

// TestAdoptionRecordsTheDecisionAndAudit proves the operator decision is durable and chained.
func TestAdoptionRecordsTheDecisionAndAudit(t *testing.T) {
	h := newAdminHarness(t)
	h.adopt(t, "nginx.service")
	nodeID, resourceID := h.unit("nginx.service")
	management, err := h.service.Management(h.ctx, h.actor(), nodeID, resourceID)
	if err != nil {
		t.Fatalf("read management: %v", err)
	}
	if management.State != domain.DiscoveryStateManaged || management.UnitName != "nginx.service" {
		t.Fatalf("management = %+v", management)
	}
	if h.auditActions(t)[domain.AuditActionSystemdManagementChanged] != 1 {
		t.Fatal("the adoption decision is not in the audit chain")
	}
}

// TestIgnoredAndProtectedUnitsCannotBePlanned covers the two refusal paths that must not depend
// on the caller's intent.
func TestIgnoredAndProtectedUnitsCannotBePlanned(t *testing.T) {
	h := newAdminHarness(t)
	nodeID, ignoredID := h.unit("ignored.service")
	if _, err := h.service.SetManagement(h.ctx, h.actor(), systemd.ManagementInput{
		NodeID: nodeID, ResourceID: ignoredID, State: domain.DiscoveryStateIgnored,
	}); err != nil {
		t.Fatalf("ignore unit: %v", err)
	}
	if _, err := h.service.PlanDropin(h.ctx, h.actor(), systemd.DropinPlanInput{
		NodeID: nodeID, ResourceID: ignoredID, Name: "10-fleetops.conf",
		Content: "[Service]\nRestart=always\n",
	}); err == nil {
		t.Fatal("an ignored unit was accepted")
	}

	nodeID, protectedID := h.unit("ssh.service")
	h.adopt(t, "ssh.service")
	if _, err := h.service.PlanDropin(h.ctx, h.actor(), systemd.DropinPlanInput{
		NodeID: nodeID, ResourceID: protectedID, Name: "10-fleetops.conf",
		Content: "[Service]\nRestart=always\n",
	}); err == nil {
		t.Fatal("a protected unit was accepted")
	}
}

// TestDropinPlanBindsTheExactContentToTheTask is the plan-to-task chain: approval, submission
// and the checkpoint the Agent will execute.
func TestDropinPlanBindsTheExactContentToTheTask(t *testing.T) {
	h := newAdminHarness(t)
	h.adopt(t, "nginx.service")
	nodeID, resourceID := h.unit("nginx.service")
	content := "[Service]\nEnvironment=TOKEN=supersecret\nRestart=always\n"
	planned, err := h.service.PlanDropin(h.ctx, h.actor(), systemd.DropinPlanInput{
		NodeID: nodeID, ResourceID: resourceID, Name: "10-fleetops.conf", Content: content,
	})
	if err != nil {
		t.Fatalf("plan drop-in: %v", err)
	}
	if planned.Plan.TaskType != domain.OperationSystemdDropinApply {
		t.Fatalf("task type = %q", planned.Plan.TaskType)
	}
	if len(planned.Plan.Steps) != 1 || len(planned.Plan.Steps[0].ParameterNames) != 4 {
		t.Fatalf("plan step = %+v", planned.Plan.Steps)
	}
	if !strings.Contains(planned.Diff, "+Environment=TOKEN=supersecret") {
		t.Fatalf("diff = %q", planned.Diff)
	}
	h.approve(t, planned.Plan)
	task, err := h.plans.SubmitTask(h.ctx, h.actor(), planned.Plan.ID, planned.Plan.Fingerprint, "dropin-submit")
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if len(task.Value.Steps) != 1 {
		t.Fatalf("task steps = %+v", task.Value.Steps)
	}
	checkpoint, ok := task.Value.Steps[0].Checkpoint["systemd_dropin"].(map[string]any)
	if !ok {
		t.Fatalf("checkpoint = %+v", task.Value.Steps[0].Checkpoint)
	}
	if checkpoint["content"] != content || checkpoint["revision"] != planned.ContentDigest {
		t.Fatalf("checkpoint = %+v", checkpoint)
	}
	actions := h.auditActions(t)
	for _, action := range []string{
		domain.AuditActionSystemdManagementChanged,
		domain.AuditActionSystemdDropinPlanned,
		domain.AuditActionPlanCreated,
		domain.AuditActionTaskCreated,
	} {
		if actions[action] == 0 {
			t.Errorf("audit chain has no %s event", action)
		}
	}
}

// TestDropinReadbackRedactsEnvironment proves the read path masks credential-bearing directives
// while retaining the exact content digest.
func TestDropinReadbackRedactsEnvironment(t *testing.T) {
	h := newAdminHarness(t)
	h.adopt(t, "nginx.service")
	nodeID, resourceID := h.unit("nginx.service")
	planned, err := h.service.PlanDropin(h.ctx, h.actor(), systemd.DropinPlanInput{
		NodeID: nodeID, ResourceID: resourceID, Name: "10-fleetops.conf",
		Content: "[Service]\nEnvironment=TOKEN=supersecret\nRestart=always\n",
	})
	if err != nil {
		t.Fatalf("plan drop-in: %v", err)
	}
	readback, err := h.service.ReadDropin(h.ctx, h.actor(), nodeID, resourceID)
	if err != nil {
		t.Fatalf("read drop-in: %v", err)
	}
	if strings.Contains(readback.Content, "supersecret") {
		t.Fatalf("read-back leaked the environment value: %q", readback.Content)
	}
	if !strings.Contains(readback.Content, "Environment=[redacted]") {
		t.Fatalf("read-back = %q", readback.Content)
	}
	if readback.ContentDigest != planned.ContentDigest {
		t.Fatalf("digest = %q, want %q", readback.ContentDigest, planned.ContentDigest)
	}
}

// TestPermissionDenialIsAudited proves an unauthorized management decision produces a 403-class
// error and an authz.denied record rather than a silent refusal.
func TestPermissionDenialIsAudited(t *testing.T) {
	h := newAdminHarness(t)
	nodeID, resourceID := h.unit("nginx.service")
	actor := h.actor()
	actor.Permissions = []domain.Permission{domain.PermissionResourcesRead}
	_, err := h.service.SetManagement(h.ctx, actor, systemd.ManagementInput{
		NodeID: nodeID, ResourceID: resourceID, State: domain.DiscoveryStateManaged,
	})
	if err == nil {
		t.Fatal("a caller without nodes.write was accepted")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePermissionDenied {
		t.Fatalf("err = %v, want permission_denied", err)
	}
	events, listErr := h.store.Audit().ListAuditEvents(h.ctx, persistence.AuditEventFilter{
		Action: stringPtr(domain.AuditActionAuthorizationDenied),
	}, persistence.Page{Limit: 10})
	if listErr != nil {
		t.Fatalf("list denials: %v", listErr)
	}
	if len(events.Items) != 1 || events.Items[0].Detail["reason_code"] != "permission_not_granted" {
		t.Fatalf("denial events = %+v", events.Items)
	}
}

func (h *adminHarness) approve(t *testing.T, plan domain.Plan) {
	t.Helper()
	actor := h.actor()
	actor.StepUpMethod = contract.StepUpMethod("totp")
	actor.StepUpAt = h.clock.Now()
	if _, err := h.plans.DecideApproval(h.ctx, actor, plan.ID, domain.DecisionRequest{
		Approve: true, Reason: "approved for the test", ExpectedFingerprint: plan.Fingerprint,
	}); err != nil {
		t.Fatalf("approve plan: %v", err)
	}
}

func stringPtr(value string) *string { return &value }

// TestDropinExecutionClosesTheRevisionAndAuditsTheHashes proves the result path writes the
// applied status and the before/after digests, not only a generic task transition.
func TestDropinExecutionClosesTheRevisionAndAuditsTheHashes(t *testing.T) {
	h := newAdminHarness(t)
	h.adopt(t, "nginx.service")
	nodeID, resourceID := h.unit("nginx.service")
	content := "[Service]\nRestart=always\n"
	planned, err := h.service.PlanDropin(h.ctx, h.actor(), systemd.DropinPlanInput{
		NodeID: nodeID, ResourceID: resourceID, Name: "10-fleetops.conf", Content: content,
	})
	if err != nil {
		t.Fatalf("plan drop-in: %v", err)
	}
	h.approve(t, planned.Plan)
	submitted, err := h.plans.SubmitTask(h.ctx, h.actor(), planned.Plan.ID, planned.Plan.Fingerprint, "dropin-execute")
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	owner := domain.UserID(adminUserID)
	agentActor := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: adminAgentID},
		OwningUserID:   &owner,
		Permissions:    []domain.Permission{domain.PermissionSystemdDropinWrite},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: nodeID}},
		Transport:      domain.TransportAgent,
	}
	claim, err := h.plans.ClaimTask(h.ctx, agentActor, app.ClaimInput{
		AgentID:               adminAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	})
	if err != nil || claim.Task == nil {
		t.Fatalf("claim: %v %+v", err, claim)
	}
	systemdFake := &adapters.FakeSystemd{Units: []adapters.UnitState{{
		Name: "nginx.service", Kind: "service", ActiveState: "active", UnitFileState: "enabled",
	}}}
	executor, err := agent.NewOperationExecutor(agent.OperationExecutorOptions{
		NodeID:           nodeID,
		Systemd:          systemdFake,
		SystemdLifecycle: systemdFake,
		SystemdDropin:    systemdFake,
		SystemdScope:     adapters.UnitScope{Patterns: []string{"nginx.*"}, Limit: 16},
		StepTimeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("build executor: %v", err)
	}
	execution, steps := executor.Execute(agent.WithWriteConfirmationGate(h.ctx, dropinTestGate{}), generatedDropinTask(t, *claim.Task), nil)
	if execution.Outcome != string(domain.TaskOutcomeSucceeded) {
		t.Fatalf("outcome = %s (%+v)", execution.Outcome, execution.ExitSummary)
	}
	if _, err := h.plans.ReportTaskResult(h.ctx, agentActor, app.TaskResultReport{
		TaskID: claim.Task.ID, AgentID: adminAgentID, Attempt: claim.Attempt, ReportedAt: h.clock.Now(),
		Result: domain.TaskResult{
			Outcome:        domain.TaskOutcome(execution.Outcome),
			CompletedSteps: execution.CompletedSteps, FailedSteps: execution.FailedSteps,
			ExitSummary: execution.ExitSummary,
		},
		Steps: generatedStepsToDomain(t, steps),
	}); err != nil {
		t.Fatalf("report result: %v", err)
	}
	revision, err := h.store.SystemdAdmin().DropinRevisionForPlan(h.ctx, planned.Plan.ID)
	if err != nil {
		t.Fatalf("read revision: %v", err)
	}
	if revision.Status != "applied" || revision.TaskID == nil || *revision.TaskID != submitted.Value.ID {
		t.Fatalf("revision = %+v", revision)
	}
	events, err := h.store.Audit().ListAuditEvents(h.ctx, persistence.AuditEventFilter{
		Action: stringPtr(domain.AuditActionSystemdDropinApplied),
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list drop-in audit: %v", err)
	}
	if len(events.Items) != 1 {
		t.Fatalf("applied audit events = %d, want 1", len(events.Items))
	}
	detail := events.Items[0].Detail
	if detail["after_sha256"] != planned.ContentDigest || detail["dropin_name"] != "10-fleetops.conf" {
		t.Fatalf("audit detail = %+v", detail)
	}
}

// generatedDropinTask converts the durable task, including its checkpoint, to the wire shape.
func generatedDropinTask(t *testing.T, task domain.Task) generated.Task {
	t.Helper()
	out := generated.Task{ID: generated.TaskID(task.ID), Type: task.Type}
	if task.PlanFingerprint != "" {
		fingerprint := task.PlanFingerprint
		out.PlanFingerprint = &fingerprint
	}
	for _, target := range task.Targets {
		id := target.ID
		out.Targets = append(out.Targets, generated.ResourceScope{
			ScopeType: generated.ScopeType(target.Type), ScopeID: &id,
		})
	}
	for _, step := range task.Steps {
		hash := step.ParametersHash
		out.Steps = append(out.Steps, generated.TaskStep{
			StepID: step.StepID, Operation: step.Operation, ParametersHash: &hash,
			DependsOn:     append([]string(nil), step.DependsOn...),
			FailurePolicy: generated.TaskStepFailurePolicy(step.FailurePolicy),
			Status:        generated.StepStatusPending, Checkpoint: step.Checkpoint,
		})
	}
	return out
}

// generatedStepsToDomain converts the executor's reported steps back to domain values.
func generatedStepsToDomain(t *testing.T, steps []generated.TaskStep) []domain.TaskStep {
	t.Helper()
	out := make([]domain.TaskStep, 0, len(steps))
	for _, step := range steps {
		hydrated, err := domain.HydrateTaskStep(step.StepID, contract.StepStatus(step.Status), step.Operation)
		if err != nil {
			t.Fatalf("hydrate step: %v", err)
		}
		hydrated.DependsOn = append([]string(nil), step.DependsOn...)
		hydrated.FailurePolicy = domain.TaskStepFailurePolicy(step.FailurePolicy)
		hydrated.StartedAt = step.StartedAt
		hydrated.FinishedAt = step.FinishedAt
		hydrated.ResultSummary = step.ResultSummary
		out = append(out, *hydrated)
	}
	return out
}

// dropinTestGate grants the executor a complete permit; the helper is not part of this test.
type dropinTestGate struct{}

func (dropinTestGate) ConfirmWrite(_ context.Context, request agent.WriteConfirmationRequest) (adapters.WriteConfirmation, error) {
	return adapters.WriteConfirmation{
		ConfirmationID: "test-confirmation", BindingDigest: "sha256:" + strings.Repeat("a", 64),
		ExpiresAt: time.Now().UTC().Add(time.Minute), AuditID: "audit-test",
		Attempt: 1, SubOperation: request.SubOperation, ResourceIDs: request.ResourceIDs,
	}, nil
}
