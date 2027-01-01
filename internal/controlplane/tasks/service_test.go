package tasks_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneagents "github.com/sagehou/FleetOps/internal/controlplane/agents"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Fixed identifiers keep a failure message actionable and satisfy the schema's UUID shape.
const (
	testUserID            = "11111111-1111-4111-8111-111111111111"
	testNodeID            = "22222222-2222-4222-8222-222222222222"
	testOtherNodeID       = "33333333-3333-4333-8333-333333333333"
	testAgentID           = "44444444-4444-4444-8444-444444444444"
	testOtherAgent        = "55555555-5555-4555-8555-555555555555"
	testPlanID            = "66666666-6666-4666-8666-666666666666"
	testSecondPlan        = "77777777-7777-4777-8777-777777777777"
	testNodeGroup         = "88888888-8888-4888-8888-888888888888"
	testFingerprint       = "sha256:task-engine-service"
	testSystemdResource   = "task-fixture-systemd-unit"
	testUnitWriterRole    = "f0000000-0000-4000-8000-000000000001"
	testPackageWriterRole = "f0000000-0000-4000-8000-000000000002"
	testDockerWriterRole  = "f0000000-0000-4000-8000-000000000003"
	testReloadWriterRole  = "f0000000-0000-4000-8000-000000000004"
)

// testNow is the fixed epoch for the service tests.
var testNow = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

// testClock is a mutable clock so a test can advance past a lease without sleeping.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

// Now implements domain.Clock.
func (c *testClock) Now() domain.Timestamp {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now.UTC()
}

// Advance moves the clock forward.
func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// harness is the wired service, store and clock a test drives.
type harness struct {
	store  *sqlitestore.Store
	engine *tasks.Service
	clock  *testClock
	events *tasks.Broker
}

// newHarness opens a migrated store and wires the real audit service and Task Engine.
//
// Nothing is faked: the audit chain is the production one, so "the state change and its audit
// record commit together" is exercised against the component that enforces it.
func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWith(t, nil)
}

// newHarnessWith builds the same real engine with a test-specific configuration.
func newHarnessWith(t *testing.T, configure func(*tasks.Config)) *harness {
	t.Helper()
	store := newTaskTestStore(t)
	clock := &testClock{now: testNow}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	events := tasks.NewBroker(64)
	t.Cleanup(events.Close)
	cfg := tasks.Config{
		Store:   store,
		AuditTx: auditService,
		Tx:      store,
		ReadTx:  store,
		Clock:   clock,
		Events:  events,
	}
	if configure != nil {
		configure(&cfg)
	}
	engine, err := tasks.New(cfg)
	if err != nil {
		t.Fatalf("build task engine: %v", err)
	}
	h := &harness{store: store, engine: engine, clock: clock, events: events}
	h.seed(t)
	return h
}

// seed creates the account, group, two nodes and two Agent identities the tests need.
func (h *harness) seed(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if err := h.store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: testUserID, Username: "task-operator", DisplayName: "Task Operator",
		Status: persistence.UserStatusActive, CreatedAt: testNow, UpdatedAt: testNow,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := h.store.Auth().SetRole(ctx, testUserID, domain.RoleOperator, testUserID, testNow); err != nil {
		t.Fatalf("set owner role: %v", err)
	}
	if err := h.store.Auth().SetScopes(ctx, testUserID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatalf("set owner scopes: %v", err)
	}
	ensureTestHostPermission(t, h, domain.PermissionSystemdUnitWrite)
	ensureTestHostPermission(t, h, domain.PermissionPackageUpgrade)
	group, err := domain.NewNodeGroup(testNodeGroup, "task-service-group", testNow)
	if err != nil {
		t.Fatalf("build group: %v", err)
	}
	if err := h.store.NodeGroups().CreateNodeGroup(ctx, *group); err != nil {
		t.Fatalf("create group: %v", err)
	}
	for _, node := range []struct {
		id    string
		group bool
	}{{testNodeID, true}, {testOtherNodeID, false}} {
		hydrated, buildErr := domain.NewNode(node.id, "node-"+node.id[len(node.id)-4:], testNow)
		if buildErr != nil {
			t.Fatalf("build node: %v", buildErr)
		}
		if node.group {
			groupID := testNodeGroup
			hydrated.NodeGroupID = &groupID
		}
		if err := hydrated.ApplyTrigger("enrollment_completed", testNow); err != nil {
			t.Fatalf("activate node: %v", err)
		}
		if err := h.store.Nodes().CreateNode(ctx, *hydrated); err != nil {
			t.Fatalf("create node: %v", err)
		}
	}
	for index, agent := range []struct {
		id      string
		capkind domain.AgentCapabilityKind
	}{
		{testAgentID, contract.AgentCapabilityKindSystemdLifecycle},
		{testOtherAgent, contract.AgentCapabilityKindSystemdLifecycle},
	} {
		nodeID := testNodeID
		if index == 1 {
			nodeID = testOtherNodeID
		}
		identity, buildErr := domain.NewAgentIdentity(agent.id, nodeID, "fingerprint-"+agent.id[len(agent.id)-4:],
			contract.AgentKeyAlgorithmMLDsaX65, testNow)
		if buildErr != nil {
			t.Fatalf("build agent: %v", buildErr)
		}
		if err := identity.ApplyTrigger("enrollment_consumed", testNow); err != nil {
			t.Fatalf("activate agent: %v", err)
		}
		identity.Capabilities = []domain.AgentCapability{{Kind: agent.capkind}}
		if err := h.store.Agents().CreateAgentIdentity(ctx, *identity, testUserID); err != nil {
			t.Fatalf("create agent: %v", err)
		}
		if err := h.store.RBAC().SetAgentPermissionGrants(ctx, agent.id,
			[]domain.Permission{domain.PermissionSystemdUnitWrite}, testUserID, testNow); err != nil {
			t.Fatalf("grant agent host write: %v", err)
		}
	}
	h.seedTaskResources(t)
}

// seedTaskResources prepares the observed resources and heartbeats the package and controlled
// write fixtures need. Package submissions require a recent heartbeat and existing package rows;
// controlled operation plans require their concrete target resource.
func (h *harness) seedTaskResources(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	observed := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	for _, name := range []string{"nginx", "redis"} {
		id := corepackages.PackageResourceID(domain.NodeID(testNodeID), name, "amd64")
		if _, err := h.store.Database().Writer().ExecContext(ctx, `INSERT INTO resources
			(id, kind, node_id, display_name, visibility, provenance_source,
			 provenance_observed_at, updated_at)
			VALUES (?, 'package', ?, ?, 'active', 'agent_discovery', ?, ?)`,
			id, testNodeID, name, observed, observed); err != nil {
			t.Fatalf("seed package resource %s: %v", name, err)
		}
	}
	if _, err := h.store.Database().Writer().ExecContext(ctx, `INSERT INTO resources
		(id, kind, node_id, display_name, visibility, provenance_source,
		 provenance_observed_at, updated_at)
		VALUES (?, 'systemd_unit', ?, 'task-fixture.service', 'active', 'agent_discovery', ?, ?)`,
		testSystemdResource, testNodeID, observed, observed); err != nil {
		t.Fatalf("seed systemd resource: %v", err)
	}
	if _, err := h.store.Database().Writer().ExecContext(ctx,
		`UPDATE nodes SET last_heartbeat_at = ?`, observed); err != nil {
		t.Fatalf("seed node heartbeats: %v", err)
	}
}

// testHostWriteRole maps each host write used by these fixtures to one exact custom role.
func testHostWriteRole(permission domain.Permission) (domain.CustomRoleID, string) {
	switch permission {
	case domain.PermissionSystemdUnitWrite:
		return testUnitWriterRole, "task-unit-writer"
	case domain.PermissionPackageUpgrade:
		return testPackageWriterRole, "task-package-upgrader"
	case domain.PermissionDockerContainerWrite:
		return testDockerWriterRole, "task-container-writer"
	case domain.PermissionSystemdDaemonReload:
		return testReloadWriterRole, "task-daemon-reloader"
	default:
		panic("unsupported fixture host write permission: " + string(permission))
	}
}

// ensureTestHostPermission grants one exact host write to the fixture owner through a persistent
// custom role. The role contains only that permission; no test receives an administrator preset.
func ensureTestHostPermission(t *testing.T, h *harness, permission domain.Permission) {
	t.Helper()
	ctx := context.Background()
	roleID, roleName := testHostWriteRole(permission)
	if _, err := h.store.RBAC().GetCustomRole(ctx, roleID); errors.Is(err, persistence.ErrNotFound) {
		role := domain.CustomRole{
			ID:          roleID,
			Name:        roleName,
			Permissions: []domain.Permission{permission},
			CreatedAt:   testNow,
			UpdatedAt:   testNow,
			CreatedBy:   testUserID,
		}
		if err := h.store.RBAC().CreateCustomRole(ctx, role); err != nil {
			t.Fatalf("create fixture role %s: %v", roleName, err)
		}
	} else if err != nil {
		t.Fatalf("read fixture role %s: %v", roleName, err)
	}
	roles, err := h.store.RBAC().ListUserCustomRoles(ctx, testUserID)
	if err != nil {
		t.Fatalf("list fixture user roles: %v", err)
	}
	ids := make([]domain.CustomRoleID, 0, len(roles)+1)
	found := false
	for _, role := range roles {
		ids = append(ids, role.ID)
		if role.ID == roleID {
			found = true
		}
	}
	if found {
		return
	}
	ids = append(ids, roleID)
	if err := h.store.RBAC().SetUserCustomRoles(ctx, testUserID, ids, testUserID, testNow); err != nil {
		t.Fatalf("bind fixture role %s: %v", roleName, err)
	}
}

// clearTestUserCustomRoles removes every custom-role binding from the fixture owner while leaving
// the account role and scopes intact. Tests use it to isolate the exact host write under test.
func clearTestUserCustomRoles(t *testing.T, h *harness) {
	t.Helper()
	if err := h.store.RBAC().SetUserCustomRoles(context.Background(), testUserID, nil, testUserID, testNow); err != nil {
		t.Fatalf("clear fixture custom roles: %v", err)
	}
}

// ensureTestOperationPermission grants the persistent creator permission required by one frozen
// operation. Unregistered operations cannot be granted and are left for the refusal path.
func ensureTestOperationPermission(t *testing.T, h *harness, operation string) {
	t.Helper()
	permission, _, known := domain.HostWriteRequirement(operation)
	if !known {
		return
	}
	ensureTestHostPermission(t, h, permission)
}

// fixtureOperatorPermissions adds only the exact host writes used by the default task fixtures
// to the Operator preset. Tests that override the actor still run against the persistent grants.
func fixtureOperatorPermissions() []domain.Permission {
	permissions := domain.PermissionsForRole(domain.RoleOperator)
	permissions = append(permissions, domain.PermissionSystemdUnitWrite, domain.PermissionPackageUpgrade)
	return permissions
}

// operator builds an instance-scoped human actor with the task permissions and fixture host writes.
func operator() app.Actor {
	return app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID, DisplayName: "Task Operator"},
		Role:        domain.RoleOperator,
		Permissions: fixtureOperatorPermissions(),
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportREST,
	}
}

// dockerPlanCreator adds only the exact container host write to the Operator preset.
func dockerPlanCreator() app.Actor {
	actor := operator()
	actor.Permissions = append(domain.PermissionsForRole(domain.RoleOperator), domain.PermissionDockerContainerWrite)
	return actor
}

// adminActor builds a resolved Administrator actor for grants and revocations that require
// agents.manage rather than host write authority.
func adminActor() app.Actor {
	return app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID, DisplayName: "Task Admin"},
		Role:        domain.RoleAdmin,
		Permissions: domain.PermissionsForRole(domain.RoleAdmin),
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportREST,
	}
}

// agentActor builds the authenticated Agent principal for one of the seeded identities.
//
// The parameter stays even though every current caller passes the first Agent: the second seeded
// identity is what proves a claim cannot be made on another Agent's behalf, and a helper that
// hard-coded the first id could not express that.
//
//nolint:unparam // the identity is the point of the helper; see above.
func agentActor(agentID string) app.Actor {
	owner := domain.UserID(testUserID)
	return app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: agentID},
		OwningUserID:   &owner,
		Permissions:    []domain.Permission{domain.PermissionSystemdUnitWrite},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
		Transport:      domain.TransportAgent,
	}
}

// resolvedAgentActor loads the Agent's effective persisted grants instead of a hand-written actor.
func resolvedAgentActor(t *testing.T, h *harness) app.Actor {
	t.Helper()
	ctx := context.Background()
	identity, err := h.store.Agents().GetAgentIdentity(ctx, testAgentID)
	if err != nil {
		t.Fatalf("read Agent %s: %v", testAgentID, err)
	}
	actor, err := controlplaneagents.CurrentAgentGrants(ctx, h.store, identity)
	if err != nil {
		t.Fatalf("resolve Agent %s grants: %v", testAgentID, err)
	}
	actor.Transport = domain.TransportAgent
	return actor
}

// planFixtureScope mirrors the stored plan-target JSON for the raw-plan fixture.
type planFixtureScope struct {
	Type domain.ScopeType `json:"scope_type"`
	ID   string           `json:"scope_id"`
}

// planFixtureStep mirrors the stored plan-step JSON for the raw-plan fixture.
type planFixtureStep struct {
	StepID         string                       `json:"step_id"`
	Operation      string                       `json:"operation"`
	DependsOn      []string                     `json:"depends_on"`
	FailurePolicy  domain.TaskStepFailurePolicy `json:"failure_policy"`
	ParametersHash string                       `json:"parameters_hash"`
	Reversible     bool                         `json:"reversible"`
	Parameters     []string                     `json:"parameters"`
}

// executablePlanFixture builds the content and fingerprint a raw executable plan row must carry.
//
// The fixture is policy-approved (no approval row) and has an explicit empty impact snapshot with
// its provenance. A raw row without that provenance is a legacy row and is refused at execution.
func planFixture(t *testing.T, taskType, targetsJSON, stepsJSON string) (string, string, string) {
	t.Helper()
	var rawTargets []planFixtureScope
	if err := json.Unmarshal([]byte(targetsJSON), &rawTargets); err != nil {
		t.Fatalf("decode fixture targets: %v", err)
	}
	targets := make([]domain.ResourceScope, 0, len(rawTargets))
	for _, target := range rawTargets {
		targets = append(targets, domain.ResourceScope{Type: target.Type, ID: target.ID})
	}
	var steps []planFixtureStep
	if err := json.Unmarshal([]byte(stepsJSON), &steps); err != nil {
		t.Fatalf("decode fixture steps: %v", err)
	}
	plan := &domain.Plan{
		TaskType:         taskType,
		Risk:             contract.RiskLevelHigh,
		Targets:          targets,
		RequiresApproval: false,
		DryRunOnly:       false,
		Impact:           domain.ImpactSnapshot{},
	}
	for _, step := range steps {
		plan.Steps = append(plan.Steps, domain.PlanStep{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      step.DependsOn,
			FailurePolicy:  step.FailurePolicy,
			ParametersHash: step.ParametersHash,
			ParameterNames: step.Parameters,
			Reversible:     step.Reversible,
		})
	}
	plan.TargetKey = domain.PlanTargetsDigest(targets)
	fingerprint, err := domain.PlanFingerprint(plan)
	if err != nil {
		t.Fatalf("fingerprint fixture plan: %v", err)
	}
	provenance := domain.PlanImpactProvenance{
		Source:       domain.PlanImpactSourceEmpty,
		GraphVersion: domain.ImpactSnapshotDigest(domain.ImpactSnapshot{}),
	}
	encoded, err := json.Marshal(struct {
		Source       string `json:"source"`
		GraphVersion string `json:"graph_version"`
	}{Source: string(provenance.Source), GraphVersion: provenance.GraphVersion})
	if err != nil {
		t.Fatalf("encode fixture provenance: %v", err)
	}
	return fingerprint, plan.TargetKey, string(encoded)
}

// executablePlanFixture builds the exact systemd restart row used by the Task Engine tests.
func executablePlanFixture(t *testing.T, targetsJSON, stepsJSON string) (string, string, string) {
	t.Helper()
	return planFixture(t, domain.OperationSystemdRestart, targetsJSON, stepsJSON)
}

// insertPlan writes an approved plan row. Plan creation is #25/#42's work, so the test writes the
// row the Task Engine binds to instead of pretending to plan.
func (h *harness) insertPlan(t *testing.T, planID string, status string, targets string) {
	t.Helper()
	steps := `[{"step_id":"restart","operation":"` + domain.OperationSystemdRestart + `","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	h.insertPlanWithOperation(t, planID, status, domain.OperationSystemdRestart, targets, steps)
}

// insertPlanWithSteps writes an approved plan row with an explicit step list.
//
// It exists so a test can build a plan whose steps violate the declared schema; the default
// fixture always produces a valid one.
func (h *harness) insertPlanWithSteps(t *testing.T, planID, steps string) {
	t.Helper()
	h.insertPlanWithOperation(t, planID, "approved", domain.OperationSystemdRestart, "", steps)
}

// insertPlanWithOperation writes one raw plan row together with its exact task type and steps.
func (h *harness) insertPlanWithOperation(t *testing.T, planID, status, taskType, targets, steps string) {
	t.Helper()
	instant := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	expires := testNow.Add(2 * time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	if targets == "" {
		targets = `[{"scope_type":"node","scope_id":"` + testNodeID + `"}]`
	}
	fingerprint, targetKey, provenance := planFixture(t, taskType, targets, steps)
	if _, err := h.store.Database().Writer().ExecContext(context.Background(), `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 dry_run_only, created_by_kind, created_by_id, created_at, expires_at, target_key,
		 impact_provenance)
		VALUES (?, ?, 'high', ?, ?, ?, ?, '{}', 0, 0, 'user', ?, ?, ?, ?, ?)`,
		planID, taskType, status, fingerprint, targets, steps, testUserID, instant, expires, targetKey,
		provenance); err != nil {
		t.Fatalf("insert plan %s: %v", planID, err)
	}
}

// packagePlanInput builds a valid package.upgrade plan input for one node, package names and
// candidate version. It reuses the production parameter builder so every fixture is executable.
func packagePlanInput(key, candidateVersion string, names ...string) app.PlanInput {
	updates := make([]domain.PackageUpdate, 0, len(names))
	for _, name := range names {
		updates = append(updates, domain.PackageUpdate{
			Name: name, Architecture: "amd64", CurrentVersion: "1.0",
			CandidateVersion: candidateVersion, Repository: "Ubuntu:24.04/noble-updates",
			Security: false, SecuritySource: "none", Kind: domain.PackageUpdateKindApplication,
		})
	}
	normalized, err := domain.NormalizePackageUpdates(updates)
	if err != nil {
		panic("build fixture package updates: " + err.Error())
	}
	state := domain.PackageUpdateState{
		NodeID:  testNodeID,
		Manager: "apt",
		Distribution: domain.PackageDistribution{
			ID: "ubuntu", Version: "24.04", Like: []string{"debian"},
		},
		Supported:   true,
		State:       domain.PackageAvailabilityAvailable,
		Detail:      "collected",
		CollectedAt: testNow.Add(-time.Hour),
		ReceivedAt:  testNow.Add(-time.Hour + time.Minute),
		Updates:     normalized,
		Disk:        domain.PackageDisk{Known: true, Path: "/", FreeBytes: 10 << 30, TotalBytes: 40 << 30},
	}
	parameters, err := corepackages.StepParameters(state, normalized)
	if err != nil {
		panic("build fixture package parameters: " + err.Error())
	}
	targets := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
	for _, update := range normalized {
		targets = append(targets, domain.ResourceScope{
			Type: contract.ScopeTypeResource,
			ID:   corepackages.PackageResourceID(testNodeID, update.Name, update.Architecture),
		})
	}
	return app.PlanInput{
		TaskType: corepackages.TaskTypePackageUpgrade,
		Targets:  targets,
		Steps: []app.PlanStepInput{{
			StepID:     corepackages.StepIDPackageBatch,
			Operation:  corepackages.OperationPackageUpgrade,
			DependsOn:  []string{},
			Parameters: parameters,
		}},
		IdempotencyKey: key,
	}
}

// planFingerprint reads the fingerprint stored for a raw plan fixture.
func (h *harness) planFingerprint(t *testing.T, planID string) string {
	t.Helper()
	stored, err := h.store.Tasks().GetStoredPlan(context.Background(), planID)
	if err != nil {
		t.Fatalf("read plan fingerprint: %v", err)
	}
	return stored.Fingerprint
}

// mustSubmit submits a plan and fails the test on error.
//
// A plan whose steps violate the schema is still a *storable* plan (plan creation is #25/#42's),
// so the task can be created and the refusal has to come from the claim.
func mustSubmit(t *testing.T, h *harness, planID string) domain.Task {
	t.Helper()
	result, err := h.engine.SubmitTask(context.Background(), operator(), planID, h.planFingerprint(t, planID), "submit-"+planID)
	if err != nil {
		t.Fatalf("submit task: %v", err)
	}
	return result.Value
}

// submit creates the task for an approved plan.
func (h *harness) submit(t *testing.T, planID string) domain.Task {
	t.Helper()
	result, err := h.engine.SubmitTask(context.Background(), operator(), planID, h.planFingerprint(t, planID), "submit-"+planID)
	if err != nil {
		t.Fatalf("submit task: %v", err)
	}
	return result.Value
}

// approveTestPlan records a fresh human approval for a fixture plan.
func approveTestPlan(t *testing.T, h *harness, plan domain.Plan) {
	t.Helper()
	if _, err := h.engine.DecideApproval(context.Background(), planApprover(testNow), plan.ID,
		domain.DecisionRequest{Approve: true, ExpectedFingerprint: plan.Fingerprint}); err != nil {
		t.Fatalf("approve fixture plan %s: %v", plan.ID, err)
	}
}

// auditEvents returns the stored audit events for one task.
func (h *harness) auditEvents(t *testing.T, taskID domain.TaskID) []domain.AuditEvent {
	t.Helper()
	result, err := h.store.Audit().ListAuditEvents(context.Background(), persistence.AuditEventFilter{TaskID: &taskID}, persistence.Page{Limit: 100})
	if err != nil {
		t.Fatalf("list audit events: %v", err)
	}
	return result.Items
}

// TestIllegalTransitionsAreRefused proves the engine cannot be driven through an undeclared edge.
//
// Every refusal here is a request an adapter could plausibly make: report a result for a task no
// Agent holds, apply a result twice in different states, cancel something already finished. Each
// must fail with a stable error rather than write a state the machine never declares.
func TestIllegalTransitionsAreRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)

	// A result for a task no Agent has claimed: there is no edge from `approved` to a result.
	if _, err := h.engine.ReportTaskResult(ctx, agentActor(testAgentID), app.TaskResultReport{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1,
		Result: domain.TaskResult{Outcome: domain.TaskOutcomeSucceeded},
	}); err == nil {
		t.Fatalf("a result for an unclaimed task must be refused")
	}

	// A progress report for a task no Agent holds is refused for the same reason.
	if _, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 10,
	}); err == nil {
		t.Fatalf("progress for an unheld task must be refused")
	}

	// A human principal cannot report as an Agent, even with the operate permission.
	if _, err := h.engine.ReportTaskResult(ctx, operator(), app.TaskResultReport{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1,
		Result: domain.TaskResult{Outcome: domain.TaskOutcomeSucceeded},
	}); err == nil {
		t.Fatalf("a human principal must not report an Agent result")
	}

	// A result with no attempt is refused: without it the report cannot be made idempotent.
	if _, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, err := h.engine.ReportTaskResult(ctx, agentActor(testAgentID), app.TaskResultReport{
		TaskID: task.ID, AgentID: testAgentID,
		Result: domain.TaskResult{Outcome: domain.TaskOutcomeSucceeded},
	}); err == nil {
		t.Fatalf("a result with no attempt must be refused")
	}

	// An undeclared outcome is refused before it reaches the state machine.
	if _, err := h.engine.ReportTaskResult(ctx, agentActor(testAgentID), app.TaskResultReport{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1,
		Result: domain.TaskResult{Outcome: "invented"},
	}); err == nil {
		t.Fatalf("an undeclared outcome must be refused")
	}

	// A finished task accepts no further transition, and a duplicate success is acknowledged
	// without being applied twice.
	done, err := h.engine.ReportTaskResult(ctx, agentActor(testAgentID), app.TaskResultReport{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1,
		Result: domain.TaskResult{Outcome: domain.TaskOutcomeSucceeded},
	})
	if err != nil {
		t.Fatalf("first result: %v", err)
	}
	if done.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("status = %q, want succeeded", done.Status())
	}
	replay, err := h.engine.ReportTaskResult(ctx, agentActor(testAgentID), app.TaskResultReport{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1,
		Result: domain.TaskResult{Outcome: domain.TaskOutcomeFailed},
	})
	if err != nil {
		t.Fatalf("duplicate result must be acknowledged, got %v", err)
	}
	if replay.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("a duplicate report overwrote the terminal state: %q", replay.Status())
	}
	// A terminal task cannot be claimed again.
	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim after completion: %v", err)
	}
	if claim.Task != nil {
		t.Fatalf("a terminal task was claimed again")
	}
}

// TestSubmitBindsTheApprovedPlanExactlyOnce covers "duplicate submission returns the original
// Task ID/state" and the plan-fingerprint binding.
func TestSubmitBindsTheApprovedPlanExactlyOnce(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")

	first, err := h.engine.SubmitTask(context.Background(), operator(), testPlanID, h.planFingerprint(t, testPlanID), "submit-key-one")
	if err != nil {
		t.Fatalf("first submission: %v", err)
	}
	if first.Replayed {
		t.Fatalf("the first submission must not be reported as a replay")
	}
	if first.Value.Status() != contract.TaskStatusApproved {
		t.Fatalf("new task status = %q, want approved", first.Value.Status())
	}
	if len(first.Value.Steps) != 1 || first.Value.Steps[0].StepID != "restart" {
		t.Fatalf("steps = %+v, want the plan's step", first.Value.Steps)
	}
	second, err := h.engine.SubmitTask(context.Background(), operator(), testPlanID, h.planFingerprint(t, testPlanID), "submit-key-two")
	if err != nil {
		t.Fatalf("duplicate submission: %v", err)
	}
	if !second.Replayed {
		t.Fatalf("a duplicate submission must be reported as a replay")
	}
	if second.Value.ID != first.Value.ID {
		t.Fatalf("duplicate submission created a second task: %s vs %s", second.Value.ID, first.Value.ID)
	}
	// A mismatched fingerprint is a distinct refusal, not a replay.
	_, err = h.engine.SubmitTask(context.Background(), operator(), testPlanID, "sha256:other", "")
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePlanFingerprintMismatch {
		t.Fatalf("expected a fingerprint mismatch, got %v", err)
	}
	// An unapproved plan is refused as not executable.
	h.insertPlan(t, testSecondPlan, "proposed", "")
	if _, err := h.engine.SubmitTask(context.Background(), operator(), testSecondPlan, h.planFingerprint(t, testSecondPlan), ""); err == nil {
		t.Fatalf("an unapproved plan must not be executable")
	}

	events := h.auditEvents(t, first.Value.ID)
	if len(events) == 0 {
		t.Fatalf("task creation produced no audit event")
	}
	if events[len(events)-1].Action != domain.AuditActionTaskCreated {
		t.Fatalf("audit action = %q, want %q", events[len(events)-1].Action, domain.AuditActionTaskCreated)
	}
}

func TestSubmitRequiresCurrentPermissionAndAllTargets(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	h.insertPlan(t, testPlanID, "approved", `[{"scope_type":"node","scope_id":"`+testNodeID+
		`"},{"scope_type":"node","scope_id":"`+testOtherNodeID+`"}]`)
	fp := h.planFingerprint(t, testPlanID)
	partial := operator()
	partial.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
	viewer := operator()
	viewer.Role = domain.RoleViewer
	viewer.Permissions = domain.PermissionsForRole(domain.RoleViewer)
	checkDenied := func() {
		t.Helper()
		for _, actor := range []app.Actor{partial, viewer} {
			for _, key := range []string{"original-key", "another-key", ""} {
				result, err := h.engine.SubmitTask(ctx, actor, testPlanID, fp, key)
				if !isPermissionDenied(err) || result.Replayed || result.Value.ID != "" {
					t.Fatalf("expected denial without task for %s, key %q, got %v, replay=%t, id=%q",
						actor.Role, key, err, result.Replayed, result.Value.ID)
				}
			}
		}
	}
	checkDenied()
	first, err := h.engine.SubmitTask(ctx, operator(), testPlanID, fp, "original-key")
	if err != nil || first.Replayed {
		t.Fatalf("authorized first submission: replay=%t, err=%v", first.Replayed, err)
	}
	checkDenied()
}

func TestConcurrentSubmissionsBindOneTask(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	fp := h.planFingerprint(t, testPlanID)
	const callers = 4
	var results [callers]app.IdempotentResult[domain.Task]
	var errs [callers]error
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			<-start
			results[i], errs[i] = h.engine.SubmitTask(context.Background(), operator(), testPlanID, fp, "shared-key")
		})
	}
	close(start)
	wg.Wait()
	created := 0
	for i, result := range results {
		if errs[i] != nil || result.Value.ID == "" || result.Value.ID != results[0].Value.ID {
			t.Fatalf("submission %d: id=%q, want %q, err=%v", i, result.Value.ID, results[0].Value.ID, errs[i])
		}
		if !result.Replayed {
			created++
		}
	}
	events := h.auditEvents(t, results[0].Value.ID)
	if created != 1 || len(events) != 1 || events[0].Action != domain.AuditActionTaskCreated {
		t.Fatalf("expected one creation and its audit, got %d creations and %d events", created, len(events))
	}
}

// TestClaimValidatesNodeCapabilityAndTTL covers the four claim preconditions and proves a refusal
// is diagnosable.
func TestClaimValidatesNodeCapabilityAndTTL(t *testing.T) {
	t.Parallel()
	h := newHarness(t)

	// A task targeted at a node the Agent does not run on is refused as a node mismatch.
	h.insertPlan(t, testPlanID, "approved", `[{"scope_type":"node","scope_id":"`+testOtherNodeID+`"}]`)
	h.submit(t, testPlanID)
	claim, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if claim.Task != nil {
		t.Fatalf("an Agent claimed a task for another node")
	}
	if claim.Refusals[string(domain.ClaimRejectedNodeMismatch)] != 1 {
		t.Fatalf("refusals = %v, want one node mismatch", claim.Refusals)
	}

	// A task on the Agent's own node is claimable.
	h.insertPlan(t, testSecondPlan, "approved", "")
	task := h.submit(t, testSecondPlan)
	granted, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim own node: %v", err)
	}
	if granted.Task == nil || granted.Task.ID != task.ID {
		t.Fatalf("claim returned %v, want task %s", granted.Task, task.ID)
	}
	if granted.Attempt != 1 {
		t.Fatalf("attempt = %d, want 1", granted.Attempt)
	}
	if granted.Task.Status() != contract.TaskStatusClaimed {
		t.Fatalf("status = %q, want claimed", granted.Task.Status())
	}
	if granted.LeaseExpiry.IsZero() {
		t.Fatalf("a claim must carry its lease expiry")
	}

	// A second claim by the same Agent returns the task it already holds, not a second lease.
	replay, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("repeat claim: %v", err)
	}
	if replay.Task == nil || replay.Task.ID != task.ID || replay.Attempt != 1 {
		t.Fatalf("repeat claim = %+v, want the same attempt", replay)
	}
}

// TestClaimPublishesTheFrozenPlanBinding proves a claim carries what a privileged executor needs.
//
// The helper recomputes the plan binding digest from the signed projection and refuses a mismatch,
// so the claim is the one place the Control Plane has to publish it: the plan binding digest, the
// impact digest the binding covers, and the provenance context. A claim without them could only be
// executed by an Agent that trusts the caller, which is what the binding exists to prevent.
func TestClaimPublishesTheFrozenPlanBinding(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testSecondPlan, "approved", "")
	task := h.submit(t, testSecondPlan)
	claim, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if claim.Task == nil || claim.Task.ID != task.ID {
		t.Fatalf("claim returned %v, want task %s", claim.Task, task.ID)
	}
	stored, err := h.store.Plans().GetPlan(context.Background(), domain.PlanID(testSecondPlan))
	if err != nil {
		t.Fatalf("read the plan: %v", err)
	}
	steps := make([]domain.PlanStep, 0, len(stored.Steps))
	for _, step := range stored.Steps {
		steps = append(steps, domain.PlanStep{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      step.DependsOn,
			FailurePolicy:  step.FailurePolicy,
			ParametersHash: step.ParametersHash,
			ParameterNames: step.Parameters,
			Reversible:     step.Reversible,
		})
	}
	plan := domain.Plan{
		TaskType:         stored.TaskType,
		Risk:             stored.Risk,
		RequiresApproval: stored.RequiresApproval,
		DryRunOnly:       stored.DryRunOnly,
		Targets:          stored.Targets,
		Steps:            steps,
		Impact:           stored.Impact,
	}
	wantBinding, err := domain.PlanBindingDigest(&plan)
	if err != nil {
		t.Fatalf("derive the binding: %v", err)
	}
	if claim.Task.PlanBindingDigest != wantBinding {
		t.Fatalf("binding = %q, want %q", claim.Task.PlanBindingDigest, wantBinding)
	}
	if wantDigest := domain.ImpactSnapshotDigest(stored.Impact); claim.Task.ImpactDigest != wantDigest {
		t.Fatalf("impact digest = %q, want %q", claim.Task.ImpactDigest, wantDigest)
	}
	if claim.Task.ImpactGraphVersion != stored.ImpactProvenance.GraphVersion {
		t.Fatalf("graph version = %q, want %q", claim.Task.ImpactGraphVersion, stored.ImpactProvenance.GraphVersion)
	}
	if claim.Task.ImpactCapturedAt == nil || !claim.Task.ImpactCapturedAt.Equal(stored.Impact.CapturedAt) {
		t.Fatalf("captured at = %v, want %v", claim.Task.ImpactCapturedAt, stored.Impact.CapturedAt)
	}
}

// TestClaimRefusesAnUnauthorizedAgentIdentity proves a signed Agent cannot claim for another one.
func TestClaimRefusesAnUnauthorizedAgentIdentity(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	h.submit(t, testPlanID)

	if _, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), app.ClaimInput{AgentID: testOtherAgent, SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle}}); err == nil {
		t.Fatalf("an Agent claiming for another identity must be refused")
	}
	human := operator()
	if _, err := h.engine.ClaimTask(context.Background(), human, systemdClaim()); err == nil {
		t.Fatalf("a human principal must not claim Agent work")
	}
}

// TestClaimRefusesATaskWithBrokenStepIntegrity proves an Agent is never handed work that cannot be
// executed as planned.
func TestClaimRefusesATaskWithBrokenStepIntegrity(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	// A plan whose step depends on a step that does not exist produces a task that would fail
	// halfway with no way to tell which step was at fault.
	broken := `[{"step_id":"restart","operation":"` + domain.OperationSystemdRestart + `","depends_on":["ghost"],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	instant := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	expires := testNow.Add(2 * time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	targets := `[{"scope_type":"node","scope_id":"` + testNodeID + `"}]`
	fingerprint, targetKey, provenance := executablePlanFixture(t, targets, broken)
	if _, err := h.store.Database().Writer().ExecContext(context.Background(), `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 dry_run_only, created_by_kind, created_by_id, created_at, expires_at, target_key,
		 impact_provenance)
		VALUES (?, 'systemd.unit.restart', 'high', 'approved', ?, ?, ?, '{}', 0, 0, 'user', ?, ?, ?, ?, ?)`,
		testPlanID, fingerprint, targets, broken, testUserID, instant, expires, targetKey,
		provenance); err != nil {
		t.Fatalf("insert broken plan: %v", err)
	}
	if _, err := h.engine.SubmitTask(context.Background(), operator(), testPlanID, h.planFingerprint(t, testPlanID), ""); err == nil {
		t.Fatalf("a plan with a dangling dependency must not become a task")
	}
	// The claim path refuses such a task too, in case a row predates the submission check.
	if err := h.store.Tasks().CreateTask(context.Background(), mustBrokenTask(t)); err != nil {
		t.Fatalf("insert broken task: %v", err)
	}
	claim, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if claim.Task != nil {
		t.Fatalf("an Agent claimed a task with broken step integrity")
	}
	if claim.Refusals[string(domain.ClaimRejectedIntegrity)] != 1 {
		t.Fatalf("refusals = %v, want one integrity refusal", claim.Refusals)
	}
}

// mustBrokenTask builds a task whose step depends on a missing step.
func mustBrokenTask(t *testing.T) domain.Task {
	t.Helper()
	task, err := domain.NewTask("99999999-9999-4999-8999-999999999999", domain.OperationSystemdRestart, contract.RiskLevelHigh,
		domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID}, testNow)
	if err != nil {
		t.Fatalf("build task: %v", err)
	}
	task.PlanFingerprint = testFingerprint
	task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
	// A durable task must declare a deadline; a fixture without one is refused by storage.
	deadline := testNow.Add(tasks.DefaultTaskTTL)
	task.ExpiresAt = &deadline
	step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, domain.OperationSystemdRestart)
	if err != nil {
		t.Fatalf("build step: %v", err)
	}
	step.DependsOn = []string{"ghost"}
	step.FailurePolicy = contract.TaskStepFailurePolicyStopDependents
	step.ParametersHash = "sha256:params"
	task.Steps = []domain.TaskStep{*step}
	if err := task.ApplyTrigger("approval_not_required", testNow); err != nil {
		t.Fatalf("approve task: %v", err)
	}
	return *task
}

// TestCancellationRacesAWithClaim proves "cancellation and claim have a determinate transition":
// whichever write lands first wins, and the other observes the new state instead of overwriting it.
func TestCancellationRacesAWithClaim(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)

	// The claim wins: the task is leased, so cancellation becomes a cooperative stop.
	claim, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if claim.Task == nil {
		t.Fatalf("claim did not return the task")
	}
	cancelled, err := h.engine.CancelTask(context.Background(), operator(), task.ID, app.CancellationReason{Code: "operator_request"})
	if err != nil {
		t.Fatalf("cancel a claimed task: %v", err)
	}
	if cancelled.Task.Status() != contract.TaskStatusCancelling {
		t.Fatalf("a claimed task must move to cancelling, got %q", cancelled.Task.Status())
	}
	if cancelled.StopRequestedAt == nil {
		t.Fatalf("a cooperative stop must record its request instant")
	}
	// A second cancellation is idempotent rather than a conflict.
	again, err := h.engine.CancelTask(context.Background(), operator(), task.ID, app.CancellationReason{Code: "operator_request"})
	if err != nil {
		t.Fatalf("repeat cancel: %v", err)
	}
	if !again.AlreadyInEffect {
		t.Fatalf("a repeat cancellation must be reported as already in effect")
	}

	// The Agent confirms the stop at a checkpoint: cancelling -> cancelled.
	result, err := h.engine.ReportTaskResult(context.Background(), agentActor(testAgentID), app.TaskResultReport{
		TaskID:  task.ID,
		AgentID: testAgentID,
		Attempt: 1,
		Result:  domain.TaskResult{Outcome: domain.TaskOutcomeCancelled},
	})
	if err != nil {
		t.Fatalf("report cancellation: %v", err)
	}
	if result.Status() != contract.TaskStatusCancelled {
		t.Fatalf("status after checkpoint stop = %q, want cancelled", result.Status())
	}
	// A terminal task is no longer cancellable.
	if _, err := h.engine.CancelTask(context.Background(), operator(), task.ID, app.CancellationReason{Code: "late"}); err == nil {
		t.Fatalf("cancelling a terminal task must fail")
	}
}

// TestCancellationBeforeAClaimIsImmediate covers the other half of the race: cancelling an approved
// task that no Agent has leased completes at once.
func TestCancellationBeforeAClaimIsImmediate(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)

	result, err := h.engine.CancelTask(context.Background(), operator(), task.ID, app.CancellationReason{Code: "operator_request"})
	if err != nil {
		t.Fatalf("cancel approved task: %v", err)
	}
	if result.Task.Status() != contract.TaskStatusCancelled {
		t.Fatalf("status = %q, want cancelled", result.Task.Status())
	}
	// The cancelled task is no longer claimable.
	claim, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if claim.Task != nil {
		t.Fatalf("a cancelled task was claimed")
	}
}

// TestClaimRefusesATaskWhoseParametersViolateTheSchema covers Issue #20's "parameter schema"
// claim check.
//
// The frozen contract stores a plan step's `parameters_hash`, never its parameter values, so what
// the claim can validate is the step's declared parameter *shape*. A step that lost its hash cannot
// be matched to the approval that authorized it, and a step declaring more parameters than the
// operation's schema permits cannot be executed as approved. Both are refused before the lease is
// taken, so an Agent is never handed work it would have to guess at.
func TestClaimRefusesATaskWhoseParametersViolateTheSchema(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	// A plan whose step carries no parameters hash at all.
	h.insertPlanWithSteps(t, testPlanID, `[{"step_id":"restart","operation":"`+domain.OperationSystemdRestart+`",
		"depends_on":[],"failure_policy":"stop_dependents"}]`)
	mustSubmit(t, h, testPlanID)

	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if claim.Task != nil {
		t.Fatalf("an Agent claimed a task whose step carries no parameters hash")
	}
	if claim.Refusals[string(domain.ClaimRejectedSchema)] != 1 {
		t.Fatalf("refusals = %v, want one schema refusal", claim.Refusals)
	}

	// The stored row is untouched: a refused claim takes no lease.
	stored, err := h.engine.ListTasks(ctx, operator(), app.TaskFilter{}, app.PageRequest{})
	if err != nil {
		t.Fatalf("list tasks: %v", err)
	}
	if len(stored.Items) != 1 {
		t.Fatalf("tasks = %d, want 1", len(stored.Items))
	}
	if stored.Items[0].ClaimedByAgentID != nil {
		t.Fatalf("a refused claim must not lease the task")
	}
}

// TestClaimRefusesAnAgentWhoseGrantNoLongerCoversItsNode covers the scope check at claim time.
//
// This is the case the previous version of this package documented but never executed: the Agent's
// resolved scopes were passed into the claim context and then ignored, so an Agent whose grant had
// been narrowed to a different node could still claim work on its own node.
func TestClaimRefusesAnAgentWhoseGrantNoLongerCoversItsNode(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	h.submit(t, testPlanID)

	narrowed := agentActor(testAgentID)
	narrowed.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}}
	if _, err := h.engine.ClaimTask(ctx, narrowed, systemdClaim()); err == nil {
		t.Fatalf("an Agent whose grant excludes its own node must be refused")
	}
	// The refusal is an authorization decision, so it is a 403 the adapter chains as authz.denied
	// rather than a silent "no work available".
	if _, err := h.engine.ClaimTask(ctx, narrowed, systemdClaim()); !isPermissionDenied(err) {
		t.Fatalf("refusal = %v, want a permission error so the denial is audited", err)
	}
	// The task is still unleased, so the correct Agent can take it afterwards.
	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim by the authorized Agent: %v", err)
	}
	if claim.Task == nil {
		t.Fatalf("the authorized Agent could not claim the task")
	}
}

// isPermissionDenied reports whether an error is the stable 403 refusal.
func isPermissionDenied(err error) bool {
	var authErr *app.AuthError
	if !errors.As(err, &authErr) {
		return false
	}
	return authErr.Code == app.AuthCodePermissionDenied
}

// TestCancelRequiresAReasonAndPermission covers the authorization and validation edges.
func TestCancelRequiresAReasonAndPermission(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)

	viewer := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID},
		Role:      domain.RoleViewer,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
	}
	if _, err := h.engine.CancelTask(context.Background(), viewer, task.ID, app.CancellationReason{Code: "operator_request"}); err == nil {
		t.Fatalf("a viewer must not cancel a task")
	}
	if _, err := h.engine.CancelTask(context.Background(), operator(), task.ID, app.CancellationReason{}); err == nil {
		t.Fatalf("a cancellation without a reason code must be refused")
	}
}

// TestLeaseExpiryRecoversWorkAfterAControlPlaneRestart is the restart acceptance case: the lease
// lapses, the sweep returns the task to the queue, and a new Agent attempt can complete it without
// the work being reported as failed.
func TestLeaseExpiryRecoversWorkAfterAControlPlaneRestart(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)

	claim, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if claim.Task == nil {
		t.Fatalf("claim did not return the task")
	}
	// The Agent "dies" without reporting; the clock passes the lease.
	h.clock.Advance(2 * time.Minute)
	expired, err := h.engine.ExpireLeases(context.Background(), h.clock.Now())
	if err != nil {
		t.Fatalf("expire leases: %v", err)
	}
	if len(expired) != 1 || expired[0].Status() != contract.TaskStatusApproved {
		t.Fatalf("expired leases = %+v, want one task back in approved", expired)
	}
	stored, err := h.engine.GetTask(context.Background(), operator(), task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.FinishedAt != nil {
		t.Fatalf("a lease expiry must not finish the task")
	}
	// The work is claimable again, as a new attempt.
	reclaim, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("re-claim: %v", err)
	}
	if reclaim.Task == nil || reclaim.Attempt != 2 {
		t.Fatalf("re-claim = %+v, want attempt 2", reclaim)
	}
	// The new attempt can finish the work normally.
	done, err := h.engine.ReportTaskResult(context.Background(), agentActor(testAgentID), app.TaskResultReport{
		TaskID:  task.ID,
		AgentID: testAgentID,
		Attempt: 2,
		Result:  domain.TaskResult{Outcome: domain.TaskOutcomeSucceeded, CompletedSteps: []string{"restart"}},
	})
	if err != nil {
		t.Fatalf("report success: %v", err)
	}
	if done.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("status = %q, want succeeded", done.Status())
	}
}

// TestExpiredLeaseOfARunningTaskBecomesUnknown is the regression guard for a bug that could stop
// the whole engine.
//
// The frozen state machine declares `lease_expired` only from `claimed` and `cancelling`. A
// `running` task whose Agent went silent was driven through that same trigger, which fails with
// ErrStateTransition; the sweep then returned on the first error and every later lease and every
// due TTL in the same pass was skipped. One stuck task froze all expiry.
//
// The correct outcome is also the semantically right one: a task that was executing when its Agent
// vanished has an *uncertain* result, not a failed one and not a retryable one. Reporting it as
// failed would invite a retry that applies the operation twice; returning it to the queue would do
// the same. It becomes `unknown` via `outcome_uncertain`, which the frozen machine already declares.
func TestExpiredLeaseOfARunningTaskBecomesUnknown(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)

	if _, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}
	// The work starts, then the Agent goes silent mid-execution.
	if _, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 50,
	}); err != nil {
		t.Fatalf("report progress: %v", err)
	}
	h.clock.Advance(2 * time.Minute)

	expired, err := h.engine.ExpireLeases(ctx, h.clock.Now())
	if err != nil {
		t.Fatalf("the lease sweep must not fail on a running task: %v", err)
	}
	if len(expired) != 1 {
		t.Fatalf("expired = %d, want the running task", len(expired))
	}
	stored, err := h.engine.GetTask(ctx, operator(), task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Status() != contract.TaskStatusUnknown {
		t.Fatalf("status = %q, want unknown: an unanswered running task is not a failure",
			stored.Status())
	}
	if stored.UnknownReason == "" {
		t.Fatalf("an unknown task must record why it is unknown")
	}
	if stored.FinishedAt != nil {
		t.Fatalf("an unknown task is unresolved, not finished")
	}
	if stored.ClaimedByAgentID != nil || stored.LeaseExpiresAt != nil {
		t.Fatalf("the lapsed lease must be released, got agent=%v lease=%v",
			stored.ClaimedByAgentID, stored.LeaseExpiresAt)
	}
	// It is not claimable again: re-running it is exactly the duplicate side effect this prevents.
	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if claim.Task != nil {
		t.Fatalf("an unknown task must not be re-claimable")
	}
}

// TestLateResultAfterARestartIsRefused proves a recovered task cannot be finished by the attempt
// that lost its lease.
func TestLateResultAfterARestartIsRefused(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	if _, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}
	h.clock.Advance(2 * time.Minute)
	if _, err := h.engine.ExpireLeases(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("expire leases: %v", err)
	}
	if _, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("re-claim: %v", err)
	}
	// Attempt 1 finally answers. It must not be applied to attempt 2.
	_, err := h.engine.ReportTaskResult(context.Background(), agentActor(testAgentID), app.TaskResultReport{
		TaskID:  task.ID,
		AgentID: testAgentID,
		Attempt: 1,
		Result:  domain.TaskResult{Outcome: domain.TaskOutcomeSucceeded},
	})
	if err == nil {
		t.Fatalf("a result from a superseded attempt must be refused")
	}
	stored, err := h.engine.GetTask(context.Background(), operator(), task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Status() != contract.TaskStatusClaimed {
		t.Fatalf("status = %q, want claimed: the stale report changed state", stored.Status())
	}
}

// TestSubmittedTaskCarriesItsDeadline proves the submission path writes a real deadline.
//
// This is the regression guard for a task that could never expire: `DueTasks` reads only rows with
// a non-NULL `expires_at`, so a submission that forgot the column would leave every task claimable
// forever. Nothing here writes the column; the test asserts what submission produced.
func TestSubmittedTaskCarriesItsDeadline(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)

	if task.ExpiresAt == nil {
		t.Fatalf("a submitted task must carry a deadline; without one the expiry sweep skips it")
	}
	if !task.ExpiresAt.After(task.CreatedAt) {
		t.Fatalf("deadline %s must be after creation %s", task.ExpiresAt, task.CreatedAt)
	}
	// The deadline is the earlier of the configured TTL and the plan's approval expiry, so it can
	// never outlive the approval that authorized the task.
	plan, err := h.engine.GetPlan(context.Background(), operator(), testPlanID)
	if err != nil {
		t.Fatalf("read plan: %v", err)
	}
	if task.ExpiresAt.After(plan.ExpiresAt) {
		t.Fatalf("deadline %s outlives the plan approval window %s", task.ExpiresAt, plan.ExpiresAt)
	}
	if want := testNow.Add(tasks.DefaultTaskTTL); !task.ExpiresAt.Equal(want) {
		t.Fatalf("deadline = %s, want the default TTL %s (the plan window is later)", task.ExpiresAt, want)
	}
}

// TestTTLExpiryEndsAnAbandonedTask covers the "restart does not fabricate success" rule: work that
// nobody executed before its deadline expires instead of lingering or being reported done.
//
// The task is created through the real submission path and then simply left alone; the clock is
// advanced past its own deadline, which is what a real abandoned task looks like. The expiry
// column is never written by hand here - if submission stopped writing it, the sweep would find
// nothing and this test would fail rather than silently passing on a hand-made fixture.
func TestTTLExpiryEndsAnAbandonedTask(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	if task.ExpiresAt == nil {
		t.Fatalf("submission produced no deadline, so the task could never expire")
	}
	h.clock.Advance(tasks.DefaultTaskTTL + time.Minute)

	// Before the sweep the task is still stored as claimable but already past its deadline, which
	// is exactly the window the sweep closes.
	if _, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}

	expired, err := h.engine.ExpireDueTasks(context.Background(), h.clock.Now())
	if err != nil {
		t.Fatalf("expire due tasks: %v", err)
	}
	if len(expired) != 1 || expired[0].ID != task.ID {
		t.Fatalf("expired = %+v, want the abandoned task", expired)
	}
	if expired[0].Status() != contract.TaskStatusExpired {
		t.Fatalf("status = %q, want expired", expired[0].Status())
	}
	stored, err := h.engine.GetTask(context.Background(), operator(), task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Result != nil {
		t.Fatalf("an expired task must not carry a fabricated result")
	}
	if stored.FinishedAt == nil {
		t.Fatalf("an expired task is terminal and must record its finish instant")
	}
}

// TestUnknownOutcomeIsNotAFailure covers the rule that an uncertain result stays uncertain and
// cannot be resolved by another plain report.
func TestUnknownOutcomeIsNotAFailure(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	if _, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}
	unknown, err := h.engine.ReportTaskResult(context.Background(), agentActor(testAgentID), app.TaskResultReport{
		TaskID:  task.ID,
		AgentID: testAgentID,
		Attempt: 1,
		Result:  domain.TaskResult{Outcome: domain.TaskOutcomeUnknown},
	})
	if err != nil {
		t.Fatalf("report unknown: %v", err)
	}
	if unknown.Status() != contract.TaskStatusUnknown {
		t.Fatalf("status = %q, want unknown", unknown.Status())
	}
	if unknown.UnknownReason == "" {
		t.Fatalf("an unknown task must record why")
	}
	if unknown.FinishedAt != nil {
		t.Fatalf("an unknown task is not finished")
	}
	if _, err := h.engine.ReportTaskResult(context.Background(), agentActor(testAgentID), app.TaskResultReport{
		TaskID:  task.ID,
		AgentID: testAgentID,
		Attempt: 1,
		Result:  domain.TaskResult{Outcome: domain.TaskOutcomeFailed},
	}); err == nil {
		t.Fatalf("a plain result must not resolve an unknown outcome")
	}
	if _, err := h.engine.CancelTask(context.Background(), operator(), task.ID, app.CancellationReason{Code: "operator_request"}); err == nil {
		t.Fatalf("an unknown task must be reconciled, not cancelled")
	}
}

// TestPreviousAttemptUnknownClosesAReissuedTask covers the cross-side attempt divergence.
//
// The Agent marks its local attempt started before the first progress report. If it dies there,
// the Control Plane still sees `claimed`; the lease expires, the task returns to `approved`, and a
// new claim creates attempt 2. The old attempt's `unknown` is the only honest evidence about the
// side effect. It must be accepted while the new attempt is still `claimed`, and the task must
// close as `unknown` so the new attempt cannot run over it.
func TestPreviousAttemptUnknownClosesAReissuedTask(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)

	first, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("first claim: %v", err)
	}
	if first.Attempt != 1 {
		t.Fatalf("first claim attempt = %d, want 1", first.Attempt)
	}

	// The lease expires before the Agent's first progress report reaches the Control Plane.
	h.clock.Advance(2 * time.Minute)
	expired, err := h.engine.ExpireLeases(context.Background(), h.clock.Now())
	if err != nil {
		t.Fatalf("expire leases: %v", err)
	}
	if len(expired) != 1 || expired[0].Status() != contract.TaskStatusApproved {
		t.Fatalf("expired = %+v, want the claimed task back in approved", expired)
	}

	second, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("second claim: %v", err)
	}
	if second.Attempt != 2 {
		t.Fatalf("second claim attempt = %d, want 2", second.Attempt)
	}

	// The Agent reports the attempt that actually started as unknown, while the Control Plane's
	// newest attempt is still claimed and has not started.
	stored, err := h.engine.ReportTaskResult(context.Background(), agentActor(testAgentID), app.TaskResultReport{
		TaskID:  task.ID,
		AgentID: testAgentID,
		Attempt: first.Attempt,
		Result: domain.TaskResult{
			Outcome:     domain.TaskOutcomeUnknown,
			ExitSummary: map[string]any{"reason_code": "previous_attempt_unknown"},
		},
		ReportedAt: h.clock.Now(),
	})
	if err != nil {
		t.Fatalf("report previous attempt unknown: %v", err)
	}
	if stored.Status() != contract.TaskStatusUnknown {
		t.Fatalf("status = %q, want unknown", stored.Status())
	}
	if stored.UnknownReason != "previous_attempt_unknown" {
		t.Fatalf("unknown reason = %q, want previous_attempt_unknown", stored.UnknownReason)
	}
	if stored.FinishedAt != nil {
		t.Fatalf("an unknown task must not be marked finished")
	}

	// The current attempt can no longer report a different result over the unknown.
	if _, err := h.engine.ReportTaskResult(context.Background(), agentActor(testAgentID), app.TaskResultReport{
		TaskID:  task.ID,
		AgentID: testAgentID,
		Attempt: second.Attempt,
		Result:  domain.TaskResult{Outcome: domain.TaskOutcomeSucceeded},
	}); err == nil {
		t.Fatalf("the current attempt overwrote an unknown outcome")
	}
}

// TestProgressStartsTheTaskAndPersistsSteps covers progress and the implicit start.
func TestProgressStartsTheTaskAndPersistsSteps(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	if _, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}
	progressed, err := h.engine.ReportTaskProgress(context.Background(), agentActor(testAgentID), app.TaskProgress{
		TaskID:   task.ID,
		AgentID:  testAgentID,
		Attempt:  1,
		Progress: 40,
		Steps: []domain.TaskStep{{
			StepID: "restart", Operation: domain.OperationSystemdRestart, FailurePolicy: contract.TaskStepFailurePolicyStopDependents,
		}},
	})
	if err != nil {
		t.Fatalf("report progress: %v", err)
	}
	if progressed.Status() != contract.TaskStatusRunning {
		t.Fatalf("status = %q, want running after the first progress report", progressed.Status())
	}
	if progressed.ProgressPercent != 40 {
		t.Fatalf("progress = %v, want 40", progressed.ProgressPercent)
	}
	// Progress is monotonic for display: a smaller later value does not move it backwards.
	after, err := h.engine.ReportTaskProgress(context.Background(), agentActor(testAgentID), app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 10,
	})
	if err != nil {
		t.Fatalf("report lower progress: %v", err)
	}
	if after.ProgressPercent != 40 {
		t.Fatalf("progress regressed to %v", after.ProgressPercent)
	}
}

// TestProgressRenewsTheLeaseSoASlowStepSurvives covers the lease-renewal contract.
//
// The lease is 60s, and a real operation (a restart, a package upgrade) can take longer than that.
// Progress is the only liveness signal such a step produces, so a report must extend the lease;
// otherwise the sweeper declares a working Agent dead in the middle of its work, and the task is
// recovered while the side effect is still running.
func TestProgressRenewsTheLeaseSoASlowStepSurvives(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	claimed, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if claimed.Task == nil {
		t.Fatalf("claim returned no task")
	}
	firstLease := claimed.LeaseExpiry

	// Most of the lease elapses, then the Agent reports progress.
	h.clock.Advance(50 * time.Second)
	progressed, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 30,
	})
	if err != nil {
		t.Fatalf("report progress: %v", err)
	}
	if progressed.LeaseExpiresAt == nil {
		t.Fatalf("a progress report must leave the task leased")
	}
	if !progressed.LeaseExpiresAt.After(firstLease) {
		t.Fatalf("lease was not renewed: %s -> %s", firstLease, progressed.LeaseExpiresAt)
	}

	// The original deadline passes, but the renewed lease has not: the sweep must leave it alone.
	h.clock.Advance(20 * time.Second)
	expired, err := h.engine.ExpireLeases(ctx, h.clock.Now())
	if err != nil {
		t.Fatalf("expire leases: %v", err)
	}
	if len(expired) != 0 {
		t.Fatalf("a renewed lease was expired: %+v", expired)
	}
	stored, err := h.engine.GetTask(ctx, operator(), task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Status() != contract.TaskStatusRunning {
		t.Fatalf("status = %q, want running: the working Agent must not be declared dead", stored.Status())
	}
}

// TestLeaseRenewalIsCappedByTheAttemptCeiling proves the renewal cannot be abused.
//
// An Agent that reports progress forever would hold the task forever, so the ceiling is measured
// from the claim: once it is reached the renewal stops, the lease lapses and the sweep recovers the
// task. Without the cap, a single misbehaving Agent could starve every other Agent of that work.
func TestLeaseRenewalIsCappedByTheAttemptCeiling(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	if _, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}

	// Report progress repeatedly across the whole attempt budget, stopping just short of it.
	for elapsed := time.Duration(0); elapsed < tasks.MaxAttemptDuration-time.Minute; elapsed += 50 * time.Second {
		h.clock.Advance(50 * time.Second)
		if _, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), app.TaskProgress{
			TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 50,
		}); err != nil {
			t.Fatalf("report progress at %s: %v", elapsed, err)
		}
	}
	// Past the ceiling a late report cannot grant permission to continue.
	h.clock.Advance(2 * time.Minute)
	_, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 51,
	})
	if problem, ok := app.AsAuthError(err); !ok || problem.Code != app.AuthCodeStateTransitionRejected {
		t.Fatalf("report past the ceiling must lose its lease: %v", err)
	}
	progressed, err := h.store.Tasks().GetTask(ctx, task.ID)
	if err != nil || progressed.ProgressPercent != 50 || progressed.LeaseExpiresAt == nil ||
		progressed.LeaseExpiresAt.After(testNow.Add(tasks.MaxAttemptDuration)) {
		t.Fatalf("late report changed progress or exceeded the attempt ceiling: %v", err)
	}

	// Once the last granted lease lapses the sweep recovers it, so the cap really bounds the hold.
	h.clock.Advance(tasks.MaxAttemptDuration)
	expired, err := h.engine.ExpireLeases(ctx, h.clock.Now())
	if err != nil {
		t.Fatalf("expire leases: %v", err)
	}
	if len(expired) != 1 {
		t.Fatalf("expired = %d, want the over-budget attempt to be recovered", len(expired))
	}
}

// TestEveryStateChangeIsAudited covers the audit rule: every accepted transition appends one event
// to the #33 chain, and a terminal outcome is recorded with its trigger.
func TestEveryStateChangeIsAudited(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	if _, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, err := h.engine.ReportTaskResult(context.Background(), agentActor(testAgentID), app.TaskResultReport{
		TaskID:  task.ID,
		AgentID: testAgentID,
		Attempt: 1,
		Result:  domain.TaskResult{Outcome: domain.TaskOutcomeSucceeded},
	}); err != nil {
		t.Fatalf("report result: %v", err)
	}
	events := h.auditEvents(t, task.ID)
	// Four events, not three: the result report implies the work ran, so the engine records the
	// declared `execution_started` edge before the terminal one. That hidden start is exactly the
	// kind of transition a naive implementation skips and then cannot explain in an audit.
	if len(events) != 4 {
		t.Fatalf("audit events = %d, want 4 (created, claimed, started, succeeded)", len(events))
	}
	seen := make(map[string]bool, len(events))
	for index, event := range events {
		seen[string(event.Outcome)] = true
		if event.Sequence < 1 {
			t.Fatalf("event %d has no chain sequence", index)
		}
		if event.Detail["task_id"] != task.ID {
			t.Fatalf("event %d detail = %v, want the task id", index, event.Detail)
		}
	}
	if !seen[string(contract.AuditOutcomeSuccess)] {
		t.Fatalf("audit events carry no success outcome: %v", events)
	}
	// The claimed and succeeded transitions name the trigger they applied.
	triggers := make(map[string]bool, len(events))
	for _, event := range events {
		if trigger, ok := event.Detail["trigger"].(string); ok {
			triggers[trigger] = true
		}
	}
	for _, want := range []string{"agent_claimed", "execution_started", "completed"} {
		if !triggers[want] {
			t.Fatalf("audit detail is missing trigger %q: %v", want, triggers)
		}
	}
}

// TestAuditFailureRollsBackTheStateChange proves the state change and its audit record are one
// transaction: an audit write that fails must not leave the task moved.
func TestAuditFailureRollsBackTheStateChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	engine, err := tasks.New(tasks.Config{
		Store:   store,
		AuditTx: failingAudit{},
		Tx:      store,
		ReadTx:  store,
		Clock:   &testClock{now: testNow},
	})
	if err != nil {
		t.Fatalf("build engine: %v", err)
	}
	// Seed only what the submission path needs: an approved plan and an account.
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: testUserID, Username: "task-operator", Status: persistence.UserStatusActive,
		CreatedAt: testNow, UpdatedAt: testNow,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := store.Auth().SetRole(ctx, testUserID, domain.RoleOperator, testUserID, testNow); err != nil {
		t.Fatalf("set role: %v", err)
	}
	if err := store.Auth().SetScopes(ctx, testUserID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatalf("set scopes: %v", err)
	}
	h := &harness{store: store, engine: engine, clock: &testClock{now: testNow}}
	ensureTestHostPermission(t, h, domain.PermissionSystemdUnitWrite)
	h.insertPlan(t, testPlanID, "approved", "")

	if _, err := engine.SubmitTask(ctx, operator(), testPlanID, h.planFingerprint(t, testPlanID), "audit-failure-key"); err == nil {
		t.Fatalf("submission must fail when the audit record cannot be written")
	}
	result, err := store.Tasks().ListTasks(ctx, persistence.TaskFilter{Scoped: true, Unrestricted: true}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list tasks: %v", err)
	}
	if len(result.Items) != 0 {
		t.Fatalf("a rolled-back submission left %d task rows", len(result.Items))
	}
	plan, err := store.Tasks().GetStoredPlan(ctx, testPlanID)
	if err != nil {
		t.Fatalf("get plan: %v", err)
	}
	if plan.TaskID != nil {
		t.Fatalf("a rolled-back submission left the plan bound to %v", plan.TaskID)
	}
}

// failingAudit refuses every audit write so the transaction rollback is observable.
type failingAudit struct{}

// RecordTx implements tasks.AuditTxRecorder.
func (failingAudit) RecordTx(context.Context, persistence.Repositories, domain.AuditEvent) (domain.AuditEvent, error) {
	return domain.AuditEvent{}, errors.New("audit chain unavailable")
}

// TestScopeIsEnforcedOnRead covers per-object authorization: a narrow caller cannot read a task
// targeted at another node.
func TestScopeIsEnforcedOnRead(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", `[{"scope_type":"node","scope_id":"`+testOtherNodeID+`"}]`)
	task := h.submit(t, testPlanID)

	narrow := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID},
		Role:      domain.RoleOperator,
		Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
	}
	if _, err := h.engine.GetTask(context.Background(), narrow, task.ID); err == nil {
		t.Fatalf("a caller outside the task's node read it")
	}
	if _, err := h.engine.GetTask(context.Background(), operator(), task.ID); err != nil {
		t.Fatalf("an instance-scoped caller must read the task: %v", err)
	}
	list, err := h.engine.ListTasks(context.Background(), narrow, app.TaskFilter{}, app.PageRequest{})
	if err != nil {
		t.Fatalf("list tasks: %v", err)
	}
	if len(list.Items) != 0 {
		t.Fatalf("a narrow caller listed %d tasks outside its scope", len(list.Items))
	}
}

// TestPermissionRevocationStopsHeldWork covers security invariant 8 for the Task Engine.
func TestPermissionRevocationStopsHeldWork(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	if _, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, err := h.engine.ReportTaskProgress(context.Background(), agentActor(testAgentID), app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 50,
	}); err != nil {
		t.Fatalf("report progress: %v", err)
	}
	cancelled, err := h.engine.CancelOnPermissionRevocation(context.Background(), testAgentID, "permission_revoked")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if cancelled != 1 {
		t.Fatalf("cancelled = %d, want 1", cancelled)
	}
	stored, err := h.engine.GetTask(context.Background(), operator(), task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Status() != contract.TaskStatusCancelling {
		t.Fatalf("a running task must move to cancelling, got %q", stored.Status())
	}
	// A second revocation is idempotent: the task is already stopping.
	again, err := h.engine.CancelOnPermissionRevocation(context.Background(), testAgentID, "permission_revoked")
	if err != nil {
		t.Fatalf("repeat revoke: %v", err)
	}
	if again != 0 {
		t.Fatalf("repeat revocation cancelled %d tasks, want 0", again)
	}
}

// newAgentService wires the real Agent service to the real Task Engine.
//
// Revocation is an application-level action: testing CancelOnPermissionRevocation directly would
// miss the exact defect these tests exist for - RevokeAgent not calling it at all.
func newAgentService(t *testing.T, h *harness) *controlplaneagents.Service {
	t.Helper()
	service, err := controlplaneagents.New(controlplaneagents.Config{
		Store: h.store, Clock: h.clock, TaskRevoker: h.engine,
	})
	if err != nil {
		t.Fatalf("build agent service: %v", err)
	}
	return service
}

// TestRevokingAnAgentCancelsItsClaimedTask covers the end-to-end revocation path: the Agent
// service is asked to revoke the identity, and the task the Agent holds is cancelled by the Task
// Engine. A claimed task has not started, so it is cancelled immediately rather than left waiting
// for an Agent that can no longer report.
func TestRevokingAnAgentCancelsItsClaimedTask(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	if _, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}
	agents := newAgentService(t, h)
	revoked, err := agents.RevokeAgent(context.Background(), operator(), domain.AgentIdentityID(testAgentID), "operator", "test")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if revoked.Value.Status() != contract.AgentIdentityStatusRevoked {
		t.Fatalf("agent status = %q, want revoked", revoked.Value.Status())
	}
	stored, err := h.engine.GetTask(context.Background(), operator(), task.ID)
	if err != nil {
		t.Fatalf("read task: %v", err)
	}
	if stored.Status() != contract.TaskStatusCancelled {
		t.Fatalf("a claimed task must be cancelled on revocation, got %q", stored.Status())
	}
	if stored.CancellationRequested == nil {
		t.Fatalf("the cancellation instant was not recorded")
	}

	// A replayed revocation is acknowledged and must not double-apply or fail.
	again, err := agents.RevokeAgent(context.Background(), operator(), domain.AgentIdentityID(testAgentID), "operator", "test")
	if err != nil {
		t.Fatalf("repeat revoke: %v", err)
	}
	if !again.Replayed {
		t.Fatalf("a second revocation must be reported as a replay")
	}
	storedAgain, err := h.engine.GetTask(context.Background(), operator(), task.ID)
	if err != nil {
		t.Fatalf("read task after replay: %v", err)
	}
	if storedAgain.Status() != contract.TaskStatusCancelled {
		t.Fatalf("a replay changed the task to %q", storedAgain.Status())
	}
}

// TestRevokingAnAgentCancelsItsApprovedTask covers the pending-before-claim half: an approved task
// that directly targets the revoked Agent's node has no other active Agent that could claim it, so
// it is cancelled instead of being stranded until its TTL.
func TestRevokingAnAgentCancelsItsApprovedTask(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	stored, err := h.engine.GetTask(context.Background(), operator(), task.ID)
	if err != nil {
		t.Fatalf("read submitted task: %v", err)
	}
	if stored.Status() != contract.TaskStatusApproved {
		t.Fatalf("submitted task status = %q, want approved before a claim", stored.Status())
	}
	agents := newAgentService(t, h)
	if _, err := agents.RevokeAgent(context.Background(), operator(), domain.AgentIdentityID(testAgentID), "operator", "test"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	stored, err = h.engine.GetTask(context.Background(), operator(), task.ID)
	if err != nil {
		t.Fatalf("read task after revoke: %v", err)
	}
	if stored.Status() != contract.TaskStatusCancelled {
		t.Fatalf("an approved task on the revoked Agent's node must be cancelled, got %q", stored.Status())
	}
	if stored.CancellationRequested == nil {
		t.Fatalf("the cancellation instant was not recorded")
	}
}

// TestRevokingAnAgentStopsItsRunningTask covers the running half: the task moves to `cancelling`,
// not `cancelled`, because only the Agent that is executing can confirm a safe checkpoint.
func TestRevokingAnAgentStopsItsRunningTask(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	if _, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, err := h.engine.ReportTaskProgress(context.Background(), agentActor(testAgentID), app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 50,
	}); err != nil {
		t.Fatalf("report progress: %v", err)
	}
	agents := newAgentService(t, h)
	if _, err := agents.RevokeAgent(context.Background(), operator(), domain.AgentIdentityID(testAgentID), "operator", "test"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	stored, err := h.engine.GetTask(context.Background(), operator(), task.ID)
	if err != nil {
		t.Fatalf("read task: %v", err)
	}
	if stored.Status() != contract.TaskStatusCancelling {
		t.Fatalf("a running task must move to cancelling on revocation, got %q", stored.Status())
	}
}

// TestSweeperLifecycleIsBounded covers start, repeat start, stop and stop-after-stop.
//
// The sweeper owns a goroutine, so its lifecycle is a real property: a second Start must not create
// a second sweep, Stop must be idempotent, and Stop must actually wait so a caller can close the
// database knowing no sweep is still writing.
func TestSweeperLifecycleIsBounded(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	sweeper, err := tasks.NewSweeper(tasks.SweeperConfig{Engine: h.engine, Interval: 20 * time.Millisecond})
	if err != nil {
		t.Fatalf("build sweeper: %v", err)
	}
	if sweeper.Describe() != "not started" {
		t.Fatalf("describe = %q, want not started", sweeper.Describe())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := sweeper.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := sweeper.Start(ctx); err == nil {
		t.Fatalf("a second start must be refused; two sweeps would double-apply transitions")
	}
	if sweeper.Describe() == "not started" {
		t.Fatalf("describe = %q after start", sweeper.Describe())
	}
	sweeper.Stop()
	// Stop is idempotent: shutdown paths call it defensively.
	sweeper.Stop()
	if sweeper.Describe() != "stopped" {
		t.Fatalf("describe = %q after stop", sweeper.Describe())
	}
	if err := sweeper.Start(ctx); err == nil {
		t.Fatalf("a stopped sweeper must not restart")
	}
}

// TestSweeperConfigIsValidated pins the constructor guards.
func TestSweeperConfigIsValidated(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if _, err := tasks.NewSweeper(tasks.SweeperConfig{Interval: time.Second}); err == nil {
		t.Fatalf("a sweeper without an engine must be refused")
	}
	if _, err := tasks.NewSweeper(tasks.SweeperConfig{Engine: h.engine}); err == nil {
		t.Fatalf("a sweeper with no interval must be refused")
	}
}

// TestSweeperAppliesExpiries proves the loop and the manual run share one implementation.
func TestSweeperAppliesExpiries(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	if _, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}
	h.clock.Advance(5 * time.Minute)
	sweeper, err := tasks.NewSweeper(tasks.SweeperConfig{Engine: h.engine, Interval: time.Second})
	if err != nil {
		t.Fatalf("build sweeper: %v", err)
	}
	sweeper.RunOnce(context.Background())
	stored, err := h.engine.GetTask(context.Background(), operator(), task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Status() != contract.TaskStatusApproved {
		t.Fatalf("status after sweep = %q, want approved", stored.Status())
	}
	if sweeper.Describe() != "not started" {
		t.Fatalf("describe = %q, want not started", sweeper.Describe())
	}
}

// TestResultReconcilesAPendingStepThroughRunning proves a result report is authoritative when a
// best-effort progress report never arrived: the stored step is driven pending -> running ->
// succeeded through declared transitions instead of being left pending.
func TestResultReconcilesAPendingStepThroughRunning(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	if _, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}
	step, err := domain.HydrateTaskStep("restart", contract.StepStatusSucceeded, domain.OperationSystemdRestart)
	if err != nil {
		t.Fatalf("hydrate step: %v", err)
	}
	step.ResultSummary = map[string]any{"observed_state": "active"}
	result, err := h.engine.ReportTaskResult(ctx, agentActor(testAgentID), app.TaskResultReport{
		TaskID:     task.ID,
		AgentID:    testAgentID,
		Attempt:    1,
		ReportedAt: h.clock.Now(),
		Result: domain.TaskResult{
			Outcome:        domain.TaskOutcomeSucceeded,
			CompletedSteps: []string{"restart"},
			FailedSteps:    []string{},
		},
		Steps: []domain.TaskStep{*step},
	})
	if err != nil {
		t.Fatalf("report result: %v", err)
	}
	if len(result.Steps) != 1 || result.Steps[0].Status() != contract.StepStatusSucceeded {
		t.Fatalf("step = %+v, want succeeded", result.Steps)
	}
	if result.Steps[0].ResultSummary["observed_state"] != "active" {
		t.Errorf("result summary = %v", result.Steps[0].ResultSummary)
	}
}
