package packages_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/packages"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

type testClock struct{ now time.Time }

func (c testClock) Now() time.Time { return c.now.UTC() }

const (
	serviceUserID = "11111111-1111-4111-8111-111111111111"
	serviceNodeID = domain.NodeID("22222222-2222-4222-8222-222222222222")
)

var serviceNow = time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)

type fixture struct {
	store   *sqlitestore.Store
	service *packages.Service
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             directory + "/data/controlplane.sqlite",
		BackupDirectory:  directory + "/backups",
		RestoreWorkspace: directory + "/restore",
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	clock := testClock{now: serviceNow}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	taskService, err := tasks.New(tasks.Config{
		Store: store, AuditTx: auditService, Tx: store, ReadTx: store, Clock: clock,
	})
	if err != nil {
		t.Fatalf("build task service: %v", err)
	}
	service, err := packages.New(packages.Config{Store: store, Plans: taskService, Clock: clock})
	if err != nil {
		t.Fatalf("build package service: %v", err)
	}
	node, err := domain.NewNode(serviceNodeID, "package-host", serviceNow)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	return &fixture{store: store, service: service}
}

func (f *fixture) addState(t *testing.T, state domain.PackageUpdateState) {
	t.Helper()
	if err := f.store.Packages().SavePackageUpdateState(context.Background(), state); err != nil {
		t.Fatalf("save package state: %v", err)
	}
}

func (f *fixture) addPackageResource(t *testing.T, update domain.PackageUpdate) {
	t.Helper()
	resourceID := corepackages.PackageResourceID(serviceNodeID, update.Name, update.Architecture)
	now := serviceNow.UTC().Format("2006-01-02T15:04:05.000000000Z07:00")
	_, err := f.store.Database().Writer().ExecContext(context.Background(), `
INSERT INTO resources (
    id, kind, node_id, display_name, visibility, provenance_source,
    provenance_observed_at, updated_at
) VALUES (?, 'package', ?, ?, 'active', 'agent_discovery', ?, ?)`,
		resourceID, serviceNodeID, update.Name, now, now)
	if err != nil {
		t.Fatalf("insert package resource: %v", err)
	}
}

func packageUpdate() domain.PackageUpdate {
	return domain.PackageUpdate{
		Name: "libssl3", Architecture: "amd64", CurrentVersion: "3.0.2-1",
		CandidateVersion: "3.0.2-2", Repository: "Ubuntu:24.04/noble-security",
		Security: true, SecuritySource: "repository", Kind: domain.PackageUpdateKindLibrary,
	}
}

func serviceState(updates ...domain.PackageUpdate) domain.PackageUpdateState {
	return domain.PackageUpdateState{
		NodeID:  serviceNodeID,
		Manager: "apt",
		Distribution: domain.PackageDistribution{
			ID: "ubuntu", Version: "24.04", Like: []string{"debian"},
		},
		Supported:         true,
		State:             domain.PackageAvailabilityAvailable,
		Detail:            "collected",
		CollectedAt:       serviceNow.Add(-time.Hour),
		ReceivedAt:        serviceNow.Add(-time.Hour + time.Minute),
		Updates:           updates,
		Disk:              domain.PackageDisk{Known: true, Path: "/", FreeBytes: 10 << 30, TotalBytes: 40 << 30},
		MetadataCacheOnly: true,
	}
}

func operator() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: serviceUserID},
		Role:      domain.RoleOperator,
		Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: serviceNodeID}},
		Transport: domain.TransportREST,
	}
}

func TestGetPackageUpdatesReadsTheCurrentState(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.addState(t, serviceState(packageUpdate()))
	state, err := f.service.GetPackageUpdates(context.Background(), operator(), serviceNodeID)
	if err != nil {
		t.Fatalf("GetPackageUpdates: %v", err)
	}
	if state.NodeID != serviceNodeID || len(state.Updates) != 1 ||
		state.Updates[0].CandidateVersion != "3.0.2-2" {
		t.Errorf("state = %+v", state)
	}
}

func TestGetPackageUpdatesIsDeniedForAnAgent(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	actor := operator()
	actor.Principal = domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent"}
	if _, err := f.service.GetPackageUpdates(context.Background(), actor, serviceNodeID); err == nil {
		t.Fatal("an Agent read the package projection")
	}
}

func TestCreateUpgradePlanBuildsTheBoundPackagePlan(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	update := packageUpdate()
	f.addState(t, serviceState(update))
	f.addPackageResource(t, update)
	result, err := f.service.CreateUpgradePlan(context.Background(), operator(), app.PackagePlanInput{
		NodeID: serviceNodeID,
	})
	if err != nil {
		t.Fatalf("CreateUpgradePlan: %v", err)
	}
	plan := result.Value
	if plan.TaskType != corepackages.TaskTypePackageUpgrade {
		t.Errorf("task type = %q", plan.TaskType)
	}
	if len(plan.Targets) != 2 || plan.Targets[0].Type != contract.ScopeTypeNode ||
		plan.Targets[1].Type != contract.ScopeTypeResource {
		t.Errorf("targets = %+v", plan.Targets)
	}
	if plan.Risk != contract.RiskLevelHigh || !plan.RequiresApproval {
		t.Errorf("risk = %q, requires approval = %t", plan.Risk, plan.RequiresApproval)
	}
	if len(plan.Steps) != 1 || plan.Steps[0].Operation != corepackages.OperationPackageUpgrade {
		t.Fatalf("steps = %+v", plan.Steps)
	}
	if len(plan.Steps[0].ParameterNames) == 0 {
		t.Error("the plan step carries no declared parameter names")
	}
	if len(plan.Impact.DirectlyChanged) != 1 ||
		plan.Impact.DirectlyChanged[0].Kind != contract.ResourceKindPackage {
		t.Errorf("impact = %+v", plan.Impact.DirectlyChanged)
	}
}

func TestCreateUpgradePlanRefusesStaleUnsupportedAndEmptyStates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		state domain.PackageUpdateState
	}{
		{
			name: "stale",
			state: func() domain.PackageUpdateState {
				state := serviceState(packageUpdate())
				state.CollectedAt = serviceNow.Add(-48 * time.Hour)
				state.ReceivedAt = state.CollectedAt.Add(time.Minute)
				return state
			}(),
		},
		{
			name: "unsupported",
			state: func() domain.PackageUpdateState {
				state := serviceState(packageUpdate())
				state.Supported = false
				return state
			}(),
		},
		{
			name: "unavailable",
			state: func() domain.PackageUpdateState {
				state := serviceState()
				state.State = domain.PackageAvailabilityFailed
				state.Detail = "package_manager_locked"
				return state
			}(),
		},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.addState(t, testCase.state)
			if testCase.name != "stale" {
				for _, update := range testCase.state.Updates {
					f.addPackageResource(t, update)
				}
			}
			if _, err := f.service.CreateUpgradePlan(context.Background(), operator(), app.PackagePlanInput{
				NodeID: serviceNodeID,
			}); err == nil {
				t.Fatal("an unusable snapshot produced a plan")
			}
		})
	}
}

func TestCreateUpgradePlanRequiresACurrentInventoryResource(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.addState(t, serviceState(packageUpdate()))
	if _, err := f.service.CreateUpgradePlan(context.Background(), operator(), app.PackagePlanInput{
		NodeID: serviceNodeID,
	}); err == nil {
		t.Fatal("a plan was created for a package absent from the inventory")
	}
}

func TestCreateUpgradePlanRequiresASnapshot(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	if _, err := f.service.CreateUpgradePlan(context.Background(), operator(), app.PackagePlanInput{
		NodeID: serviceNodeID,
	}); err == nil {
		t.Fatal("a plan was created without a package snapshot")
	}
}

func TestCreateUpgradePlanRequiresPlanPermission(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	update := packageUpdate()
	f.addState(t, serviceState(update))
	f.addPackageResource(t, update)
	viewer := operator()
	viewer.Role = domain.RoleViewer
	if _, err := f.service.CreateUpgradePlan(context.Background(), viewer, app.PackagePlanInput{
		NodeID: serviceNodeID,
	}); err == nil {
		t.Fatal("a viewer created a package plan")
	}
}

func TestCreateUpgradePlanRejectsANodeOutsideScope(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	update := packageUpdate()
	f.addState(t, serviceState(update))
	f.addPackageResource(t, update)
	actor := operator()
	actor.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode,
		ID: domain.NodeID("33333333-3333-4333-8333-333333333333")}}
	if _, err := f.service.CreateUpgradePlan(context.Background(), actor, app.PackagePlanInput{
		NodeID: serviceNodeID,
	}); err == nil {
		t.Fatal("a plan was created for a node outside the caller's scope")
	}
}

func TestCreateUpgradePlanIsIdempotentForTheSameKey(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	update := packageUpdate()
	f.addState(t, serviceState(update))
	f.addPackageResource(t, update)
	input := app.PackagePlanInput{NodeID: serviceNodeID, IdempotencyKey: "package-plan-1"}
	first, err := f.service.CreateUpgradePlan(context.Background(), operator(), input)
	if err != nil {
		t.Fatalf("first create: %v", err)
	}
	second, err := f.service.CreateUpgradePlan(context.Background(), operator(), input)
	if err != nil {
		t.Fatalf("second create: %v", err)
	}
	if !second.Replayed || first.Value.ID != second.Value.ID {
		t.Errorf("replay = %+v, first = %s second = %s", second.Replayed, first.Value.ID, second.Value.ID)
	}
}

func TestCreateUpgradePlanHonoursSecurityOnly(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	security := packageUpdate()
	ordinary := domain.PackageUpdate{
		Name: "nginx", Architecture: "amd64", CurrentVersion: "1.24.0-1",
		CandidateVersion: "1.24.0-2", Repository: "Ubuntu:24.04/noble-updates",
		SecuritySource: "none", Kind: domain.PackageUpdateKindApplication,
	}
	f.addState(t, serviceState(security, ordinary))
	f.addPackageResource(t, security)
	f.addPackageResource(t, ordinary)
	plan, err := f.service.CreateUpgradePlan(context.Background(), operator(), app.PackagePlanInput{
		NodeID: serviceNodeID, SecurityOnly: true,
	})
	if err != nil {
		t.Fatalf("CreateUpgradePlan: %v", err)
	}
	if len(plan.Value.Targets) != 2 {
		t.Errorf("targets = %+v, want node plus one security package", plan.Value.Targets)
	}
}
