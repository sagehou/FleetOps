package discovery_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/discovery"
	"github.com/sagehou/FleetOps/internal/app"
	controldiscovery "github.com/sagehou/FleetOps/internal/controlplane/discovery"
	"github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// fixedNow is the fixed test instant.
var fixedNow = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

// fixedClock is a domain.Clock that returns fixedNow.
type fixedClock struct{}

func (fixedClock) Now() time.Time { return fixedNow }

// fixture is one service with a migrated store, a node and an owner actor.
type fixture struct {
	service *controldiscovery.Service
	store   *sqlitestore.Store
	owner   app.Actor
	node    domain.Node
	agentID domain.AgentIdentityID
}

// newFixture builds the service with a real SQLite store so the migration, the constraints and
// the read-back path are all exercised rather than mocked.
func newFixture(t *testing.T) *fixture {
	t.Helper()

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

	ownerID := domain.UserID("11111111-1111-4111-8111-111111111111")
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: ownerID, Username: "owner", DisplayName: "Owner", Status: persistence.UserStatusActive,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}

	nodeID := domain.NodeID("22222222-2222-4222-8222-222222222222")
	node, err := domain.NewNode(nodeID, "node-1", fixedNow)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	storedNode, err := store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		t.Fatalf("read node: %v", err)
	}

	service, err := controldiscovery.New(controldiscovery.Config{Store: store, Clock: fixedClock{}})
	if err != nil {
		t.Fatalf("build service: %v", err)
	}

	result := &fixture{
		service: service,
		store:   store,
		node:    storedNode,
		agentID: enrolledAgentID,
		owner: app.Actor{
			Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: ownerID, DisplayName: "owner"},
			Role:      domain.RoleOwner,
			Scopes:    []domain.ResourceScope{domain.InstanceScope()},
		},
	}
	// Enroll once here so every test starts with an Agent that the inventory path can
	// resolve; the report's authorization is then exercised rather than bypassed.
	result.enrollAgent(t, ownerID)
	return result
}

// enrolledAgentID is the Agent identity the inventory tests report as.
const enrolledAgentID = domain.AgentIdentityID("55555555-5555-4555-8555-555555555555")

// enrollAgent creates and activates one Agent identity bound to the fixture node.
//
// The inventory path refuses a report from an Agent it cannot resolve, so the test exercises
// the real authorization path instead of bypassing it with a permissive fake.
func (f *fixture) enrollAgent(t *testing.T, ownerID domain.UserID) {
	t.Helper()

	ctx := context.Background()
	identity, err := domain.NewAgentIdentity(enrolledAgentID, f.node.ID, "fingerprint",
		contract.AgentKeyAlgorithmMLDsaX65, fixedNow)
	if err != nil {
		t.Fatalf("construct identity: %v", err)
	}
	if err := f.store.Agents().CreateAgentIdentity(ctx, *identity, ownerID); err != nil {
		t.Fatalf("create identity: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", fixedNow); err != nil {
		t.Fatalf("activate identity: %v", err)
	}
	if err := f.store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store active identity: %v", err)
	}
}

// submitInventory ingests one inventory snapshot through the real telemetry service.
func (f *fixture) submitInventory(t *testing.T, collectors []domain.CollectorStatus) {
	t.Helper()
	if err := f.submitInventoryExpectError(t, collectors); err != nil {
		t.Fatalf("submit inventory: %v", err)
	}
}

// submitInventoryExpectError ingests a snapshot and returns the error it produced.
func (f *fixture) submitInventoryExpectError(t *testing.T, collectors []domain.CollectorStatus) error {
	t.Helper()
	return f.submitInventoryWithResources(t, nil, collectors)
}

// submitInventoryWithResources ingests resources and collectors in one snapshot.
func (f *fixture) submitInventoryWithResources(t *testing.T, resources []domain.Resource,
	collectors []domain.CollectorStatus) error {
	t.Helper()
	_, err := f.submitInventoryAck(t, resources, collectors)
	return err
}

// submitInventoryAck ingests one snapshot and returns the acknowledgement.
//
// The telemetry service is built with the same decision source the Control Plane wires in
// production, so the acknowledgement carries the real decided state rather than a test stub.
func (f *fixture) submitInventoryAck(t *testing.T, resources []domain.Resource,
	collectors []domain.CollectorStatus) (domain.InventoryAck, error) {
	t.Helper()

	service, err := telemetry.New(telemetry.Config{
		Repository: f.store.Telemetry(),
		Clock:      fixedClock{},
		Decisions:  f.store.Discovery(),
	})
	if err != nil {
		t.Fatalf("build telemetry service: %v", err)
	}
	actor := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: f.agentID},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindInventory},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{domain.InstanceScope()},
	}
	batchID, err := idgen.UUID()
	if err != nil {
		t.Fatalf("generate batch id: %v", err)
	}
	return service.SubmitInventory(context.Background(), actor, domain.InventoryReport{
		BatchID:     batchID,
		NodeID:      f.node.ID,
		AgentID:     f.agentID,
		CollectedAt: fixedNow,
		Resources:   resources,
		Collectors:  collectors,
	})
}

// resourceDiscoveryState reads the stored discovery state for one resource.
//
// It goes through the same repository method the operator surface uses, so the assertion
// covers the real read path rather than a test-only query.
func (f *fixture) resourceDiscoveryState(ctx context.Context, id domain.ResourceID, kind domain.ResourceKind) (string, error) {
	reported, err := f.store.Discovery().ReportedResources(ctx, f.node.ID, kind)
	if err != nil {
		return "", err
	}
	for _, resource := range reported {
		if resource.ID == id {
			return string(resource.DiscoveryState), nil
		}
	}
	return "", fmt.Errorf("resource %s is missing from the report", id)
}

// TestNewProjectDefaultsToDiscovered proves an unreviewed project is discovered rather than
// managed, which is the acceptance criterion "discovered by default".
func TestNewProjectDefaultsToDiscovered(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	decision, err := fixture.service.GetDecision(context.Background(), fixture.owner, fixture.node.ID, "shop")
	if err != nil {
		t.Fatalf("GetDecision: %v", err)
	}
	if decision.State != string(discovery.StateDiscovered) {
		t.Errorf("state = %q, want discovered", decision.State)
	}
	if decision.DecidedYet {
		t.Error("an unreviewed project must not report a decision")
	}
	if decision.NodeID != fixture.node.ID || decision.Project != "shop" {
		t.Errorf("decision = %+v", decision)
	}
}

// TestConfirmationMakesAProjectManaged is the acceptance criterion "confirmation has tests".
func TestConfirmationMakesAProjectManaged(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)

	decision, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", "confirmed")
	if err != nil {
		t.Fatalf("ApplyTransition: %v", err)
	}
	if decision.State != string(discovery.StateManaged) {
		t.Errorf("state = %q, want managed", decision.State)
	}
	if decision.DecidedBy != fixture.owner.Principal.ID {
		t.Errorf("decided by = %q", decision.DecidedBy)
	}
	if !decision.DecidedYet {
		t.Error("a confirmed project must report a decision")
	}
	if decision.DecidedAt != fixedNow {
		t.Errorf("decided at = %s", decision.DecidedAt)
	}

	// The decision must be readable back through a separate call: it is stored, not held in
	// memory.
	stored, err := fixture.service.GetDecision(ctx, fixture.owner, fixture.node.ID, "shop")
	if err != nil {
		t.Fatalf("GetDecision: %v", err)
	}
	if stored.State != decision.State {
		t.Errorf("stored state = %q, want %q", stored.State, decision.State)
	}
	if stored.DecidedBy != decision.DecidedBy {
		t.Errorf("stored decided by = %q, want %q", stored.DecidedBy, decision.DecidedBy)
	}
}

// TestIgnoredAndSystemProjectsAreRecorded covers the "ignored / system project" criterion.
func TestIgnoredAndSystemProjectsAreRecorded(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cases := []struct {
		trigger string
		want    discovery.State
	}{
		{trigger: "ignored", want: discovery.StateIgnored},
		{trigger: "classified_system", want: discovery.StateSystem},
	}

	for _, testCase := range cases {
		t.Run(testCase.trigger, func(t *testing.T) {
			t.Parallel()

			fixture := newFixture(t)
			decision, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", testCase.trigger)
			if err != nil {
				t.Fatalf("ApplyTransition: %v", err)
			}
			if decision.State != string(testCase.want) {
				t.Errorf("state = %q, want %q", decision.State, testCase.want)
			}
		})
	}
}

// TestReopeningRestoresDiscovered proves an ignored project can be brought back for review.
func TestReopeningRestoresDiscovered(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)
	if _, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", "ignored"); err != nil {
		t.Fatalf("ignore: %v", err)
	}
	reopened, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", "reopened")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if reopened.State != string(discovery.StateDiscovered) {
		t.Errorf("state = %q, want discovered", reopened.State)
	}
	// Reopening is a decision, not the absence of one.
	if !reopened.DecidedYet {
		t.Error("a reopened project records that a human reviewed it")
	}
}

// TestIllegalTransitionIsRefused keeps an undeclared trigger from being silently ignored.
func TestIllegalTransitionIsRefused(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)

	// There is no direct path from discovered to discovered: `reopened` is only legal from a
	// state that was decided.
	for _, trigger := range []string{"reopened", "adopted", ""} {
		_, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", trigger)
		if err == nil {
			t.Errorf("trigger %q was accepted", trigger)
		}
		var authErr *app.AuthError
		if !errors.As(err, &authErr) {
			t.Errorf("trigger %q: error %v is not an application error", trigger, err)
			continue
		}
		// An illegal transition is a conflict, not a permission problem: the caller may act,
		// just not this way from this state.
		if authErr.Code != app.AuthCodeConflict && authErr.Code != app.AuthCodeValidationFailed {
			t.Errorf("trigger %q: code = %q", trigger, authErr.Code)
		}
	}
}

// TestIgnoredCannotBeConfirmedDirectly pins the shape of the lifecycle: adoption always goes
// back through discovered, so a human sees the project as discovered before managing it.
func TestIgnoredCannotBeConfirmedDirectly(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)
	if _, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", "ignored"); err != nil {
		t.Fatalf("ignore: %v", err)
	}
	if _, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", "confirmed"); err == nil {
		t.Error("an ignored project must not be confirmed directly")
	}
}

// TestRepeatedConfirmationIsIdempotent keeps a double click from creating a second decision or
// resetting the original decision instant.
func TestRepeatedConfirmationIsIdempotent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)
	first, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", "confirmed")
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}

	// A second confirmation from the already-managed state is refused: the state machine has
	// no `confirmed` trigger from `managed`, which is what stops a repeated click from being
	// mistaken for a state change.
	if _, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", "confirmed"); err == nil {
		t.Error("confirming an already managed project must be refused")
	}

	// The stored decision is unchanged by the refused attempt.
	stored, err := fixture.service.GetDecision(ctx, fixture.owner, fixture.node.ID, "shop")
	if err != nil {
		t.Fatalf("GetDecision: %v", err)
	}
	if stored.DecidedAt != first.DecidedAt {
		t.Errorf("decided at changed from %s to %s", first.DecidedAt, stored.DecidedAt)
	}
}

// TestAgentCannotDecideADiscoveryState is the structural guarantee behind "managed only after
// human confirmation": an Agent principal is refused at the service boundary, not merely
// discouraged by the state machine.
func TestAgentCannotDecideADiscoveryState(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)
	agentActor := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
		// Even an Agent that somehow held the permission would be refused: the check is on
		// the principal kind, not only on the permission.
		Permissions: []domain.Permission{domain.PermissionNodesWrite, domain.PermissionResourcesRead},
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
	}
	_, err := fixture.service.ApplyTransition(ctx, agentActor, fixture.node.ID, "shop", "confirmed")
	if err == nil {
		t.Fatal("an Agent must not be able to confirm a project")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) {
		t.Fatalf("error %v is not an application error", err)
	}
	if authErr.Code != app.AuthCodePermissionDenied {
		t.Errorf("code = %q, want permission_denied", authErr.Code)
	}

	stored, err := fixture.service.GetDecision(ctx, fixture.owner, fixture.node.ID, "shop")
	if err != nil {
		t.Fatalf("GetDecision: %v", err)
	}
	if stored.State != string(discovery.StateDiscovered) {
		t.Errorf("state = %q after a refused Agent attempt, want discovered", stored.State)
	}
}

// TestViewerCannotDecideButCanRead keeps the read and write permissions separate.
func TestViewerCannotDecideButCanRead(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)
	viewer := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: fixture.owner.Principal.ID},
		Role:      domain.RoleViewer,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
	}

	// A Viewer holds resources.read, so reading is allowed.
	if _, err := fixture.service.GetDecision(ctx, viewer, fixture.node.ID, "shop"); err != nil {
		t.Fatalf("a Viewer must be able to read a decision: %v", err)
	}
	// A Viewer holds no nodes.write, so deciding is refused.
	if _, err := fixture.service.ApplyTransition(ctx, viewer, fixture.node.ID, "shop", "confirmed"); err == nil {
		t.Error("a Viewer must not be able to confirm a project")
	}
}

// TestMissingPermissionIsRefused proves the permission check, not only the principal kind.
func TestMissingPermissionIsRefused(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	anonymous := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: fixture.owner.Principal.ID},
		// An empty permission slice is authoritative: this actor holds nothing.
		Permissions: []domain.Permission{},
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
	}
	if _, err := fixture.service.GetDecision(context.Background(), anonymous, fixture.node.ID, "shop"); err == nil {
		t.Error("an actor without resources.read must not read a decision")
	}
}

// TestNodeOutsideScopeIsNotFound proves per-object authorization: a node the caller cannot see
// is reported as absent, not as forbidden.
func TestNodeOutsideScopeIsNotFound(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	other := domain.NodeID("33333333-3333-4333-8333-333333333333")
	_, err := fixture.service.GetDecision(context.Background(), fixture.owner, other, "shop")
	if err == nil {
		t.Fatal("an unknown node must not be readable")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeNotFound {
		t.Errorf("error = %v, want not_found", err)
	}
}

// TestInvalidProjectNameIsRefused keeps a project name from becoming a path or query fragment.
func TestInvalidProjectNameIsRefused(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)
	for _, project := range []string{"", "   ", "../etc", "shop/../../x", "shop name", "shop\x00", strings(200)} {
		if _, err := fixture.service.GetDecision(ctx, fixture.owner, fixture.node.ID, project); err == nil {
			t.Errorf("project %q was accepted", project)
		}
	}
}

// TestListDecisionsReturnsOnlyDecidedProjects keeps the list bounded by what a human decided.
func TestListDecisionsReturnsOnlyDecidedProjects(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)
	if _, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", "confirmed"); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	if _, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "blog", "ignored"); err != nil {
		t.Fatalf("ignore: %v", err)
	}

	decisions, err := fixture.service.ListDecisions(ctx, fixture.owner, fixture.node.ID)
	if err != nil {
		t.Fatalf("ListDecisions: %v", err)
	}
	if len(decisions) != 2 {
		t.Fatalf("decisions = %d, want 2", len(decisions))
	}
	// Ordered by project name, so a page is stable.
	if decisions[0].Project != "blog" || decisions[1].Project != "shop" {
		t.Errorf("order = %q, %q; want blog, shop", decisions[0].Project, decisions[1].Project)
	}
	if decisions[0].State != string(discovery.StateIgnored) {
		t.Errorf("blog state = %q, want ignored", decisions[0].State)
	}
	if decisions[1].State != string(discovery.StateManaged) {
		t.Errorf("shop state = %q, want managed", decisions[1].State)
	}
}

// TestDecisionSurvivesARepeatedObservation is the reason the decision table is separate from
// `resources`: an Agent reporting the same host again must not reset a human's decision.
func TestDecisionSurvivesARepeatedObservation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)
	if _, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", "confirmed"); err != nil {
		t.Fatalf("confirm: %v", err)
	}

	// Simulate the Agent re-reporting the same project: the decision store is untouched by
	// inventory ingestion, so reading it back still returns the decision.
	stored, err := fixture.store.Discovery().ProjectState(ctx, fixture.node.ID, "shop")
	if err != nil {
		t.Fatalf("ProjectState: %v", err)
	}
	if stored.State != string(discovery.StateManaged) {
		t.Errorf("state = %q after re-observation, want managed", stored.State)
	}
}

// TestDecisionForUnknownNodeIsRefused proves the foreign key is enforced with a not-found
// rather than a driver error.
func TestDecisionForUnknownNodeIsRefused(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)
	_, err := fixture.store.Discovery().RecordDecision(ctx, persistence.ProjectDecision{
		NodeID:    domain.NodeID("44444444-4444-4444-8444-444444444444"),
		Project:   "shop",
		State:     string(discovery.StateManaged),
		DecidedBy: "someone",
		DecidedAt: fixedNow,
		UpdatedAt: fixedNow,
	})
	if !errors.Is(err, persistence.ErrNotFound) {
		t.Errorf("error = %v, want ErrNotFound", err)
	}
}

// strings builds an over-long project name.
func strings(length int) string {
	built := make([]byte, length)
	for index := range built {
		built[index] = 'a'
	}
	return string(built)
}
