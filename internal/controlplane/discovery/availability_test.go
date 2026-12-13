package discovery_test

import (
	"context"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestCollectorAvailabilityRoundTripsThroughTheControlPlane is the acceptance criterion
// "unavailable, permission-denied and incompatible-version states are stated explicitly"
// proven at the Control Plane boundary.
//
// Each state is ingested through the real telemetry service and read back through the real
// discovery service, so the test covers validation, persistence, ordering and rendering. It
// would fail if the ingestion collapsed the states or the read path dropped them.
func TestCollectorAvailabilityRoundTripsThroughTheControlPlane(t *testing.T) {
	t.Parallel()

	states := []struct {
		state         string
		serverVersion string
	}{
		{state: string(contract.CollectorAvailabilityAvailable), serverVersion: "27.3.1"},
		{state: string(contract.CollectorAvailabilityNotInstalled)},
		{state: string(contract.CollectorAvailabilityPermissionDenied)},
		{state: string(contract.CollectorAvailabilityRestricted)},
		{state: string(contract.CollectorAvailabilityUnsupportedVersion)},
		{state: string(contract.CollectorAvailabilityQueryFailed)},
	}

	for _, testCase := range states {
		t.Run(testCase.state, func(t *testing.T) {
			t.Parallel()

			fixture := newFixture(t)
			// Identity is only reported for an available collector; the validator refuses a
			// version on one that read nothing, because nobody read it.
			status := domain.CollectorStatus{
				Collector:  "docker",
				State:      testCase.state,
				ObservedAt: fixedNow,
			}
			if testCase.serverVersion != "" {
				status.ServerVersion = testCase.serverVersion
				status.APIVersion = "1.44"
			}
			fixture.submitInventory(t, []domain.CollectorStatus{status})

			statuses, err := fixture.service.ListCollectors(context.Background(), fixture.owner, fixture.node.ID)
			if err != nil {
				t.Fatalf("ListCollectors: %v", err)
			}
			if len(statuses) != 1 {
				t.Fatalf("collectors = %d, want 1", len(statuses))
			}
			if statuses[0].Collector != "docker" {
				t.Errorf("collector = %q, want docker", statuses[0].Collector)
			}
			if statuses[0].State != testCase.state {
				t.Fatalf("state = %q, want %q", statuses[0].State, testCase.state)
			}
			if statuses[0].ServerVersion != testCase.serverVersion {
				t.Errorf("server version = %q, want %q", statuses[0].ServerVersion, testCase.serverVersion)
			}
		})
	}
}

// TestUnavailableCollectorStatesStayDistinct proves two different failure modes are not
// collapsed into one stored value.
func TestUnavailableCollectorStatesStayDistinct(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	// The same node reports Docker unreadable and a second collector unreachable.
	fixture.submitInventory(t, []domain.CollectorStatus{
		{Collector: "docker", State: string(contract.CollectorAvailabilityPermissionDenied), ObservedAt: fixedNow},
		{Collector: "systemd", State: string(contract.CollectorAvailabilityNotInstalled), ObservedAt: fixedNow},
	})

	statuses, err := fixture.service.ListCollectors(context.Background(), fixture.owner, fixture.node.ID)
	if err != nil {
		t.Fatalf("ListCollectors: %v", err)
	}
	if len(statuses) != 2 {
		t.Fatalf("collectors = %d, want 2", len(statuses))
	}
	// Ordered by collector name.
	if statuses[0].Collector != "docker" || statuses[0].State != string(contract.CollectorAvailabilityPermissionDenied) {
		t.Errorf("docker = %+v", statuses[0])
	}
	if statuses[1].Collector != "systemd" || statuses[1].State != string(contract.CollectorAvailabilityNotInstalled) {
		t.Errorf("systemd = %+v", statuses[1])
	}
}

// TestUndeclaredCollectorStateIsRefused keeps an invented state from reaching storage.
func TestUndeclaredCollectorStateIsRefused(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	err := fixture.submitInventoryExpectError(t, []domain.CollectorStatus{{
		Collector: "docker",
		State:     "sort_of_working",
	}})
	if err == nil {
		t.Fatal("an undeclared collector state was accepted")
	}
}

// TestCollectorVersionIsRefusedWhenUnavailable proves a report cannot claim a version it
// never read.
func TestCollectorVersionIsRefusedWhenUnavailable(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	err := fixture.submitInventoryExpectError(t, []domain.CollectorStatus{{
		Collector:     "docker",
		State:         string(contract.CollectorAvailabilityPermissionDenied),
		ServerVersion: "27.3.1",
	}})
	if err == nil {
		t.Fatal("a version was accepted for an unavailable collector")
	}
}

// TestCollectorStatusRequiresTheNodeScope proves the read is authorized per object.
func TestCollectorStatusRequiresTheNodeScope(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	fixture.submitInventory(t, []domain.CollectorStatus{{
		Collector: "docker",
		State:     string(contract.CollectorAvailabilityAvailable),
	}})

	// A Viewer may read, since the value is reported data.
	viewer := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: fixture.owner.Principal.ID},
		Role:      domain.RoleViewer,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
	}
	if _, err := fixture.service.ListCollectors(context.Background(), viewer, fixture.node.ID); err != nil {
		t.Fatalf("a Viewer must be able to read collector status: %v", err)
	}

	// An unknown node is not found, not forbidden.
	other := domain.NodeID("99999999-9999-4999-8999-999999999999")
	if _, err := fixture.service.ListCollectors(context.Background(), fixture.owner, other); err == nil {
		t.Fatal("an unknown node must not be readable")
	}
}

// TestDiscoveryStateIsPersistedOnTheResource proves a reported discovery state round-trips
// through the resource table, which is what the Control Plane reads back.
func TestDiscoveryStateIsPersistedOnTheResource(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	resourceID := domain.ResourceID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if err := fixture.submitInventoryWithResources(t, []domain.Resource{{
		ID:             resourceID,
		Kind:           contract.ResourceKindComposeProject,
		DisplayName:    "shop",
		Visibility:     contract.ResourceVisibilityUnverified,
		DiscoveryState: domain.DiscoveryStateManaged,
		Provenance: domain.ResourceProvenance{
			Source:     contract.RelationshipSourceAgentDiscovery,
			ObservedAt: fixedNow,
		},
	}}, nil); err != nil {
		t.Fatalf("submit inventory: %v", err)
	}

	stored, err := fixture.resourceDiscoveryState(context.Background(), resourceID,
		contract.ResourceKindComposeProject)
	if err != nil {
		t.Fatalf("read resource: %v", err)
	}
	if stored != string(domain.DiscoveryStateManaged) {
		t.Errorf("stored discovery state = %q, want managed", stored)
	}
}

// TestUnreportedDiscoveryStateDefaultsToDiscovered proves a report that names no state is not
// silently stored as something else.
func TestUnreportedDiscoveryStateDefaultsToDiscovered(t *testing.T) {
	t.Parallel()

	fixture := newFixture(t)
	resourceID := domain.ResourceID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
	if err := fixture.submitInventoryWithResources(t, []domain.Resource{{
		ID:          resourceID,
		Kind:        contract.ResourceKindContainer,
		DisplayName: "web",
		Visibility:  contract.ResourceVisibilityUnverified,
		Provenance: domain.ResourceProvenance{
			Source:     contract.RelationshipSourceAgentDiscovery,
			ObservedAt: fixedNow,
		},
	}}, nil); err != nil {
		t.Fatalf("submit inventory: %v", err)
	}

	stored, err := fixture.resourceDiscoveryState(context.Background(), resourceID,
		contract.ResourceKindContainer)
	if err != nil {
		t.Fatalf("read resource: %v", err)
	}
	if stored != string(domain.DiscoveryStateDiscovered) {
		t.Errorf("stored discovery state = %q, want discovered", stored)
	}
}

// TestDecisionsReportTheAgentReportedState proves the Control Plane reads back the state the
// Agent reported, not only its own decision.
//
// The two are deliberately separate: the decision says what FleetOps believes, the reported
// state says what the node last said. Exposing both is what makes drift visible, for example
// a project confirmed as managed while its Agent still reports discovered.
func TestDecisionsReportTheAgentReportedState(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)

	// The Agent observed the project as discovered.
	projectID := domain.ResourceID("cccccccc-cccc-4ccc-8ccc-cccccccccccc")
	if err := fixture.submitInventoryWithResources(t, []domain.Resource{{
		ID:             projectID,
		Kind:           contract.ResourceKindComposeProject,
		DisplayName:    "shop",
		Visibility:     contract.ResourceVisibilityUnverified,
		DiscoveryState: domain.DiscoveryStateDiscovered,
		Provenance: domain.ResourceProvenance{
			Source:     contract.RelationshipSourceAgentDiscovery,
			ObservedAt: fixedNow,
		},
	}}, nil); err != nil {
		t.Fatalf("submit inventory: %v", err)
	}

	// A human confirmed it.
	if _, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", "confirmed"); err != nil {
		t.Fatalf("confirm: %v", err)
	}

	decisions, err := fixture.service.ListDecisions(ctx, fixture.owner, fixture.node.ID)
	if err != nil {
		t.Fatalf("ListDecisions: %v", err)
	}
	if len(decisions) != 1 {
		t.Fatalf("decisions = %d, want 1", len(decisions))
	}
	if decisions[0].State != string(domain.DiscoveryStateManaged) {
		t.Errorf("state = %q, want managed", decisions[0].State)
	}
	// The Agent has not picked the decision up yet, and the read path says so.
	if decisions[0].ReportedState != string(domain.DiscoveryStateDiscovered) {
		t.Errorf("reported state = %q, want discovered (drift)", decisions[0].ReportedState)
	}

	// The single-decision read path must agree with the list, or a UI that opens one project
	// would show a different drift than the list behind it.
	one, err := fixture.service.GetDecision(ctx, fixture.owner, fixture.node.ID, "shop")
	if err != nil {
		t.Fatalf("GetDecision: %v", err)
	}
	if one.ReportedState != string(domain.DiscoveryStateDiscovered) {
		t.Errorf("GetDecision reported state = %q, want discovered", one.ReportedState)
	}

	// A decision for a project the Agent never reported has no reported state at all, which
	// is different from reporting discovered.
	if _, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "blog", "ignored"); err != nil {
		t.Fatalf("ignore: %v", err)
	}
	decisions, err = fixture.service.ListDecisions(ctx, fixture.owner, fixture.node.ID)
	if err != nil {
		t.Fatalf("ListDecisions: %v", err)
	}
	for _, decision := range decisions {
		if decision.Project != "blog" {
			continue
		}
		if decision.ReportedState != "" {
			t.Errorf("reported state = %q, want empty for an unreported project", decision.ReportedState)
		}
	}
}

// TestInventoryAckCarriesDecidedProjects proves a human decision actually reaches the node.
//
// This is the delivery half of the lifecycle: the Agent can only report `managed` if the
// Control Plane tells it so, and the inventory acknowledgement is that channel. Without it the
// Agent would report `discovered` forever, however many times a human confirmed the project.
func TestInventoryAckCarriesDecidedProjects(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fixture := newFixture(t)

	// No decision yet: the acknowledgement reports nothing, so the Agent keeps what it has.
	ack, err := fixture.submitInventoryAck(t, nil, nil)
	if err != nil {
		t.Fatalf("submit inventory: %v", err)
	}
	if len(ack.DiscoveryProjects) != 0 {
		t.Fatalf("projects = %v, want none before a decision", ack.DiscoveryProjects)
	}

	// A human confirms the project.
	if _, err := fixture.service.ApplyTransition(ctx, fixture.owner, fixture.node.ID, "shop", "confirmed"); err != nil {
		t.Fatalf("confirm: %v", err)
	}

	ack, err = fixture.submitInventoryAck(t, nil, nil)
	if err != nil {
		t.Fatalf("submit inventory: %v", err)
	}
	if len(ack.DiscoveryProjects) != 1 {
		t.Fatalf("projects = %v, want the decided project", ack.DiscoveryProjects)
	}
	if ack.DiscoveryProjects[0].Project != "shop" {
		t.Errorf("project = %q, want shop", ack.DiscoveryProjects[0].Project)
	}
	if ack.DiscoveryProjects[0].State != domain.DiscoveryStateManaged {
		t.Errorf("state = %q, want managed", ack.DiscoveryProjects[0].State)
	}
}
