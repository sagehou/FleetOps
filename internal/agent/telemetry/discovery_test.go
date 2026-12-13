package telemetry_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/discovery"
	"github.com/sagehou/FleetOps/internal/agent/state"
	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// fakeDockerDiscovery is a settable DockerDiscovery.
type fakeDockerDiscovery struct {
	containers []adapters.ContainerState
	err        error
	// capability is the availability the fake reports. The zero value reports an available
	// Engine so a test that only cares about containers does not have to set one.
	capability adapters.DockerCapability
	calls      int
}

// Discover implements telemetry.DockerDiscovery.
func (f *fakeDockerDiscovery) Discover(context.Context) ([]adapters.ContainerState, error) {
	f.calls++
	if f.err != nil {
		return f.containers, f.err
	}
	return append([]adapters.ContainerState(nil), f.containers...), nil
}

// Capability implements telemetry.DockerDiscovery.
func (f *fakeDockerDiscovery) Capability(context.Context) adapters.DockerCapability {
	if f.capability.State == "" {
		return adapters.DockerCapability{
			State:         adapters.CapabilityStateAvailable,
			ServerVersion: "27.3.1",
			APIVersion:    "1.44",
			OSType:        "linux",
			Architecture:  "amd64",
		}
	}
	return f.capability
}

// discoveredStack is one Compose project with a healthy web service.
func discoveredStack() []adapters.ContainerState {
	return []adapters.ContainerState{
		{
			ID:                 "aaa111",
			Name:               "shop-web-1",
			Image:              "nginx:1.27",
			ImageDigest:        "sha256:1111",
			Status:             "running",
			Health:             "healthy",
			ComposeProject:     "shop",
			ComposeService:     "web",
			ComposeWorkingDir:  "/srv/shop",
			ComposeConfigFiles: []string{"/srv/shop/compose.yaml"},
			Ports:              []string{"8080:80/tcp"},
		},
		{
			ID:             "bbb222",
			Name:           "shop-db-1",
			Image:          "postgres:16",
			Status:         "running",
			ComposeProject: "shop",
			ComposeService: "db",
		},
	}
}

// collectInventory queues one snapshot and returns the delivered report.
//
// The upload path is the same one production uses: the snapshot is written to the durable
// outbox and drained by the upload loop, so the test proves discovery survives the real
// queue rather than only the in-memory construction.
func collectInventory(t *testing.T, fixture *agentFixture) generated.InventoryReport {
	t.Helper()

	ctx := context.Background()
	if err := fixture.manager.CollectInventory(ctx); err != nil {
		t.Fatalf("CollectInventory: %v", err)
	}
	if err := fixture.manager.Upload(ctx); err != nil {
		t.Fatalf("UploadPending: %v", err)
	}
	reports := fixture.up.inventoryCalls()
	if len(reports) == 0 {
		t.Fatal("no inventory report was delivered")
	}
	// The uploader accumulates across collections, so the newest report is the one this
	// call produced.
	return reports[len(reports)-1]
}

// TestInventoryIncludesDiscoveredResources proves Docker and Compose discovery reaches the
// Control Plane on the existing inventory path rather than a second report type.
func TestInventoryIncludesDiscoveredResources(t *testing.T) {
	t.Parallel()

	docker := &fakeDockerDiscovery{containers: discoveredStack()}
	fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
	})

	report := collectInventory(t, fixture)

	if docker.calls != 1 {
		t.Errorf("discovery calls = %d, want 1", docker.calls)
	}
	if report.Incomplete != nil && *report.Incomplete {
		t.Error("a successful discovery must not mark the snapshot incomplete")
	}

	kinds := map[generated.ResourceKind]int{}
	for _, resource := range report.Resources {
		kinds[resource.Kind]++
	}
	// The node resource is still there: discovery adds to the snapshot, it does not replace it.
	if kinds[generated.ResourceKindNode] != 1 {
		t.Errorf("node resources = %d, want 1", kinds[generated.ResourceKindNode])
	}
	if kinds[generated.ResourceKindContainer] != 2 {
		t.Errorf("container resources = %d, want 2", kinds[generated.ResourceKindContainer])
	}
	if kinds[generated.ResourceKindComposeProject] != 1 {
		t.Errorf("project resources = %d, want 1", kinds[generated.ResourceKindComposeProject])
	}
	if kinds[generated.ResourceKindComposeService] != 2 {
		t.Errorf("service resources = %d, want 2", kinds[generated.ResourceKindComposeService])
	}

	// Every discovered resource is `unverified` and owned by this node. An Agent observation
	// never claims a confirmed relationship.
	for _, resource := range report.Resources {
		if resource.Kind == generated.ResourceKindNode {
			continue
		}
		if resource.Visibility != generated.ResourceVisibility(contract.ResourceVisibilityUnverified) {
			t.Errorf("resource %s visibility = %q, want unverified", resource.ID, resource.Visibility)
		}
		if resource.NodeID == nil || *resource.NodeID != report.NodeID {
			t.Errorf("resource %s is not owned by the reporting node", resource.ID)
		}
		if resource.Provenance == nil {
			t.Errorf("resource %s has no provenance", resource.ID)
		} else if resource.Provenance.Source != generated.RelationshipSource(contract.RelationshipSourceAgentDiscovery) {
			t.Errorf("resource %s provenance = %q", resource.ID, resource.Provenance.Source)
		}
		if resource.DisplayName == "" {
			t.Errorf("resource %s has no display name", resource.ID)
		}
	}
}

// TestInventoryCarriesNoSensitiveContainerData is the acceptance criterion "sensitive fields
// never reach the API" proven on the encoded wire document.
func TestInventoryCarriesNoSensitiveContainerData(t *testing.T) {
	t.Parallel()

	docker := &fakeDockerDiscovery{containers: discoveredStack()}
	fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
	})
	report := collectInventory(t, fixture)

	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("encode report: %v", err)
	}
	document := string(encoded)

	// A container's environment, a Compose secrets path and a mount source are the values a
	// careless implementation would include. None may appear.
	for _, forbidden := range []string{"Env", "DB_PASSWORD", ".env", "secrets/", "Source"} {
		if strings.Contains(document, forbidden) {
			t.Errorf("the inventory document contains %q", forbidden)
		}
	}
	// The report must be valid against the contract's own vocabulary.
	for _, resource := range report.Resources {
		if _, err := contract.ParseResourceKind(string(resource.Kind)); err != nil {
			t.Errorf("kind %q: %v", resource.Kind, err)
		}
		if _, err := contract.ParseResourceVisibility(string(resource.Visibility)); err != nil {
			t.Errorf("visibility %q: %v", resource.Visibility, err)
		}
	}
}

// TestEveryUnavailableStateReachesTheSnapshot is the acceptance criterion
// "unavailable, permission-denied and incompatible-version states are stated explicitly".
//
// Each case pairs the Agent-side state with the contract value it must produce. Keeping both
// columns in one table is what makes the mapping falsifiable: collapsing two contract values
// into one, or forgetting a case, fails here. The Agent taxonomy is deliberately narrower than
// the contract's, so the two are not interchangeable and the conversion is asserted rather
// than assumed.
func TestEveryUnavailableStateReachesTheSnapshot(t *testing.T) {
	t.Parallel()

	cases := []struct {
		state      adapters.CapabilityState
		want       contract.CollectorAvailability
		capability adapters.DockerCapability
		wantIncom  bool
	}{
		{
			// An available Engine is the only state that reports identity, because it is the
			// only one where a version was actually read.
			state: adapters.CapabilityStateAvailable,
			want:  contract.CollectorAvailabilityAvailable,
			capability: adapters.DockerCapability{
				State:         adapters.CapabilityStateAvailable,
				ServerVersion: "27.3.1",
				APIVersion:    "1.44",
				OSType:        "linux",
				Architecture:  "amd64",
			},
			wantIncom: false,
		},
		{state: adapters.CapabilityStateUnavailable, want: contract.CollectorAvailabilityNotInstalled, wantIncom: true},
		{state: adapters.CapabilityStatePermissionDenied, want: contract.CollectorAvailabilityPermissionDenied, wantIncom: true},
		{state: adapters.CapabilityStateRestricted, want: contract.CollectorAvailabilityRestricted, wantIncom: true},
		{state: adapters.CapabilityStateUnsupportedVersion, want: contract.CollectorAvailabilityUnsupportedVersion, wantIncom: true},
		{state: adapters.CapabilityStateFailed, want: contract.CollectorAvailabilityQueryFailed, wantIncom: true},
	}

	for _, testCase := range cases {
		t.Run(string(testCase.want), func(t *testing.T) {
			t.Parallel()

			capability := testCase.capability
			if capability.State == "" {
				capability = adapters.DockerCapability{State: testCase.state}
			}
			docker := &fakeDockerDiscovery{
				containers: discoveredStack(),
				capability: capability,
				err:        discoverErrFor(testCase.state),
			}
			fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
				config.Docker = docker
			})
			report := collectInventory(t, fixture)

			if len(report.Collectors) != 1 {
				t.Fatalf("collectors = %d, want 1", len(report.Collectors))
			}
			collector := report.Collectors[0]
			if collector.Collector != agenttelemetry.CollectorNameDocker {
				t.Errorf("collector name = %q, want docker", collector.Collector)
			}
			// Compared as strings: the contract vocabulary and the generated wire type are
			// deliberately distinct Go types, and the assertion is about the value, not the type.
			if string(collector.State) != string(testCase.want) {
				t.Fatalf("state = %q, want %q", collector.State, testCase.want)
			}
			if report.Incomplete == nil || *report.Incomplete != testCase.wantIncom {
				t.Errorf("incomplete = %v, want %v", report.Incomplete, testCase.wantIncom)
			}

			// Identity is reported only when the Engine was actually read.
			if testCase.state == adapters.CapabilityStateAvailable {
				if collector.ServerVersion == nil || *collector.ServerVersion == "" {
					t.Error("an available collector must report its Engine version")
				}
				if collector.APIVersion == nil || *collector.APIVersion == "" {
					t.Error("an available collector must report its API version")
				}
			} else if collector.ServerVersion != nil || collector.APIVersion != nil {
				t.Errorf("an unavailable collector reported a version: %v/%v",
					collector.ServerVersion, collector.APIVersion)
			}
		})
	}
}

// TestAvailableCapabilityWithFailedReadReportsQueryFailed proves a reachable Engine whose
// container read failed is not reported available: the snapshot is partial and its Docker
// resources must not participate in missing detection.
func TestAvailableCapabilityWithFailedReadReportsQueryFailed(t *testing.T) {
	t.Parallel()

	docker := &fakeDockerDiscovery{
		containers: discoveredStack(),
		capability: adapters.DockerCapability{
			State:         adapters.CapabilityStateAvailable,
			ServerVersion: "27.3.1",
			APIVersion:    "1.44",
			OSType:        "linux",
			Architecture:  "amd64",
		},
		err: adapters.ErrQueryFailed,
	}
	fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
	})
	report := collectInventory(t, fixture)

	if len(report.Collectors) != 1 {
		t.Fatalf("collectors = %d, want 1", len(report.Collectors))
	}
	collector := report.Collectors[0]
	if collector.State != generated.CollectorAvailability(contract.CollectorAvailabilityQueryFailed) {
		t.Errorf("state = %q, want query_failed", collector.State)
	}
	if collector.ServerVersion != nil || collector.APIVersion != nil {
		t.Errorf("a failed read reported an Engine version: %v/%v",
			collector.ServerVersion, collector.APIVersion)
	}
	if report.Incomplete == nil || !*report.Incomplete {
		t.Error("a failed read did not mark the snapshot incomplete")
	}
}

// discoverErrFor returns the adapter error a given state would produce.
func discoverErrFor(state adapters.CapabilityState) error {
	switch state {
	case adapters.CapabilityStateAvailable:
		return nil
	case adapters.CapabilityStatePermissionDenied:
		return adapters.ErrPermissionDenied
	case adapters.CapabilityStateRestricted:
		return adapters.ErrCapabilityRestricted
	case adapters.CapabilityStateUnsupportedVersion:
		return adapters.ErrUnsupportedVersion
	case adapters.CapabilityStateFailed:
		return adapters.ErrQueryFailed
	default:
		return adapters.ErrCapabilityUnavailable
	}
}

// TestDiscoveryFailureMarksSnapshotIncomplete covers the three unavailable states: a failed
// discovery must still report the node, must not fail the snapshot, and must mark it partial
// so the Control Plane never reads "no containers" into an unreadable host.
func TestDiscoveryFailureMarksSnapshotIncomplete(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
	}{
		{name: "docker not installed", err: adapters.ErrCapabilityUnavailable},
		{name: "permission denied", err: adapters.ErrPermissionDenied},
		{name: "unsupported version", err: adapters.ErrUnsupportedVersion},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			docker := &fakeDockerDiscovery{err: testCase.err}
			fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
				config.Docker = docker
			})

			// Collection must succeed: an unavailable capability is a fact, not a failure.
			report := collectInventory(t, fixture)

			if report.Incomplete == nil || !*report.Incomplete {
				t.Fatalf("incomplete = %v, want true for %v", report.Incomplete, testCase.err)
			}
			if len(report.Resources) != 1 {
				t.Fatalf("resources = %d, want only the node resource", len(report.Resources))
			}
			if report.Resources[0].Kind != generated.ResourceKindNode {
				t.Errorf("resource kind = %q, want node", report.Resources[0].Kind)
			}
		})
	}
}

// TestDiscoverySuccessIsExplicitlyComplete distinguishes "read the host and found nothing"
// from "could not read the host".
func TestDiscoverySuccessIsExplicitlyComplete(t *testing.T) {
	t.Parallel()

	docker := &fakeDockerDiscovery{}
	fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
	})
	report := collectInventory(t, fixture)

	if report.Incomplete == nil {
		t.Fatal("incomplete must be sent explicitly, so complete and unknown are distinguishable")
	}
	if *report.Incomplete {
		t.Error("an empty but readable host is a complete observation")
	}
	if len(report.Resources) != 1 {
		t.Errorf("resources = %d, want only the node resource", len(report.Resources))
	}
}

// TestDiscoveryIsIdempotentAcrossCollections proves a repeated collection produces the same
// resource identities, so ingestion updates instead of duplicating.
func TestDiscoveryIsIdempotentAcrossCollections(t *testing.T) {
	t.Parallel()

	docker := &fakeDockerDiscovery{containers: discoveredStack()}
	fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
	})

	first := collectInventory(t, fixture)
	fixture.clock.Advance(time.Minute)
	second := collectInventory(t, fixture)

	firstIDs := make([]generated.ResourceID, 0, len(first.Resources))
	for _, resource := range first.Resources {
		firstIDs = append(firstIDs, resource.ID)
	}
	secondIDs := make([]generated.ResourceID, 0, len(second.Resources))
	for _, resource := range second.Resources {
		secondIDs = append(secondIDs, resource.ID)
	}
	if len(firstIDs) != len(secondIDs) {
		t.Fatalf("resource count changed: %d -> %d", len(firstIDs), len(secondIDs))
	}
	for index := range firstIDs {
		if firstIDs[index] != secondIDs[index] {
			t.Errorf("resource %d id changed: %q -> %q", index, firstIDs[index], secondIDs[index])
		}
	}
	// Each collection is its own batch, so a retry of either is deduplicated independently.
	if first.BatchID == second.BatchID {
		t.Error("two collections must not share a batch id")
	}
}

// TestManagedProjectStateFlowsThroughInventory proves a human decision is actually reported.
//
// It goes through the production assembly: the Control Plane returns the decision in the
// inventory acknowledgement, the manager persists it into the real Agent database, and the
// *next* snapshot carries `managed`. Nothing here sets the state by hand, so removing the
// acknowledgement handling — or the persistence — makes the test fail.
func TestManagedProjectStateFlowsThroughInventory(t *testing.T) {
	t.Parallel()

	nodeID := domain.NodeID("94444444-4444-4444-4444-444444444444")
	docker := &fakeDockerDiscovery{containers: discoveredStack()}
	fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
	})
	// The Control Plane confirms the project, and says so in the acknowledgement.
	fixture.up.setInventoryDecisions(generated.ProjectDecision{
		Project: "shop",
		State:   generated.DiscoveryStateManaged,
	})

	// First snapshot: nothing is decided yet, so the project is discovered.
	first := collectInventory(t, fixture)
	projectID := generated.ResourceID(discovery.ProjectResourceID(nodeID, "shop"))
	project, found := findResource(first, projectID)
	if !found {
		t.Fatalf("the project resource %s is missing from the snapshot", projectID)
	}
	if project.DiscoveryState == nil {
		t.Fatal("the first snapshot carries no discovery state")
	}
	if *project.DiscoveryState != generated.DiscoveryState(discovery.StateDiscovered) {
		t.Fatalf("the first snapshot = %q, want discovered before any acknowledgement",
			*project.DiscoveryState)
	}

	// Second snapshot: the persisted decision must now be reported.
	fixture.clock.Advance(time.Minute)
	second := collectInventory(t, fixture)
	project, found = findResource(second, projectID)
	if !found {
		t.Fatalf("the project resource %s is missing from the second snapshot", projectID)
	}
	if project.Kind != generated.ResourceKindComposeProject {
		t.Errorf("kind = %q, want compose_project", project.Kind)
	}
	if project.DiscoveryState == nil {
		t.Fatal("the project resource carries no discovery state")
	}
	if *project.DiscoveryState != generated.DiscoveryState(discovery.StateManaged) {
		t.Errorf("discovery state = %q, want managed", *project.DiscoveryState)
	}
	// Adoption is a discovery-lifecycle decision; promoting the graph edge is a separate
	// confirmation, so visibility stays unverified.
	if project.Visibility != generated.ResourceVisibility(contract.ResourceVisibilityUnverified) {
		t.Errorf("visibility = %q, want unverified", project.Visibility)
	}

	// The service resource follows its project, so a managed project is not half-reported.
	serviceID := generated.ResourceID(discovery.ServiceResourceID(nodeID, "shop", "web"))
	service, found := findResource(second, serviceID)
	if !found {
		t.Fatalf("the service resource %s is missing from the second snapshot", serviceID)
	}
	if service.DiscoveryState == nil || *service.DiscoveryState != generated.DiscoveryState(discovery.StateManaged) {
		t.Errorf("service discovery state = %v, want managed", service.DiscoveryState)
	}
}

// TestDecisionSurvivesARestart proves the decision is durable, not only remembered in memory.
//
// It rebuilds the store from the same database, which is what a restart does, and asserts the
// state is still reported. This would fail if the announced state were kept in a map only.
func TestDecisionSurvivesARestart(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	nodeID := domain.NodeID("94444444-4444-4444-4444-444444444444")
	docker := &fakeDockerDiscovery{containers: discoveredStack()}
	fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
	})
	fixture.up.setInventoryDecisions(generated.ProjectDecision{
		Project: "shop",
		State:   generated.DiscoveryStateIgnored,
	})
	collectInventory(t, fixture)

	// Rebuild from the same database, exactly as a process restart does.
	restarted, err := state.NewDiscoveryStates(ctx, fixture.db)
	if err != nil {
		t.Fatalf("reload discovery states: %v", err)
	}
	ref := discovery.ProjectRef{NodeID: nodeID, Project: "shop"}
	if got := restarted.State(ref); got != discovery.StateIgnored {
		t.Errorf("reloaded state = %q, want ignored", got)
	}
}

// TestUnmanagedProjectIsNotReportedAsManaged is the negative half: without a decision the
// project must stay discovered, so the previous test cannot pass by accident.
func TestUnmanagedProjectIsNotReportedAsManaged(t *testing.T) {
	t.Parallel()

	nodeID := domain.NodeID("94444444-4444-4444-4444-444444444444")
	docker := &fakeDockerDiscovery{containers: discoveredStack()}
	// No acknowledgement decisions at all: nothing has been decided.
	fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
	})
	report := collectInventory(t, fixture)

	projectID := generated.ResourceID(discovery.ProjectResourceID(nodeID, "shop"))
	project, found := findResource(report, projectID)
	if !found {
		t.Fatalf("the project resource %s is missing from the snapshot", projectID)
	}
	if project.DiscoveryState == nil {
		t.Fatal("the project resource carries no discovery state")
	}
	if *project.DiscoveryState != generated.DiscoveryState(discovery.StateDiscovered) {
		t.Errorf("discovery state = %q, want discovered", *project.DiscoveryState)
	}
}

// TestEveryDiscoveryStateIsReported proves each declared state reaches the wire, so the
// mapping cannot silently collapse two states into one.
func TestEveryDiscoveryStateIsReported(t *testing.T) {
	t.Parallel()

	nodeID := domain.NodeID("94444444-4444-4444-4444-444444444444")

	for _, state := range contract.DiscoveryStateValues {
		t.Run(string(state), func(t *testing.T) {
			t.Parallel()

			docker := &fakeDockerDiscovery{containers: discoveredStack()}
			fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
				config.Docker = docker
			})
			fixture.up.setInventoryDecisions(generated.ProjectDecision{
				Project: "shop",
				State:   generated.DiscoveryState(state),
			})
			// The decision arrives with the first acknowledgement; the second snapshot reports it.
			collectInventory(t, fixture)

			fixture.clock.Advance(time.Minute)
			report := collectInventory(t, fixture)

			projectID := generated.ResourceID(discovery.ProjectResourceID(nodeID, "shop"))
			project, found := findResource(report, projectID)
			if !found {
				t.Fatalf("the project resource %s is missing", projectID)
			}
			if project.DiscoveryState == nil || *project.DiscoveryState != generated.DiscoveryState(state) {
				t.Errorf("discovery state = %v, want %q", project.DiscoveryState, state)
			}
		})
	}
}

// TestUndeclaredDecisionIsNotStored keeps an invented state from the wire out of the store.
func TestUndeclaredDecisionIsNotStored(t *testing.T) {
	t.Parallel()

	nodeID := domain.NodeID("94444444-4444-4444-4444-444444444444")
	docker := &fakeDockerDiscovery{containers: discoveredStack()}
	fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
	})
	fixture.up.setInventoryDecisions(generated.ProjectDecision{
		Project: "shop",
		State:   generated.DiscoveryState("adopted"),
	})
	collectInventory(t, fixture)

	ref := discovery.ProjectRef{NodeID: nodeID, Project: "shop"}
	if got := fixture.projects.State(ref); got != discovery.StateDiscovered {
		t.Errorf("state = %q, want discovered for an undeclared value", got)
	}
}

// findResource returns one resource from the report.
func findResource(report generated.InventoryReport, id generated.ResourceID) (generated.Resource, bool) {
	for _, resource := range report.Resources {
		if resource.ID == id {
			return resource, true
		}
	}
	return generated.Resource{}, false
}

// TestNoDockerAdapterIsNotAnIncompleteSnapshot proves the difference between "this Agent does
// not do discovery" and "this host has no Docker": only the second is partial evidence.
func TestNoDockerAdapterIsNotAnIncompleteSnapshot(t *testing.T) {
	t.Parallel()

	fixture := newAgentFixture(t, nil)
	report := collectInventory(t, fixture)

	if report.Incomplete != nil && *report.Incomplete {
		t.Error("an Agent without a discovery adapter is not reporting partial evidence")
	}
	if len(report.Resources) != 1 {
		t.Errorf("resources = %d, want only the node resource", len(report.Resources))
	}
}

// TestDiscoveryFailureDoesNotFailCollection keeps a broken Docker socket from stopping
// inventory, which is what "never fail the process" means for the collection loop.
func TestDiscoveryFailureDoesNotFailCollection(t *testing.T) {
	t.Parallel()

	docker := &fakeDockerDiscovery{err: errors.New("socket closed")}
	fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
	})
	if err := fixture.manager.CollectInventory(context.Background()); err != nil {
		t.Fatalf("CollectInventory must not fail on a discovery error: %v", err)
	}
}

// TestInventoryReportsTypedRelationships proves the graph edges implied by discovery travel in
// the same snapshot as the resources, with the Agent's unverified provenance.
func TestInventoryReportsTypedRelationships(t *testing.T) {
	t.Parallel()

	docker := &fakeDockerDiscovery{containers: discoveredStack()}
	fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
	})
	report := collectInventory(t, fixture)

	nodeID := domain.NodeID("94444444-4444-4444-4444-444444444444")
	containerID := generated.ResourceID(discovery.ContainerResourceID(nodeID, "aaa111"))
	projectID := generated.ResourceID(discovery.ProjectResourceID(nodeID, "shop"))
	serviceID := generated.ResourceID(discovery.ServiceResourceID(nodeID, "shop", "web"))
	key := func(from generated.ResourceID, kind generated.RelationshipType,
		to generated.ResourceID) string {
		return string(from) + "\x1f" + string(kind) + "\x1f" + string(to)
	}
	edges := make(map[string]generated.ResourceRelationship, len(report.Relationships))
	for _, relationship := range report.Relationships {
		edges[key(relationship.FromResourceID, relationship.RelationshipType,
			relationship.ToResourceID)] = relationship
	}
	wanted := []string{
		key(generated.ResourceID(nodeID), generated.RelationshipTypeContains, containerID),
		key(containerID, generated.RelationshipTypeRunsOn, generated.ResourceID(nodeID)),
		key(generated.ResourceID(nodeID), generated.RelationshipTypeContains, projectID),
		key(projectID, generated.RelationshipTypeContains, serviceID),
		key(serviceID, generated.RelationshipTypeContains, containerID),
	}
	for _, edgeKey := range wanted {
		relationship, found := edges[edgeKey]
		if !found {
			t.Errorf("missing relationship %q", edgeKey)
			continue
		}
		if relationship.Source != generated.RelationshipSourceAgentDiscovery {
			t.Errorf("relationship %q source = %q", edgeKey, relationship.Source)
		}
		if relationship.Visibility != generated.ResourceVisibilityUnverified {
			t.Errorf("relationship %q visibility = %q", edgeKey, relationship.Visibility)
		}
		if relationship.ObservedAt == nil || relationship.ObservedAt.IsZero() {
			t.Errorf("relationship %q has no observation instant", edgeKey)
		}
	}

	// Every endpoint must be one of the resources in this snapshot (or the node identity),
	// which is the invariant the Control Plane enforces before storing an edge.
	resources := make(map[generated.ResourceID]struct{}, len(report.Resources))
	for _, resource := range report.Resources {
		resources[resource.ID] = struct{}{}
	}
	resources[generated.ResourceID(nodeID)] = struct{}{}
	for _, relationship := range report.Relationships {
		if _, found := resources[relationship.FromResourceID]; !found {
			t.Errorf("relationship source %q is not in the snapshot", relationship.FromResourceID)
		}
		if _, found := resources[relationship.ToResourceID]; !found {
			t.Errorf("relationship target %q is not in the snapshot", relationship.ToResourceID)
		}
	}
}
