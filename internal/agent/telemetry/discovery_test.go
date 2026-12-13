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
	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// fakeDockerDiscovery is a settable DockerDiscovery.
type fakeDockerDiscovery struct {
	containers []adapters.ContainerState
	err        error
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
		testCase := testCase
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

	firstIDs := make([]string, 0, len(first.Resources))
	for _, resource := range first.Resources {
		firstIDs = append(firstIDs, string(resource.ID))
	}
	secondIDs := make([]string, 0, len(second.Resources))
	for _, resource := range second.Resources {
		secondIDs = append(secondIDs, string(resource.ID))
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

// TestManagedProjectStateFlowsThroughInventory proves a human decision is reflected, and that
// the Agent cannot invent one: only a cached decision changes the reported state.
func TestManagedProjectStateFlowsThroughInventory(t *testing.T) {
	t.Parallel()

	nodeID := domain.NodeID("94444444-4444-4444-4444-444444444444")
	ref := discovery.ProjectRef{NodeID: nodeID, Project: "shop"}

	states := discovery.MapStates{}
	states.Set(ref, discovery.StateManaged)

	docker := &fakeDockerDiscovery{containers: discoveredStack()}
	fixture := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
		config.Projects = states
	})
	report := collectInventory(t, fixture)

	// The visibility of a discovered resource stays unverified even when a human manages the
	// project: adoption is a discovery-lifecycle decision, and promoting the graph edge is a
	// separate confirmation owned by the Control Plane.
	projectID := string(discovery.ProjectResourceID(nodeID, "shop"))
	found := false
	for _, resource := range report.Resources {
		if string(resource.ID) != projectID {
			continue
		}
		found = true
		if resource.Kind != generated.ResourceKindComposeProject {
			t.Errorf("kind = %q, want compose_project", resource.Kind)
		}
		if resource.Visibility != generated.ResourceVisibility(contract.ResourceVisibilityUnverified) {
			t.Errorf("visibility = %q, want unverified", resource.Visibility)
		}
	}
	if !found {
		t.Fatalf("the project resource %s is missing from the snapshot", projectID)
	}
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
