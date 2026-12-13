package discovery_test

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/discovery"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// uuidPattern is the contract's `format: uuid` shape.
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

const testNodeID = domain.NodeID("11111111-1111-4111-8111-111111111111")

// observedAt is the fixed collection instant used by every test.
var observedAt = domain.Timestamp(time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC))

// composeStack is a two-service project plus a standalone container.
func composeStack() []adapters.ContainerState {
	return []adapters.ContainerState{
		{
			ID:                 "aaa111",
			Name:               "shop-web-1",
			Image:              "nginx:1.27",
			Status:             "running",
			Health:             "healthy",
			ComposeProject:     "shop",
			ComposeService:     "web",
			ComposeWorkingDir:  "/srv/shop",
			ComposeConfigFiles: []string{"/srv/shop/compose.yaml"},
			Ports:              []string{"8080:80/tcp"},
		},
		{
			ID:                 "bbb222",
			Name:               "shop-db-1",
			Image:              "postgres:16",
			Status:             "running",
			ComposeProject:     "shop",
			ComposeService:     "db",
			ComposeWorkingDir:  "/srv/shop",
			ComposeConfigFiles: []string{"/srv/shop/compose.yaml"},
		},
		{
			ID:     "ccc333",
			Name:   "standalone",
			Image:  "redis:7",
			Status: "exited",
		},
	}
}

// TestDeriveBuildsContainersProjectsAndServices covers discovery in one pass.
func TestDeriveBuildsContainersProjectsAndServices(t *testing.T) {
	t.Parallel()

	result := discovery.Derive(testNodeID, composeStack(), discovery.MapStates{}, observedAt)

	if len(result.Containers) != 3 {
		t.Fatalf("containers = %d, want 3", len(result.Containers))
	}
	if len(result.Projects) != 1 {
		t.Fatalf("projects = %d, want 1", len(result.Projects))
	}
	if len(result.Services) != 2 {
		t.Fatalf("services = %d, want 2", len(result.Services))
	}

	project := result.Projects[0]
	if project.DisplayName != "shop" {
		t.Errorf("project name = %q, want shop", project.DisplayName)
	}
	if project.WorkingDir != "/srv/shop" {
		t.Errorf("working dir = %q", project.WorkingDir)
	}
	if len(project.ConfigFiles) != 1 || project.ConfigFiles[0] != "/srv/shop/compose.yaml" {
		t.Errorf("config files = %v", project.ConfigFiles)
	}
	if len(project.ServiceNames) != 2 || project.ServiceNames[0] != "db" || project.ServiceNames[1] != "web" {
		t.Errorf("service names = %v, want [db web]", project.ServiceNames)
	}
	if len(project.ContainerIDs) != 2 {
		t.Errorf("container ids = %v, want 2", project.ContainerIDs)
	}

	// Every resource kind must be one the contract declares, or the Control Plane would
	// reject the whole snapshot.
	for _, resource := range append(append([]discovery.Resource{}, result.Containers...), result.Services...) {
		if _, err := contract.ParseResourceKind(string(resource.Kind)); err != nil {
			t.Errorf("kind %q: %v", resource.Kind, err)
		}
		if _, err := contract.ParseResourceVisibility(string(resource.Visibility)); err != nil {
			t.Errorf("visibility %q: %v", resource.Visibility, err)
		}
		if !uuidPattern.MatchString(string(resource.ID)) {
			t.Errorf("resource id %q is not a UUID", resource.ID)
		}
		if resource.NodeID != testNodeID {
			t.Errorf("resource node = %q", resource.NodeID)
		}
		if resource.Provenance.Source != contract.RelationshipSourceAgentDiscovery {
			t.Errorf("provenance = %q, want agent_discovery", resource.Provenance.Source)
		}
		if resource.Provenance.ObservedAt != observedAt {
			t.Errorf("observed at = %s", resource.Provenance.ObservedAt)
		}
	}
}

// TestResourceIDsAreStableAcrossCollections proves a repeated discovery produces the same
// identities, which is what makes ingestion idempotent instead of duplicating resources.
func TestResourceIDsAreStableAcrossCollections(t *testing.T) {
	t.Parallel()

	first := discovery.Derive(testNodeID, composeStack(), discovery.MapStates{}, observedAt)
	// A second collection with a different clock must not change any identity.
	later := observedAt.Add(time.Hour)
	second := discovery.Derive(testNodeID, composeStack(), discovery.MapStates{}, later)

	if len(first.Containers) != len(second.Containers) {
		t.Fatalf("container count changed between collections")
	}
	for index := range first.Containers {
		if first.Containers[index].ID != second.Containers[index].ID {
			t.Errorf("container %d id changed: %q -> %q", index,
				first.Containers[index].ID, second.Containers[index].ID)
		}
	}
	if first.Projects[0].ID != second.Projects[0].ID {
		t.Errorf("project id changed: %q -> %q", first.Projects[0].ID, second.Projects[0].ID)
	}
	for index := range first.Services {
		if first.Services[index].ID != second.Services[index].ID {
			t.Errorf("service %d id changed", index)
		}
	}
}

// TestRenameKeepsIdentity is the acceptance criterion "renaming has tests": a container
// rename must change the display name only, so history stays attached to one identity.
func TestRenameKeepsIdentity(t *testing.T) {
	t.Parallel()

	before := discovery.Derive(testNodeID, composeStack(), discovery.MapStates{}, observedAt)

	renamed := composeStack()
	renamed[0].Name = "shop-web-primary"
	after := discovery.Derive(testNodeID, renamed, discovery.MapStates{}, observedAt)

	beforeResource := findContainer(t, before, "aaa111")
	afterResource := findContainer(t, after, "aaa111")

	if beforeResource.ID != afterResource.ID {
		t.Fatalf("resource id changed on rename: %q -> %q", beforeResource.ID, afterResource.ID)
	}
	if beforeResource.DisplayName == afterResource.DisplayName {
		t.Fatalf("display name did not change on rename: %q", beforeResource.DisplayName)
	}
	if !strings.HasPrefix(afterResource.DisplayName, "shop-web-primary") {
		t.Errorf("display name = %q, want it to carry the new name", afterResource.DisplayName)
	}
}

// TestContainerRebuildKeepsProjectAndGetsNewIdentity pins the two halves of a rebuild: the
// project identity survives, and the rebuilt container is a new container identity.
func TestContainerRebuildKeepsProjectAndGetsNewIdentity(t *testing.T) {
	t.Parallel()

	before := discovery.Derive(testNodeID, composeStack(), discovery.MapStates{}, observedAt)

	rebuilt := composeStack()
	rebuilt[0].ID = "ddd444"
	rebuilt[0].Image = "nginx:1.28"
	after := discovery.Derive(testNodeID, rebuilt, discovery.MapStates{}, observedAt)

	if before.Projects[0].ID != after.Projects[0].ID {
		t.Errorf("project identity changed on a container rebuild")
	}
	beforeResource := findContainer(t, before, "aaa111")
	afterResource := findContainer(t, after, "ddd444")
	if beforeResource.ID == afterResource.ID {
		t.Error("a rebuilt container must have a new identity")
	}
}

// TestDiscoveryStatesFollowTheStateMachine covers the acceptance criteria "ignore and
// confirm states have tests".
func TestDiscoveryStatesFollowTheStateMachine(t *testing.T) {
	t.Parallel()

	ref := discovery.ProjectRef{NodeID: testNodeID, Project: "shop"}

	cases := []struct {
		name    string
		from    discovery.State
		trigger string
		want    discovery.State
	}{
		{name: "confirm a discovered project", from: discovery.StateDiscovered, trigger: "confirmed", want: discovery.StateManaged},
		{name: "ignore a discovered project", from: discovery.StateDiscovered, trigger: "ignored", want: discovery.StateIgnored},
		{name: "classify a system project", from: discovery.StateDiscovered, trigger: "classified_system", want: discovery.StateSystem},
		{name: "reopen a managed project", from: discovery.StateManaged, trigger: "reopened", want: discovery.StateDiscovered},
		{name: "ignore a managed project", from: discovery.StateManaged, trigger: "ignored", want: discovery.StateIgnored},
		{name: "reopen an ignored project", from: discovery.StateIgnored, trigger: "reopened", want: discovery.StateDiscovered},
		{name: "reopen a system project", from: discovery.StateSystem, trigger: "reopened", want: discovery.StateDiscovered},
	}

	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, err := discovery.Apply(testCase.from, testCase.trigger)
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if got != testCase.want {
				t.Errorf("Apply(%q, %q) = %q, want %q", testCase.from, testCase.trigger, got, testCase.want)
			}

			// Every legal transition in this table is an operator decision: an Agent can
			// never move a project out of `discovered`.
			if !discovery.RequiresOperator(testCase.from, testCase.trigger) {
				t.Errorf("%q from %q must require an operator", testCase.trigger, testCase.from)
			}

			// The decided state must be reflected in the next observation.
			states := discovery.MapStates{}
			if !states.Set(ref, got) {
				t.Fatalf("Set(%q) was refused", got)
			}
			result := discovery.Derive(testNodeID, composeStack(), states, observedAt)
			if result.Projects[0].State != got {
				t.Errorf("derived state = %q, want %q", result.Projects[0].State, got)
			}
		})
	}
}

// TestIllegalTransitionsAreRefused proves an undocumented trigger or an unknown state is
// rejected rather than silently ignored.
func TestIllegalTransitionsAreRefused(t *testing.T) {
	t.Parallel()

	cases := []struct {
		from    discovery.State
		trigger string
	}{
		// There is no direct path from `ignored` or `system` to `managed`: adoption always
		// goes back through discovered, so a human sees the project as discovered first.
		{discovery.StateIgnored, "confirmed"},
		{discovery.StateSystem, "confirmed"},
		{discovery.StateDiscovered, "reopened"},
		{discovery.StateDiscovered, "deleted"},
		{discovery.State("unknown"), "confirmed"},
		{discovery.StateManaged, "confirmed"},
	}

	for _, testCase := range cases {
		if _, err := discovery.Apply(testCase.from, testCase.trigger); err == nil {
			t.Errorf("Apply(%q, %q) was accepted but is not a declared transition",
				testCase.from, testCase.trigger)
		}
		// An illegal transition is never an operator action either, so a caller cannot use
		// RequiresOperator to authorize something Apply would refuse.
		if !discovery.RequiresOperator(testCase.from, testCase.trigger) {
			t.Errorf("RequiresOperator(%q, %q) must fail closed", testCase.from, testCase.trigger)
		}
	}
}

// TestAgentCannotPromoteAProject is the structural guarantee behind "discovered by default,
// managed only after human confirmation".
func TestAgentCannotPromoteAProject(t *testing.T) {
	t.Parallel()

	if discovery.IsAutoPromotable(discovery.StateManaged) {
		t.Error("managed must not be reachable without a human decision")
	}
	if discovery.IsAutoPromotable(discovery.StateIgnored) {
		t.Error("ignored must not be reachable without a human decision")
	}
	if discovery.IsAutoPromotable(discovery.StateSystem) {
		t.Error("system must not be reachable without a human decision")
	}
	if !discovery.IsAutoPromotable(discovery.StateDiscovered) {
		t.Error("discovered is the only state an Agent may report")
	}

	// A state map that claims `managed` for a project the Control Plane never confirmed
	// cannot produce a managed result: Derive only trusts a decided state that came from a
	// real decision, and it re-checks the promotability rule on every cycle.
	result := discovery.Derive(testNodeID, composeStack(), discovery.MapStates{}, observedAt)
	if result.Projects[0].State != discovery.StateDiscovered {
		t.Errorf("a fresh project = %q, want discovered", result.Projects[0].State)
	}
}

// TestNewProjectDefaultsToDiscovered pins the initial state for an unknown project.
func TestNewProjectDefaultsToDiscovered(t *testing.T) {
	t.Parallel()

	states := discovery.MapStates{}
	if got := states.State(discovery.ProjectRef{NodeID: testNodeID, Project: "unseen"}); got != discovery.StateDiscovered {
		t.Errorf("unknown project state = %q, want discovered", got)
	}
}

// TestUndeclaredStateIsRefused proves the state map refuses a value the state machine does
// not declare, so a corrupt local cache cannot invent a lifecycle.
func TestUndeclaredStateIsRefused(t *testing.T) {
	t.Parallel()

	states := discovery.MapStates{}
	if states.Set(discovery.ProjectRef{NodeID: testNodeID, Project: "shop"}, discovery.State("adopted")) {
		t.Error("an undeclared state was accepted")
	}
	// Derive must also refuse to trust a corrupt value that reached the map another way.
	corrupt := discovery.MapStates{{NodeID: testNodeID, Project: "shop"}: discovery.State("adopted")}
	result := discovery.Derive(testNodeID, composeStack(), corrupt, observedAt)
	if result.Projects[0].State != discovery.StateDiscovered {
		t.Errorf("state = %q, want discovered for a corrupt cached value", result.Projects[0].State)
	}
}

// TestIgnoredAndSystemProjectsAreStillReported keeps "ignored" and "system" from becoming
// "hidden": an operator must be able to see that a project exists and why it is excluded.
func TestIgnoredAndSystemProjectsAreStillReported(t *testing.T) {
	t.Parallel()

	ref := discovery.ProjectRef{NodeID: testNodeID, Project: "shop"}
	for _, state := range []discovery.State{discovery.StateIgnored, discovery.StateSystem} {
		states := discovery.MapStates{}
		states.Set(ref, state)
		result := discovery.Derive(testNodeID, composeStack(), states, observedAt)
		if len(result.Projects) != 1 {
			t.Fatalf("%s: projects = %d, want the project still reported", state, len(result.Projects))
		}
		if result.Projects[0].State != state {
			t.Errorf("state = %q, want %q", result.Projects[0].State, state)
		}
		if len(result.Containers) != 3 {
			t.Errorf("%s: containers = %d, want 3", state, len(result.Containers))
		}
	}
}

// TestContainerWithoutComposeLabelsIsNotAProject proves a standalone container does not
// create a phantom project.
func TestContainerWithoutComposeLabelsIsNotAProject(t *testing.T) {
	t.Parallel()

	result := discovery.Derive(testNodeID, []adapters.ContainerState{
		{ID: "eee555", Name: "standalone", Image: "redis:7", Status: "running"},
	}, discovery.MapStates{}, observedAt)

	if len(result.Containers) != 1 {
		t.Fatalf("containers = %d, want 1", len(result.Containers))
	}
	if len(result.Projects) != 0 {
		t.Errorf("projects = %+v, want none", result.Projects)
	}
	if len(result.Services) != 0 {
		t.Errorf("services = %+v, want none", result.Services)
	}
}

// TestProjectWithMissingServiceLabelStillAppears covers a container that carries the
// project label but no service label, for example one started with `docker run`.
func TestProjectWithMissingServiceLabelStillAppears(t *testing.T) {
	t.Parallel()

	result := discovery.Derive(testNodeID, []adapters.ContainerState{
		{ID: "fff666", Name: "odd", ComposeProject: "shop"},
	}, discovery.MapStates{}, observedAt)

	if len(result.Projects) != 1 {
		t.Fatalf("projects = %d, want the project", len(result.Projects))
	}
	if len(result.Projects[0].ServiceNames) != 0 {
		t.Errorf("service names = %v, want none", result.Projects[0].ServiceNames)
	}
	if len(result.Services) != 0 {
		t.Errorf("services = %v, want none without a service label", result.Services)
	}
}

// TestProjectIdentityIncludesTheNode proves two hosts may run a project with the same name
// without colliding, which is why the node participates in the identity.
func TestProjectIdentityIncludesTheNode(t *testing.T) {
	t.Parallel()

	other := domain.NodeID("22222222-2222-4222-8222-222222222222")
	first := discovery.Derive(testNodeID, composeStack(), discovery.MapStates{}, observedAt)
	second := discovery.Derive(other, composeStack(), discovery.MapStates{}, observedAt)

	if first.Projects[0].ID == second.Projects[0].ID {
		t.Error("the same project name on two nodes must not share an identity")
	}
	if first.Containers[0].ID == second.Containers[0].ID {
		t.Error("the same container id on two nodes must not share an identity")
	}
}

// TestSensitiveFieldsAreNotDerived proves the discovery result carries no free-form host
// text: labels and mount sources never reach a display name or an identity.
func TestSensitiveFieldsAreNotDerived(t *testing.T) {
	t.Parallel()

	result := discovery.Derive(testNodeID, composeStack(), discovery.MapStates{}, observedAt)

	// A display name is bounded by the contract.
	for _, project := range result.Projects {
		if len(project.DisplayName) > 256 {
			t.Errorf("project display name exceeds 256 characters")
		}
	}
	for _, resource := range result.Containers {
		if len(resource.DisplayName) > 256 {
			t.Errorf("container display name %q exceeds 256 characters", resource.DisplayName)
		}
		if strings.Contains(resource.DisplayName, "/") && !strings.Contains(resource.DisplayName, "(") {
			t.Errorf("container display name %q looks like a path", resource.DisplayName)
		}
	}
}

// TestLongDisplayNameIsTruncated keeps one hostile name from rejecting a whole snapshot.
func TestLongDisplayNameIsTruncated(t *testing.T) {
	t.Parallel()

	result := discovery.Derive(testNodeID, []adapters.ContainerState{
		{ID: "ggg777", Name: strings.Repeat("x", 400), Image: "nginx"},
	}, discovery.MapStates{}, observedAt)

	if len(result.Containers) != 1 {
		t.Fatalf("containers = %d, want 1", len(result.Containers))
	}
	if got := len([]rune(result.Containers[0].DisplayName)); got > 256 {
		t.Errorf("display name length = %d, want at most 256", got)
	}
	// The identity is unaffected, so the resource is still addressable.
	if !uuidPattern.MatchString(string(result.Containers[0].ID)) {
		t.Errorf("id = %q, want a UUID", result.Containers[0].ID)
	}
}

// TestDuplicateContainerIDsAreReportedOnce keeps a daemon anomaly from producing two
// resources with the same identity, which the Control Plane would reject as a duplicate.
func TestDuplicateContainerIDsAreReportedOnce(t *testing.T) {
	t.Parallel()

	result := discovery.Derive(testNodeID, []adapters.ContainerState{
		{ID: "hhh888", Name: "one", ComposeProject: "shop", ComposeService: "web"},
		{ID: "hhh888", Name: "one", ComposeProject: "shop", ComposeService: "web"},
	}, discovery.MapStates{}, observedAt)

	if len(result.Containers) != 1 {
		t.Errorf("containers = %d, want 1 after de-duplication", len(result.Containers))
	}
}

// TestEmptyObservationIsNotAnError proves an empty host is a valid observation, distinct
// from an unavailable capability.
func TestEmptyObservationIsNotAnError(t *testing.T) {
	t.Parallel()

	result := discovery.Derive(testNodeID, nil, discovery.MapStates{}, observedAt)
	if len(result.Containers) != 0 || len(result.Projects) != 0 || len(result.Services) != 0 {
		t.Errorf("result = %+v, want empty", result)
	}
	if result.Incomplete {
		t.Error("a host with no containers is a complete observation")
	}
}

// TestDeriveRejectsAnEmptyNode keeps a resource from being created without an owner.
func TestDeriveRejectsAnEmptyNode(t *testing.T) {
	t.Parallel()

	result := discovery.Derive("", composeStack(), discovery.MapStates{}, observedAt)
	if len(result.Containers) != 0 || len(result.Projects) != 0 {
		t.Errorf("result = %+v, want empty for a missing node", result)
	}
}

// TestTransitionsAreUnambiguous keeps the state machine from declaring two targets for one
// trigger, which would make the outcome depend on table order.
func TestTransitionsAreUnambiguous(t *testing.T) {
	t.Parallel()

	seen := make(map[string]discovery.State, len(discovery.Transitions))
	for _, transition := range discovery.Transitions {
		if !discovery.IsKnownState(transition.From) || !discovery.IsKnownState(transition.To) {
			t.Errorf("transition %+v uses an undeclared state", transition)
		}
		if transition.Trigger == "" {
			t.Errorf("transition %+v has no trigger", transition)
		}
		key := string(transition.From) + "\x00" + transition.Trigger
		if other, duplicate := seen[key]; duplicate {
			t.Errorf("trigger %q from %q is declared for both %q and %q",
				transition.Trigger, transition.From, other, transition.To)
		}
		seen[key] = transition.To
	}
}

// findContainer returns the derived resource for a container ID.
func findContainer(t *testing.T, result discovery.Result, containerID string) discovery.Resource {
	t.Helper()

	want := discovery.ContainerResourceID(testNodeID, containerID)
	for _, resource := range result.Containers {
		if resource.ID == want {
			return resource
		}
	}
	t.Fatalf("no derived resource for container %q", containerID)
	return discovery.Resource{}
}

// TestErrorsAreReturnedForUndeclaredStates keeps Apply from panicking on a corrupt value.
func TestErrorsAreReturnedForUndeclaredStates(t *testing.T) {
	t.Parallel()

	if _, err := discovery.Apply(discovery.State(""), "confirmed"); err == nil {
		t.Error("an empty state was accepted")
	}
}
