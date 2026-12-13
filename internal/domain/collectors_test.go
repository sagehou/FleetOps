package domain_test

import (
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestCollectorCompletenessRequiresARunAndAvailableRead proves an absent, unavailable or failed
// collector never declares a resource missing.
func TestCollectorCompletenessRequiresARunAndAvailableRead(t *testing.T) {
	t.Parallel()

	statuses := []domain.CollectorStatus{
		{Collector: domain.CollectorDocker, State: string(contract.CollectorAvailabilityAvailable)},
		{Collector: domain.CollectorSystemd, State: string(contract.CollectorAvailabilityNotInstalled)},
		{Collector: "package", State: string(contract.CollectorAvailabilityQueryFailed)},
		{Collector: "", State: string(contract.CollectorAvailabilityAvailable)},
	}
	complete := domain.CompleteCollectors(statuses)
	if _, found := complete[domain.CollectorDocker]; !found {
		t.Error("an available collector was not treated as complete")
	}
	for _, name := range []string{domain.CollectorSystemd, "package", ""} {
		if _, found := complete[name]; found {
			t.Errorf("collector %q was treated as complete", name)
		}
	}

	// A collector absent from the report (never ran) is not complete either.
	if _, found := complete["unknown"]; found {
		t.Error("an absent collector was treated as complete")
	}
}

// TestCollectorOwnershipMapsResourceKinds proves only Docker/Compose and systemd resources are
// eligible for collector-driven missing detection.
func TestCollectorOwnershipMapsResourceKinds(t *testing.T) {
	t.Parallel()

	owned := map[domain.ResourceKind]string{
		contract.ResourceKindContainer:      domain.CollectorDocker,
		contract.ResourceKindComposeProject: domain.CollectorDocker,
		contract.ResourceKindComposeService: domain.CollectorDocker,
		contract.ResourceKindSystemdUnit:    domain.CollectorSystemd,
	}
	for kind, want := range owned {
		got, ok := domain.CollectorForResourceKind(kind)
		if !ok || got != want {
			t.Errorf("kind %q owner = %q/%v, want %q/true", kind, got, ok, want)
		}
	}
	for _, kind := range []domain.ResourceKind{
		contract.ResourceKindNode,
		contract.ResourceKindNodeGroup,
		contract.ResourceKindPackage,
		contract.ResourceKindVolume,
		contract.ResourceKindTask,
		contract.ResourceKindExport,
	} {
		if owner, ok := domain.CollectorForResourceKind(kind); ok {
			t.Errorf("kind %q has unexpected owner %q", kind, owner)
		}
	}
}

// TestCollectorOwnershipMapsRelationshipEndpoints proves node-scoped edges inherit the one owned
// endpoint and mixed-collector edges are not attributed to either.
func TestCollectorOwnershipMapsRelationshipEndpoints(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		from, to  domain.ResourceKind
		wantOwner string
		wantOwned bool
	}{
		{"node to container", contract.ResourceKindNode, contract.ResourceKindContainer,
			domain.CollectorDocker, true},
		{"container to node", contract.ResourceKindContainer, contract.ResourceKindNode,
			domain.CollectorDocker, true},
		{"container to project", contract.ResourceKindContainer, contract.ResourceKindComposeProject,
			domain.CollectorDocker, true},
		{"node to unit", contract.ResourceKindNode, contract.ResourceKindSystemdUnit,
			domain.CollectorSystemd, true},
		{"unit to node", contract.ResourceKindSystemdUnit, contract.ResourceKindNode,
			domain.CollectorSystemd, true},
		{"container to unit", contract.ResourceKindContainer, contract.ResourceKindSystemdUnit,
			"", false},
		{"node to package", contract.ResourceKindNode, contract.ResourceKindPackage, "", false},
	}
	for _, testCase := range cases {
		owner, owned := domain.CollectorForRelationshipKinds(testCase.from, testCase.to)
		if owner != testCase.wantOwner || owned != testCase.wantOwned {
			t.Errorf("%s: owner = %q/%v, want %q/%v", testCase.name, owner, owned,
				testCase.wantOwner, testCase.wantOwned)
		}
	}
}
