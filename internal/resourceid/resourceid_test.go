package resourceid_test

import (
	"testing"

	"github.com/sagehou/FleetOps/internal/agent/collector"
	"github.com/sagehou/FleetOps/internal/agent/discovery"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// TestResourceIDsMatchTheCollectors proves the shared derivation is byte-identical to the
// functions the existing collectors published. A divergence here would let the Control Plane
// plan against an identity the Agent never observes.
func TestResourceIDsMatchTheCollectors(t *testing.T) {
	t.Parallel()

	node := domain.NodeID("22222222-2222-4222-8222-222222222222")
	if got, want := resourceid.Container(node, "abc123"), discovery.ContainerResourceID(node, "abc123"); got != want {
		t.Errorf("container id = %s, want %s", got, want)
	}
	if got, want := resourceid.Project(node, "shop"), discovery.ProjectResourceID(node, "shop"); got != want {
		t.Errorf("project id = %s, want %s", got, want)
	}
	if got, want := resourceid.Service(node, "shop", "web"), discovery.ServiceResourceID(node, "shop", "web"); got != want {
		t.Errorf("service id = %s, want %s", got, want)
	}
	if got, want := resourceid.Unit(node, "nginx.service"), collector.UnitResourceID(node, "nginx.service"); got != want {
		t.Errorf("unit id = %s, want %s", got, want)
	}
}
