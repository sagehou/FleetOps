package httpapi_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/domain"
)

// resetTelemetry records the administrator reset route without implementing the rest of the
// telemetry interface; embedding keeps this test focused on the transport and authorization
// wiring.
type resetTelemetry struct {
	app.TelemetryService
	nodeID   domain.NodeID
	requests int
}

func (f *resetTelemetry) RequestBaselineReset(_ context.Context, _ app.Actor, nodeID domain.NodeID) (string, error) {
	f.nodeID = nodeID
	f.requests++
	return "reset-token", nil
}

func (f *resetTelemetry) BaselineResetToken(context.Context, app.Actor) (string, error) {
	return "", nil
}

// TestResetBaselineRouteUsesExistingMutationAndScope proves the admin entry is mounted as an
// authenticated mutation and forwards the node id to the application service.
func TestResetBaselineRouteUsesExistingMutationAndScope(t *testing.T) {
	t.Parallel()

	telemetry := &resetTelemetry{}
	server, service, clock := newTestServer(t, func(config *httpapi.Config) {
		config.Telemetry = telemetry
	})
	owner := setupOwnerHTTP(t, server, service, clock)
	result := doRequest(t, server, http.MethodPost,
		"/api/v1/nodes/82222222-2222-2222-2222-222222222222/telemetry/baselines/reset",
		nil, map[string]string{"fleetops_session": owner.sessionCookie}, testOrigin, owner.csrf)
	if result.status != http.StatusAccepted {
		t.Fatalf("reset status = %d: %s", result.status, result.body)
	}
	if telemetry.requests != 1 {
		t.Fatalf("reset service calls = %d, want 1", telemetry.requests)
	}
	if telemetry.nodeID != domain.NodeID("82222222-2222-2222-2222-222222222222") {
		t.Fatalf("reset node = %q, want the path node", telemetry.nodeID)
	}
}
