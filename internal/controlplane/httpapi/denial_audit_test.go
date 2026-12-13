package httpapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// denialAgentAuth is a valid Agent transport identity for the wiring test. The service call it
// reaches is where the cross-node or capability refusal happens.
type denialAgentAuth struct {
	actor app.Actor
}

func (f denialAgentAuth) AuthenticateAgentRequest(context.Context, *http.Request, []byte) (app.Actor, error) {
	return f.actor, nil
}

type denialTelemetry struct {
	app.TelemetryService
}

func (denialTelemetry) SubmitMetricBatch(context.Context, app.Actor, domain.MetricBatch) (domain.MetricBatchAck, error) {
	return domain.MetricBatchAck{}, app.NewAuthError(app.AuthCodePermissionDenied, "the Agent cannot report this node")
}

type denialHeartbeat struct {
	app.HeartbeatService
}

type denialAgentConfig struct {
	app.AgentConfigService
}

type denialAgentService struct {
	app.AgentService
}

// TestAgentRouteDenialWritesAuditEvent exercises the actual Agent route wiring: a valid signed
// identity reaches a service refusal, the adapter returns 403, and the denial is appended to the
// audit store. It is deliberately not a direct call to RecordDenial.
func TestAgentRouteDenialWritesAuditEvent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "controlplane.sqlite"),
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
	service, err := authsvc.New(store, authsvc.Config{})
	if err != nil {
		t.Fatalf("build auth service: %v", err)
	}
	actor := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
		Permissions: []domain.Permission{
			domain.PermissionNodesRead,
			domain.PermissionTelemetryRead,
		},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindMetrics},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}},
		Transport:      domain.TransportAgent,
	}
	server, err := httpapi.New(service, service, service, httpapi.Config{
		Denials:     service,
		Agents:      denialAgentService{},
		AgentAuth:   denialAgentAuth{actor: actor},
		Telemetry:   denialTelemetry{},
		Heartbeat:   denialHeartbeat{},
		AgentConfig: denialAgentConfig{},
	})
	if err != nil {
		t.Fatalf("build HTTP server: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/agent/metrics/batches", strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("Agent denial status = %d, want 403 (body %s)", recorder.Code, recorder.Body.String())
	}
	var count int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT count(*) FROM audit_events WHERE action = ? AND json_extract(detail, '$.reason') = 'agent_403'`,
		domain.AuditActionAuthorizationDenied).Scan(&count); err != nil {
		t.Fatalf("count Agent denial audit events: %v", err)
	}
	if count != 1 {
		t.Errorf("Agent denial audit events = %d, want 1", count)
	}
}
