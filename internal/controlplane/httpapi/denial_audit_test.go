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

type recordingDenials struct {
	inner app.DenialRecorder
	calls int
	err   error
}

func (r *recordingDenials) RecordDenial(ctx context.Context, actor app.Actor, target []domain.ResourceScope, reason string) error {
	r.calls++
	r.err = r.inner.RecordDenial(ctx, actor, target, reason)
	return r.err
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
	owner := domain.UserID("user-1")
	actor := app.Actor{
		Principal:    domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
		OwningUserID: &owner,
		Permissions: []domain.Permission{
			domain.PermissionNodesRead,
			domain.PermissionTelemetryRead,
		},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindMetrics},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}},
		Transport:      domain.TransportAgent,
	}
	denials := &recordingDenials{inner: service}
	server, err := httpapi.New(service, service, service, httpapi.Config{
		Denials:     denials,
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
	if denials.calls != 1 {
		t.Fatalf("RecordDenial calls = %d, want 1 (err %v)", denials.calls, denials.err)
	}
	if denials.err != nil {
		t.Fatalf("RecordDenial: %v", denials.err)
	}
	var count int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT count(*) FROM audit_events WHERE action = ? AND json_extract(detail, '$.reason') = 'agent_403'`,
		domain.AuditActionAuthorizationDenied).Scan(&count); err != nil {
		t.Fatalf("count Agent denial audit events: %v", err)
	}
	if count != 1 {
		var detail string
		_ = store.Database().Reader().QueryRowContext(ctx,
			`SELECT detail FROM audit_events WHERE action = ? ORDER BY sequence DESC LIMIT 1`,
			domain.AuditActionAuthorizationDenied).Scan(&detail)
		t.Errorf("Agent denial audit events = %d, want 1 (latest detail %q)", count, detail)
	}
}
