package httpapi_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/state"
	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	controltelemetry "github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// fixedAgentAuth returns the one Agent principal this test drives. It replaces only the
// signature proof; the route, configuration service, reset service and Agent manager are real.
type fixedAgentAuth struct {
	actor app.Actor
}

func (f fixedAgentAuth) AuthenticateAgentRequest(context.Context, *http.Request, []byte) (app.Actor, error) {
	return f.actor, nil
}

type fixedAgentConfig struct {
	app.AgentConfigService
	config app.AgentConfig
}

func (f fixedAgentConfig) GetAgentConfig(context.Context, app.Actor, string) (app.AgentConfig, bool, error) {
	return f.config, false, nil
}

type agentServiceStub struct {
	app.AgentService
}

type resetUploaderStub struct{}

func (resetUploaderStub) SubmitHeartbeat(context.Context, generated.HeartbeatRequest) (generated.HeartbeatResponse, error) {
	return generated.HeartbeatResponse{}, nil
}

func (resetUploaderStub) SubmitMetricBatch(context.Context, generated.MetricBatch) (generated.MetricBatchAck, error) {
	return generated.MetricBatchAck{}, nil
}

func (resetUploaderStub) SubmitEvents(context.Context, generated.EventReport) (generated.EventReportAck, error) {
	return generated.EventReportAck{}, nil
}

func (resetUploaderStub) SubmitInventory(context.Context, generated.InventoryReport) (generated.InventoryAck, error) {
	return generated.InventoryAck{}, nil
}

// TestBaselineResetRouteDrivesAgentRelearn is the real HTTP chain: the owner calls the
// protected reset route, the Agent fetches the real configuration route, the syncer stores the
// response header, and the manager clears and rebuilds the detector from subsequent samples.
func TestBaselineResetRouteDrivesAgentRelearn(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	clock := &fakeClock{now: now}
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(t.TempDir(), "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(t.TempDir(), "backups"),
		RestoreWorkspace: filepath.Join(t.TempDir(), "restore"),
	})
	if err != nil {
		t.Fatalf("open control plane store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate control plane store: %v", err)
	}
	authService, err := authsvc.New(store, authsvc.Config{
		SessionPolicy: domain.DefaultSessionPolicy(),
		Clock:         clock,
		Hasher:        auth.PasswordHasher{Memory: 64, Time: 1, Threads: 1, KeyLen: 16, SaltLen: 8},
		Logger:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("build auth service: %v", err)
	}
	cpTelemetry, err := controltelemetry.New(controltelemetry.Config{
		Repository: store.Telemetry(),
		Clock:      clock,
	})
	if err != nil {
		t.Fatalf("build telemetry service: %v", err)
	}
	server, err := httpapi.New(authService, authService, authService, httpapi.Config{
		PublicOrigin:  testOrigin,
		SecureCookies: false,
		Logger:        slog.New(slog.DiscardHandler),
		Telemetry:     cpTelemetry,
		Heartbeat:     cpTelemetry,
		Agents:        agentServiceStub{},
	})
	if err != nil {
		t.Fatalf("build http server: %v", err)
	}
	// Setup first because it creates the owner account; then seed the node and active Agent
	// the reset and configuration routes authorize against.
	owner := setupOwnerHTTP(t, server, authService, clock)
	var ownerID domain.UserID
	if err := store.Database().Reader().QueryRowContext(ctx, `SELECT id FROM users LIMIT 1`).Scan(&ownerID); err != nil {
		t.Fatalf("read owner id: %v", err)
	}
	nodeID := domain.NodeID("82222222-2222-2222-2222-222222222222")
	agentID := domain.AgentIdentityID("83333333-3333-3333-3333-333333333333")
	node, err := domain.NewNode(nodeID, "reset-e2e-host", now)
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "reset-e2e-fingerprint",
		contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("construct agent: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, ownerID); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", now); err != nil {
		t.Fatalf("activate agent: %v", err)
	}
	if err := store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("update agent: %v", err)
	}
	agentActor := app.Actor{
		Principal:    domain.Principal{Kind: contract.PrincipalKindAgent, ID: agentID},
		Capabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindMetrics},
	}
	policy := domain.DefaultAnomalyPolicy()
	agentConfig := app.AgentConfig{
		Revision:          1,
		ETag:              `"rev-1"`,
		GeneratedAt:       now,
		HeartbeatInterval: 300,
		Policy: domain.EffectiveCollectionPolicy{
			ResolvedFrom: contract.CollectionPolicyScopeGlobal,
			Revision:     1,
			RevisionID:   "84444444-4444-4444-4444-444444444444",
			Categories:   []domain.MetricCategory{contract.MetricCategoryBasic},
			Sampling:     domain.SamplingPolicy{NormalSeconds: 60, AnomalySeconds: 15, SevereAnomalySeconds: 5},
			Upload:       domain.UploadPolicy{NormalSeconds: 900, AnomalySeconds: 300, SevereAnomalyInitialSeconds: 60},
			Anomaly:      policy,
		},
		Limits: app.AgentRuntimeLimits{
			OfflineBufferRetentionHours: 168,
			OfflineBufferMaxBytes:       64 << 20,
			MaxLogLinesPerRequest:       1000,
		},
	}
	// Rebuild the server with the Agent surfaces now that the identity exists. The auth
	// service and store are the same, so the owner session remains valid.
	server, err = httpapi.New(authService, authService, authService, httpapi.Config{
		PublicOrigin:  testOrigin,
		SecureCookies: false,
		Logger:        slog.New(slog.DiscardHandler),
		Telemetry:     cpTelemetry,
		Heartbeat:     cpTelemetry,
		Agents:        agentServiceStub{},
		AgentAuth:     fixedAgentAuth{actor: agentActor},
		AgentConfig:   fixedAgentConfig{config: agentConfig},
	})
	if err != nil {
		t.Fatalf("rebuild http server: %v", err)
	}
	resetResult := doRequest(t, server, http.MethodPost,
		"/api/v1/nodes/"+string(nodeID)+"/telemetry/baselines/reset",
		nil, map[string]string{"fleetops_session": owner.sessionCookie}, testOrigin, owner.csrf)
	if resetResult.status != http.StatusAccepted {
		t.Fatalf("reset status = %d: %s", resetResult.status, resetResult.body)
	}

	agentDB, err := state.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("open agent state: %v", err)
	}
	t.Cleanup(func() { _ = agentDB.Close() })
	configStore, err := config.NewStore(ctx, state.NewRevisionStore(agentDB), now)
	if err != nil {
		t.Fatalf("build agent config store: %v", err)
	}
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()
	fetcher, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL:           httpServer.URL,
		Signer:            resetSigner{},
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build agent HTTP client: %v", err)
	}
	syncer, err := config.NewSyncer(configStore, fetcher, func() time.Time { return now })
	if err != nil {
		t.Fatalf("build syncer: %v", err)
	}
	outbox, err := state.NewOutbox(agentDB, state.OutboxOptions{
		MaxBytes: 1 << 20, MaxItems: 100, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("build outbox: %v", err)
	}
	manager, err := agenttelemetry.NewManager(agenttelemetry.Config{
		AgentID:  agentID,
		NodeID:   nodeID,
		Store:    configStore,
		Outbox:   outbox,
		Uploader: resetUploaderStub{},
		Metrics: &adapters.FakeMetrics{SampleValue: adapters.HostMetrics{
			Provenance: adapters.Provenance{CollectedAt: now},
			CPUPercent: 10,
		}},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("build manager: %v", err)
	}
	for index := 0; index < 40; index++ {
		if err := manager.Collect(ctx); err != nil {
			t.Fatalf("collect %d: %v", index, err)
		}
	}
	if got := manager.BaselineSamples("system.cpu.usage_percent"); got != 40 {
		t.Fatalf("baseline before reset = %d, want 40", got)
	}
	if _, err := syncer.Sync(ctx); err != nil {
		t.Fatalf("sync configuration: %v", err)
	}
	if err := manager.Collect(ctx); err != nil {
		t.Fatalf("collect after reset: %v", err)
	}
	if got := manager.BaselineSamples("system.cpu.usage_percent"); got != 1 {
		t.Fatalf("baseline immediately after reset = %d, want the one new sample", got)
	}
	for index := 0; index < 29; index++ {
		if err := manager.Collect(ctx); err != nil {
			t.Fatalf("relearn collect %d: %v", index, err)
		}
	}
	if got := manager.BaselineSamples("system.cpu.usage_percent"); got != 30 {
		t.Fatalf("relearned baseline = %d, want 30", got)
	}
}

// resetSigner satisfies the Agent transport without implementing ML-DSA here; the route is
// authenticated by fixedAgentAuth, while the manager, syncer and HTTP client are real.
type resetSigner struct{}

func (resetSigner) Sign(context.Context, *http.Request, []byte) error { return nil }
