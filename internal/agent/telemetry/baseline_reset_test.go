package telemetry_test

import (
	"context"
	"encoding/json"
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
	controltelemetry "github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// emptyOKSigner authenticates a GET with no body; the production signer supports the same
// shape, but the shared test signer deliberately rejects an empty body for POST coverage.
type emptyOKSigner struct{}

func (emptyOKSigner) Sign(context.Context, *http.Request, []byte) error { return nil }

// TestFetchConfigCapturesBaselineResetOnConditionalResponse proves a 304 still carries the
// administrator reset token, which is the delivery point that does not require an ETag change.
func TestFetchConfigCapturesBaselineResetOnConditionalResponse(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set(agenttelemetry.BaselineResetHeader, "reset-token-1")
		writer.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	client, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL:           server.URL,
		Signer:            emptyOKSigner{},
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}
	_, token, notModified, err := client.FetchConfigWithReset(context.Background(), `"etag"`)
	if err != nil {
		t.Fatalf("fetch config: %v", err)
	}
	if !notModified {
		t.Fatal("304 was not reported as not modified")
	}
	if token != "reset-token-1" {
		t.Fatalf("reset token = %q, want reset-token-1", token)
	}
}

// TestBaselineResetEntryClearsAndRelearnsAcrossControlPlaneAndAgent is the end-to-end reset
// case: the administrator service records a token, the Agent configuration HTTP response
// delivers it on the wire, the syncer stores it, and the manager clears the learned window.
func TestBaselineResetEntryClearsAndRelearnsAcrossControlPlaneAndAgent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := instant()
	cpStore, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(t.TempDir(), "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(t.TempDir(), "backups"),
		RestoreWorkspace: filepath.Join(t.TempDir(), "restore"),
	})
	if err != nil {
		t.Fatalf("open control plane store: %v", err)
	}
	t.Cleanup(func() { _ = cpStore.Close() })
	if _, err := cpStore.Migrate(ctx); err != nil {
		t.Fatalf("migrate control plane store: %v", err)
	}
	userID := domain.UserID("91111111-1111-1111-1111-111111111111")
	nodeID := domain.NodeID("92222222-2222-2222-2222-222222222222")
	agentID := domain.AgentIdentityID("93333333-3333-3333-3333-333333333333")
	if err := cpStore.Users().CreateUser(ctx, persistence.UserAccount{
		ID: userID, Username: "reset-owner", Status: persistence.UserStatusActive,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	node, err := domain.NewNode(nodeID, "reset-host", now)
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := cpStore.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "reset-fingerprint",
		contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("construct agent: %v", err)
	}
	if err := cpStore.Agents().CreateAgentIdentity(ctx, *identity, userID); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", now); err != nil {
		t.Fatalf("activate agent: %v", err)
	}
	if err := cpStore.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("update agent: %v", err)
	}
	cpService, err := controltelemetry.New(controltelemetry.Config{
		Repository: cpStore.Telemetry(),
		Clock:      domain.SystemClock{},
	})
	if err != nil {
		t.Fatalf("build control plane telemetry service: %v", err)
	}
	admin := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: userID},
		Role:      domain.RoleAdmin,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
	}
	if _, err := cpService.RequestBaselineReset(ctx, admin, nodeID); err != nil {
		t.Fatalf("request baseline reset: %v", err)
	}
	agentActor := app.Actor{
		Principal:    domain.Principal{Kind: contract.PrincipalKindAgent, ID: agentID},
		Capabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindMetrics},
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		token, tokenErr := cpService.BaselineResetToken(request.Context(), agentActor)
		if tokenErr != nil {
			http.Error(writer, tokenErr.Error(), http.StatusForbidden)
			return
		}
		writer.Header().Set(agenttelemetry.BaselineResetHeader, token)
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(generated.AgentConfigSnapshot{
			Revision:                 1,
			ETAG:                     `"rev-1"`,
			GeneratedAt:              now,
			HeartbeatIntervalSeconds: 300,
			CollectionPolicy: generated.EffectiveCollectionPolicy{
				ResolvedFrom: generated.CollectionPolicyScopeGlobal,
				Revision:     1,
				RevisionID:   "94444444-4444-4444-4444-444444444444",
				Categories:   []generated.MetricCategory{generated.MetricCategoryBasic},
				Sampling:     generated.SamplingPolicy{NormalSeconds: 60, AnomalySeconds: 15, SevereAnomalySeconds: 5},
				Upload:       generated.UploadPolicy{NormalSeconds: 900, AnomalySeconds: 300, SevereAnomalyInitialSeconds: 60},
			},
		})
	}))
	defer server.Close()

	agentDB, err := state.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("open agent state: %v", err)
	}
	t.Cleanup(func() { _ = agentDB.Close() })
	configStore, err := config.NewStore(ctx, state.NewRevisionStore(agentDB), now)
	if err != nil {
		t.Fatalf("build agent config store: %v", err)
	}
	fetcher, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL:           server.URL,
		Signer:            emptyOKSigner{},
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build agent config fetcher: %v", err)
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
		Uploader: resetStubUploader{},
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

// resetStubUploader satisfies the manager's transport dependency for collections that do not
// deliver a report.
type resetStubUploader struct{}

func (resetStubUploader) SubmitHeartbeat(context.Context, generated.HeartbeatRequest) (generated.HeartbeatResponse, error) {
	return generated.HeartbeatResponse{}, nil
}

func (resetStubUploader) SubmitMetricBatch(context.Context, generated.MetricBatch) (generated.MetricBatchAck, error) {
	return generated.MetricBatchAck{}, nil
}

func (resetStubUploader) SubmitEvents(context.Context, generated.EventReport) (generated.EventReportAck, error) {
	return generated.EventReportAck{}, nil
}

func (resetStubUploader) SubmitInventory(context.Context, generated.InventoryReport) (generated.InventoryAck, error) {
	return generated.InventoryAck{}, nil
}
