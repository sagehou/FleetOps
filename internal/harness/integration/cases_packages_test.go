package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	controlplanepackages "github.com/sagehou/FleetOps/internal/controlplane/packages"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/harness/topology"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestPackageUpdateReadAndPlan is the Issue #24 acceptance for the Control Plane half of the
// feature: the real Control Plane binary ingests a signed package-update report, and the
// production service built on the same database reads the projection and creates a #25 plan.
//
// There is deliberately no package REST route yet (the frozen contract does not publish one),
// so the service half is exercised through its production constructor rather than an invented
// endpoint. The binary half is real: setup, node, enrollment, signed event ingestion and the
// SQLite projection all go through the product entrypoint. The startup log assertion proves the
// entrypoint constructed the service instead of leaving it reachable only from unit tests.
func TestPackageUpdateReadAndPlan(t *testing.T) {
	c := newCase(t, "package-update-read-and-plan", "e2e", "#24", "",
		"real Control Plane ingests a signed package update report, the production service reads the projection and creates a #25 upgrade plan")

	binaries := binariesDir()
	if binaries == "" {
		c.Skip("the package read-back needs FLEETOPS_HARNESS_BINARIES; run make integration")
	}

	ctx, cancel := timeoutContext(t, 3*time.Minute)
	defer cancel()

	topo := startTopology(ctx, t, topology.Options{BinariesDir: binaries})
	topo.AppendControlPlaneArgs("-secure-cookies=false")
	if err := topo.StartControlPlane(ctx); err != nil {
		c.Fail("start the real Control Plane: %v", err)
	}
	cpURL := topo.ControlPlaneURL()
	if err := waitForHTTPStatus(ctx, cpURL+"/api/v1/health/live", 20*time.Second); err != nil {
		c.Fail("Control Plane did not become live: %v", err)
	}
	if !strings.Contains(readControlPlaneLog(t, c, topo), "package update service enabled") {
		c.Fail("the real Control Plane did not construct the package update service")
	}
	c.Step("the real Control Plane constructed the package update service at startup")

	browser := bootstrapOwnerSession(ctx, t, c, topo, cpURL)
	node := createMCPNode(ctx, c, browser, "package-read-node", "package-read-node-create")
	agentID, agentKey := enrollMCPAgent(ctx, t, c, topo, browser, node.ID, binaries, cpURL)
	c.Step("enrolled the real Agent %s on node %s", agentID, node.ID)

	now := time.Now().UTC()
	stamp := now.UnixNano()
	eventID := fmt.Sprintf("package-read-event-%d", stamp)
	batchID := fmt.Sprintf("package-read-batch-%d", stamp)
	update := corepackages.Update{
		Name:             "libssl3",
		Architecture:     "amd64",
		CurrentVersion:   "3.0.2-1",
		CandidateVersion: "3.0.2-2",
		Repository:       "Ubuntu:24.04/noble-security",
		Security:         true,
		SecuritySource:   "repository",
		Kind:             "library",
	}
	payload := corepackages.Payload{
		Version:           corepackages.PayloadVersion,
		Manager:           "apt",
		Distribution:      corepackages.Distribution{ID: "ubuntu", Version: "24.04", Like: []string{"debian"}},
		Supported:         true,
		State:             string(domain.PackageAvailabilityAvailable),
		Detail:            "collected",
		CollectedAt:       now,
		Updates:           []corepackages.Update{update},
		Disk:              corepackages.Disk{Known: true, Path: "/", FreeBytes: 10 << 30, TotalBytes: 40 << 30},
		MetadataCacheOnly: true,
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		c.Fail("encode the package payload: %v", err)
	}
	var payloadMap map[string]any
	if err := json.Unmarshal(payloadJSON, &payloadMap); err != nil {
		c.Fail("decode the package payload map: %v", err)
	}
	report := generated.EventReport{
		BatchID: generated.BatchID(batchID),
		NodeID:  node.ID,
		AgentID: generated.AgentIdentityID(agentID),
		Events: []generated.Event{{
			ID:         generated.EventID(eventID),
			Type:       generated.EventType(contract.EventTypePackageUpdatesDetected),
			Severity:   generated.Severity(contract.SeverityInfo),
			OccurredAt: now,
			NodeID:     &node.ID,
			Source:     "agent.packages",
			Payload:    payloadMap,
		}},
	}
	signed, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL:           cpURL,
		Signer:            agenttelemetry.KeySigner{AgentID: agentID, Key: agentKey},
		AllowInsecureHTTP: true,
	})
	if err != nil {
		c.Fail("build the signed Agent client: %v", err)
	}
	ack, err := signed.SubmitEvents(ctx, report)
	if err != nil {
		c.Fail("submit the package update report: %v", err)
	}
	c.Require(len(ack.AcceptedEventIds) == 1, "accepted package events = %d, want 1", len(ack.AcceptedEventIds))
	c.Step("the signed Agent report delivered the versioned package update event")

	dbPath := filepath.Join(topo.ControlPlaneDataDir(), "fleetops.db")
	probe, err := newSQLiteProbe(dbPath)
	if err != nil {
		c.Fail("open the Control Plane database: %v", err)
	}
	if _, err := waitForCount(ctx, probe,
		`SELECT COUNT(*) FROM package_update_state WHERE node_id = ?`, 15*time.Second, string(node.ID)); err != nil {
		_ = probe.close()
		c.Fail("the package projection was not committed: %v", err)
	}
	c.Step("the Control Plane committed the package-update projection in the event transaction")

	// Stop the binary before opening its database with the service store. The ingestion above is
	// the real binary's work; the service then proves the production constructor can read that
	// committed state without a second, test-only schema.
	if err := topo.ControlPlane.Stop(); err != nil {
		_ = probe.close()
		c.Fail("stop the Control Plane: %v", err)
	}
	if err := probe.close(); err != nil {
		t.Logf("close the Control Plane probe: %v", err)
	}

	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             dbPath,
		BackupDirectory:  t.TempDir(),
		RestoreWorkspace: t.TempDir(),
	})
	if err != nil {
		c.Fail("open the Control Plane store for the service: %v", err)
	}
	defer func() { _ = store.Close() }()
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store})
	if err != nil {
		c.Fail("build the audit service: %v", err)
	}
	planService, err := tasks.New(tasks.Config{
		Store:   store,
		AuditTx: auditService,
		Tx:      store,
		ReadTx:  store,
	})
	if err != nil {
		c.Fail("build the plan service: %v", err)
	}
	packageService, err := controlplanepackages.New(controlplanepackages.Config{
		Store: store,
		Plans: planService,
	})
	if err != nil {
		c.Fail("build the package update service: %v", err)
	}

	ownerID := ownerUserID(ctx, c, dbPath)
	actor := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: ownerID},
		Role:      domain.RoleOwner,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
		Transport: domain.TransportREST,
	}
	nodeID := domain.NodeID(node.ID)
	state, err := packageService.GetPackageUpdates(ctx, actor, nodeID)
	if err != nil {
		c.Fail("read the package projection through the production service: %v", err)
	}
	c.Require(len(state.Updates) == 1 && state.Updates[0].CandidateVersion == update.CandidateVersion,
		"package service state = %+v, want the reported candidate", state.Updates)
	c.Step("the production package service read the committed update list")

	// The plan targets the package resource, so the inventory row the Agent's report implies must
	// exist before a plan can bind to it. The ingestion path writes it in production; this case
	// seeds the one row with the same stable identity and provenance the collector uses.
	observed := formatProbeTime(now)
	resourceID := corepackages.PackageResourceID(nodeID, update.Name, update.Architecture)
	if _, err := store.Database().Writer().ExecContext(ctx, `
INSERT INTO resources (id, kind, node_id, display_name, visibility, provenance_source,
                       provenance_observed_at, provenance_confidence, updated_at)
VALUES (?, 'package', ?, ?, 'active', 'agent_discovery', ?, 1.0, ?)`,
		string(resourceID), string(nodeID), update.Name, observed, observed); err != nil {
		c.Fail("seed the package inventory resource: %v", err)
	}
	result, err := packageService.CreateUpgradePlan(ctx, actor, app.PackagePlanInput{NodeID: nodeID})
	if err != nil {
		c.Fail("create the package upgrade plan through the production service: %v", err)
	}
	plan := result.Value
	c.Require(plan.TaskType == corepackages.TaskTypePackageUpgrade,
		"plan task type = %q, want %q", plan.TaskType, corepackages.TaskTypePackageUpgrade)
	c.Require(plan.Risk == contract.RiskLevelHigh && plan.RequiresApproval,
		"plan risk = %q requires_approval=%t, want a high plan that needs approval", plan.Risk, plan.RequiresApproval)
	c.Require(len(plan.Targets) == 2 && plan.Targets[0].Type == contract.ScopeTypeNode &&
		plan.Targets[1].Type == contract.ScopeTypeResource && plan.Targets[1].ID == string(resourceID),
		"plan targets = %+v, want the node and the package resource", plan.Targets)
	c.Step("the production service created a fingerprinted high-risk upgrade plan for %s", update.Name)

	c.Detail("planID", plan.ID)
	c.Detail("packageResourceID", string(resourceID))
	c.Pass()
}

// readControlPlaneLog returns the real binary's stdout log.
func readControlPlaneLog(t *testing.T, c *caseRecorder, topo *topology.Topology) string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join(topo.ScratchDir(), "controlplane.stdout.log"))
	if err != nil {
		c.Fail("read the Control Plane log: %v", err)
	}
	return string(raw)
}

// ownerUserID reads the account the setup flow created.
func ownerUserID(ctx context.Context, c *caseRecorder, dbPath string) string {
	c.t.Helper()

	probe, err := newSQLiteProbe(dbPath)
	if err != nil {
		c.Fail("open the Control Plane database for the owner id: %v", err)
	}
	defer func() { _ = probe.close() }()

	var id string
	if err := probe.db.QueryRowContext(ctx,
		`SELECT id FROM users WHERE username = ?`, "owner").Scan(&id); err != nil {
		c.Fail("read the owner id: %v", err)
	}
	if id == "" {
		c.Fail("the owner id is empty")
	}
	return id
}
