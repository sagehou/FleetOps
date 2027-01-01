package integration

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/harness/topology"
	"github.com/sagehou/FleetOps/internal/host/systemd"
	"github.com/sagehou/FleetOps/internal/identity"
	helperclient "github.com/sagehou/FleetOps/internal/privileged/client"
	"github.com/sagehou/FleetOps/internal/privileged/helper"
	"github.com/sagehou/FleetOps/internal/privileged/node"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// confirmationUnit is the simulated host of the restricted helper. Only restart mutates state,
// and only after the helper's durable journal contains the accepted phase for that call.
type confirmationUnit struct {
	mu          sync.Mutex
	journalPath string
	restarts    int
}

func (u *confirmationUnit) Run(_ context.Context, argv []string) ([]byte, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(argv) == 0 {
		return nil, errors.New("empty systemctl argv")
	}
	switch argv[0] {
	case "list-units":
		if !slices.Equal(argv, []string{"list-units", "--all", "--no-legend", "--plain", "--", "nginx.service"}) {
			return nil, errors.New("unexpected list-units argv")
		}
		return []byte("nginx.service\n"), nil
	case "show":
		if len(argv) != 6 || argv[1] != "--no-pager" || argv[2] != "--timestamp=us+utc" ||
			!strings.HasPrefix(argv[3], "--property=") || argv[4] != "--" || argv[5] != "nginx.service" {
			return nil, errors.New("unexpected show argv")
		}
		if u.restarts == 0 {
			return []byte("Id=nginx.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=enabled\n"), nil
		}
		return []byte("Id=nginx.service\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n"), nil
	case "restart":
		if len(argv) != 4 || !strings.HasPrefix(argv[1], "--no-ask-") || argv[2] != "--" || argv[3] != "nginx.service" {
			return nil, errors.New("unexpected restart argv")
		}
		records, err := readConfirmationJournal(u.journalPath)
		if err != nil {
			return nil, err
		}
		if len(records) == 0 || records[len(records)-1].Phase != "accepted" {
			return nil, errors.New("restart without prior helper acceptance")
		}
		u.restarts++
		return nil, nil
	default:
		return nil, errors.New("unexpected systemctl verb")
	}
}

func (u *confirmationUnit) restartCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.restarts
}

func readConfirmationJournal(path string) ([]helper.AuditRecord, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = file.Close() }()
	var records []helper.AuditRecord
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var record helper.AuditRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, scanner.Err()
}

type confirmationHelper struct {
	socket  string
	journal *helper.Journal
	server  *helper.Server
	cancel  context.CancelFunc
	done    chan error
}

func startConfirmationHelper(ctx context.Context, t *testing.T, c *caseRecorder, agentID, nodeID string,
	key identity.KeyPair, unit *confirmationUnit, socket, journalPath string) *confirmationHelper {
	t.Helper()
	scope := adapters.UnitScope{Patterns: []string{"nginx.service"}, Limit: 1}
	lifecycle, err := systemd.NewLifecycle(systemd.Config{
		Runner: unit, Patterns: scope.Patterns, Limit: scope.Limit, RuntimeDir: t.TempDir(),
	})
	c.NoError(err, "configure simulated systemd lifecycle")
	host, err := node.New(node.Config{Units: lifecycle})
	c.NoError(err, "configure restricted helper host")
	journal, err := helper.OpenJournal(helper.JournalConfig{Path: journalPath})
	c.NoError(err, "open the helper confirmation journal")
	server, err := helper.New(helper.Config{
		SocketPath:       socket,
		AllowedUIDs:      []uint32{uint32(os.Getuid())},
		AgentID:          agentID,
		NodeID:           nodeID,
		Keys:             []helper.TrustedKey{{Fingerprint: key.Fingerprint, PublicKey: key.PublicKey}},
		AllowedUnits:     scope.Patterns,
		Host:             host,
		Audit:            journal,
		RequestTimeout:   5 * time.Second,
		OperationTimeout: 3 * time.Second,
	})
	if err != nil {
		_ = journal.Close()
		c.Fail("configure restricted helper: %v", err)
	}
	c.NoError(server.Listen(), "listen on temporary helper socket")
	serveCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- server.Serve(serveCtx) }()
	handle := &confirmationHelper{socket: socket, journal: journal, server: server, cancel: cancel, done: done}
	t.Cleanup(func() { handle.stop(t) })
	return handle
}

func (h *confirmationHelper) stop(t *testing.T) {
	t.Helper()
	if h == nil || h.cancel == nil {
		return
	}
	h.cancel()
	_ = h.server.Close()
	select {
	case err := <-h.done:
		if err != nil {
			t.Errorf("serve restricted helper: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Errorf("restricted helper did not stop")
	}
	_ = h.journal.Close()
	h.cancel = nil
}

type confirmationLoopClient struct {
	telemetry.TaskClient
	confirm  func(context.Context, string, string, generated.TaskStepConfirmationRequest) (generated.TaskStepConfirmation, error)
	progress func(context.Context, string, generated.TaskProgressReport) (generated.Task, error)
}

func (c *confirmationLoopClient) ConfirmTaskStep(ctx context.Context, taskID, stepID string, request generated.TaskStepConfirmationRequest) (generated.TaskStepConfirmation, error) {
	if c.confirm != nil {
		return c.confirm(ctx, taskID, stepID, request)
	}
	return c.TaskClient.ConfirmTaskStep(ctx, taskID, stepID, request)
}

func (c *confirmationLoopClient) ReportTaskProgress(ctx context.Context, taskID string, report generated.TaskProgressReport) (generated.Task, error) {
	if c.progress != nil {
		return c.progress(ctx, taskID, report)
	}
	return c.TaskClient.ReportTaskProgress(ctx, taskID, report)
}

func runConfirmationLoop(ctx context.Context, t *testing.T, c *caseRecorder, topo *topology.Topology,
	agentID, nodeID, socket string, key identity.KeyPair, unit *confirmationUnit,
	wrap func(telemetry.TaskClient) telemetry.TaskClient) error {
	t.Helper()
	db, err := state.Open(ctx, topo.AgentDataDir())
	c.NoError(err, "open Agent state for confirmation loop")
	defer func() { _ = db.Close() }()
	scope := adapters.UnitScope{Patterns: []string{"nginx.service"}, Limit: 1}
	lifecycle, err := systemd.NewLifecycle(systemd.Config{
		Runner: unit, Patterns: scope.Patterns, Limit: scope.Limit, RuntimeDir: t.TempDir(),
	})
	c.NoError(err, "configure Agent systemd observer")
	client, err := helperclient.New(helperclient.Config{
		SocketPath: socket, AgentID: agentID, NodeID: nodeID,
		Keys: identity.NewFileStore(topo.AgentDataDir()).Load, Timeout: 5 * time.Second,
	})
	c.NoError(err, "configure enrolled helper client")
	executor, err := agent.NewOperationExecutor(agent.OperationExecutorOptions{
		NodeID:           nodeID,
		Systemd:          lifecycle.Reader(),
		SystemdLifecycle: client,
		SystemdScope:     scope,
		StepTimeout:      5 * time.Second,
	})
	c.NoError(err, "build operation executor")
	wire := &taskWire{}
	var taskClient telemetry.TaskClient = signedTaskClient(c, topo, wire, agentID, key)
	if wrap != nil {
		taskClient = wrap(taskClient)
	}
	loop, err := agent.NewTaskLoop(agent.TaskLoopOptions{
		Client:       taskClient,
		AgentID:      agentID,
		Attempts:     state.NewTaskStore(db),
		Writes:       state.NewTaskWriteStore(db),
		Executor:     executor,
		Capabilities: []generated.AgentCapabilityKind{generated.AgentCapabilityKindSystemdLifecycle},
	})
	c.NoError(err, "build signed task loop")
	return loop.RunOnce(ctx)
}

func fetchConfirmationTask(ctx context.Context, c *caseRecorder, browser *acceptanceBrowser, taskID string) generated.Task {
	c.t.Helper()
	status, raw, err := browser.do(ctx, http.MethodGet, "/api/v1/tasks/"+taskID, nil, "")
	c.Require(err == nil && status == http.StatusOK, "read task %s: status=%d err=%v", taskID, status, err)
	var task generated.Task
	c.NoError(json.Unmarshal(raw, &task), "decode task")
	return task
}

func confirmationTaskRecords(records []helper.AuditRecord, taskID string) []helper.AuditRecord {
	out := make([]helper.AuditRecord, 0, 2)
	for _, record := range records {
		if record.TaskID == taskID && (record.Phase == "accepted" || record.Phase == "result") {
			out = append(out, record)
		}
	}
	return out
}

func TestAgentWriteConfirmation(t *testing.T) {
	c := newCase(t, "agent-write-confirmation", "e2e", "#291", "",
		"real Control Plane, signed Agent and restricted helper: allow one confirmed write, refuse zero calls on mismatched/lost confirmation and revocation race, restart both sides without duplicate execution, correlate confirmation audit")
	binaries := binariesDir()
	if binaries == "" {
		c.Skip("the write confirmation case needs FLEETOPS_HARNESS_BINARIES; run make integration")
	}
	ctx, cancel := timeoutContext(t, 8*time.Minute)
	defer cancel()

	topo := startTopology(ctx, t, topology.Options{BinariesDir: binaries})
	topo.AppendControlPlaneArgs("-secure-cookies=false")
	if err := topo.StartControlPlane(ctx); err != nil {
		c.Fail("start the real Control Plane: %v", err)
	}
	controlPlaneURL := topo.ControlPlaneURL()
	if err := waitForHTTPStatus(ctx, controlPlaneURL+"/api/v1/health/live", 20*time.Second); err != nil {
		c.Fail("Control Plane did not become live: %v", err)
	}
	browser := bootstrapOwnerSession(ctx, t, c, topo, controlPlaneURL)
	node := createMCPNode(ctx, c, browser, "confirmation-owned", "confirmation-node")
	status, raw, err := browser.do(ctx, http.MethodPost, "/api/v1/collection-policies", generated.CollectionPolicyCreate{
		Name: "confirmation-global", Scope: generated.CollectionPolicyScopeGlobal,
		Categories: []generated.MetricCategory{generated.MetricCategoryBasic},
		Sampling:   generated.SamplingPolicy{NormalSeconds: 10, AnomalySeconds: 5, SevereAnomalySeconds: 5},
		Upload:     generated.UploadPolicy{NormalSeconds: 60, AnomalySeconds: 60, SevereAnomalyInitialSeconds: 60},
	}, "confirmation-policy-create")
	c.Require(err == nil && status == http.StatusCreated, "create the global policy: status=%d err=%v body=%s",
		status, err, problemText(raw))
	agentID, agentKey := enrollMCPAgent(ctx, t, c, topo, browser, node.ID, binaries, controlPlaneURL)
	status, raw, err = browser.do(ctx, http.MethodPost, "/api/v1/agents/"+agentID+"/capabilities",
		generated.AgentCapabilityGrant{Capabilities: []generated.AgentCapabilityGrantItem{
			{Kind: generated.AgentCapabilityKindInventory},
			{Kind: generated.AgentCapabilityKindMetrics},
			{Kind: generated.AgentCapabilityKindEvents},
			{Kind: generated.AgentCapabilityKindDockerDiscovery},
			{Kind: generated.AgentCapabilityKindComposeDiscovery},
			{Kind: generated.AgentCapabilityKindSystemdDiscovery},
			{Kind: generated.AgentCapabilityKindSystemdLifecycle},
			{Kind: generated.AgentCapabilityKindPackageDiscovery},
			{Kind: generated.AgentCapabilityKindLogQuery},
			{Kind: generated.AgentCapabilityKindLogStream},
			{Kind: generated.AgentCapabilityKindConfigSnapshot},
		}}, "")
	c.Require(err == nil && status == http.StatusOK, "grant capabilities: status=%d err=%v body=%s", status, err, problemText(raw))
	unitResourceID := resourceid.Unit(domain.NodeID(node.ID), "nginx.service")
	inventory := generated.InventoryReport{
		BatchID: generated.BatchID("11111111-2222-4333-8444-555555555555"), NodeID: node.ID,
		AgentIdentityID: generated.AgentIdentityID(agentID), CollectedAt: time.Now().UTC(),
		Resources: []generated.Resource{{
			ID: generated.ResourceID(unitResourceID), Kind: generated.ResourceKindSystemdUnit,
			NodeID: &node.ID, DisplayName: "nginx.service", Visibility: generated.ResourceVisibilityActive,
		}},
	}
	status, raw = signedAgentREST(ctx, t, controlPlaneURL, agentID, agentKey, "/api/v1/agent/inventory", inventory)
	c.Require(status == http.StatusOK, "signed inventory returned %d (body %s)", status, problemText(raw))
	status, raw = signedAgentREST(ctx, t, controlPlaneURL, agentID, agentKey, "/api/v1/agent/heartbeat", generated.HeartbeatRequest{
		AgentID: generated.AgentIdentityID(agentID), SentAt: time.Now().UTC(),
		AgentVersion: "confirmation-harness", ConfigRevision: 0,
	})
	c.Require(status == http.StatusOK, "signed heartbeat returned %d (body %s)", status, problemText(raw))
	grantUnitWrite(ctx, c, browser, agentID, string(node.ID), "confirmation-unit-write")
	session := newSessionMCPProbe(browser, controlPlaneURL)

	unit := &confirmationUnit{journalPath: filepath.Join(t.TempDir(), "helper.jsonl")}
	helperDir, err := os.MkdirTemp("", "fleet-confirm-")
	c.NoError(err, "create helper socket directory")
	t.Cleanup(func() { _ = os.RemoveAll(helperDir) })
	socket := filepath.Join(helperDir, "helper.sock")
	helperServer := startConfirmationHelper(ctx, t, c, agentID, string(node.ID), agentKey, unit, socket, unit.journalPath)
	agentProbe, err := newSQLiteProbe(filepath.Join(topo.AgentDataDir(), "agent-state.db"))
	c.NoError(err, "open Agent database probe")
	defer func() { _ = agentProbe.close() }()
	cpProbe, err := newSQLiteProbe(filepath.Join(topo.ControlPlaneDataDir(), "fleetops.db"))
	c.NoError(err, "open Control Plane database probe")
	defer func() { _ = cpProbe.close() }()

	// --- allow one confirmed write and correlate CP, Agent and helper records ---
	firstPlan, firstFingerprint, firstTaskID := submitRestartTask(ctx, t, c, browser, session, node.ID, unitResourceID, 70, "confirm-allow")
	_ = firstPlan
	c.NoError(runConfirmationLoop(ctx, t, c, topo, agentID, string(node.ID), socket, agentKey, unit, nil), "confirmed write")
	firstTask := waitForTaskStatus(ctx, c, browser, firstTaskID, generated.TaskStatusSucceeded, 30*time.Second)
	records, err := readConfirmationJournal(unit.journalPath)
	c.NoError(err, "read helper journal")
	firstRecords := confirmationTaskRecords(records, firstTaskID)
	c.Require(len(firstRecords) == 2 && firstRecords[0].Phase == "accepted" && firstRecords[1].Phase == "result" &&
		firstRecords[0].Outcome == protocol.StatusOK && firstRecords[1].Outcome == protocol.StatusOK,
		"helper confirmation records = %+v", firstRecords)
	confirmationID := firstRecords[0].ConfirmationID
	c.Require(confirmationID != "" && firstRecords[1].ConfirmationID == confirmationID &&
		firstRecords[0].ConfirmationBindingDigest != "" && firstRecords[1].ConfirmationBindingDigest == firstRecords[0].ConfirmationBindingDigest &&
		firstRecords[0].Attempt == 1 && firstRecords[0].SubOperation == 0 &&
		firstRecords[0].ConfirmationExpiresAt != "", "helper confirmation correlation is incomplete: %+v", firstRecords)
	count, err := cpProbe.scalarInt(ctx, `SELECT COUNT(*) FROM task_step_confirmations
		WHERE task_id = ? AND attempt = 1 AND step_id = ? AND confirmation_id = ?
		  AND agent_id = ? AND operation = ? AND plan_fingerprint = ?`,
		firstTaskID, firstTask.Steps[0].StepID, confirmationID, agentID, domain.OperationSystemdRestart, firstFingerprint)
	c.Require(err == nil && count == 1, "Control Plane confirmation row count=%d err=%v", count, err)
	count, err = cpProbe.scalarInt(ctx, `SELECT COUNT(*) FROM audit_events
		WHERE action = ? AND outcome = 'success' AND task_id = ? AND actor_id = ?
		  AND json_extract(detail, '$.confirmation_id') = ?
		  AND json_extract(detail, '$.attempt') = 1 AND json_extract(detail, '$.step_id') = ?
		  AND json_extract(detail, '$.binding_digest') = ?
		  AND json_extract(detail, '$.content') IS NULL AND json_extract(detail, '$.command') IS NULL`,
		domain.AuditActionTaskWriteConfirmed, firstTaskID, agentID, confirmationID,
		firstTask.Steps[0].StepID, firstRecords[0].ConfirmationBindingDigest)
	c.Require(err == nil && count == 1, "task.write_confirmed audit count=%d err=%v", count, err)
	count, err = agentProbe.scalarInt(ctx, `SELECT COUNT(*) FROM agent_task_write
		WHERE task_id = ? AND attempt = 1 AND step_id = ? AND state = 'confirmed' AND confirmation_id = ?`,
		firstTaskID, firstTask.Steps[0].StepID, confirmationID)
	c.Require(err == nil && count == 1, "Agent write record count=%d err=%v", count, err)
	c.Require(unit.restartCount() == 1, "helper restarts=%d, want 1", unit.restartCount())
	c.Step("one real approved restart executed once through the restricted helper; CP permit, Agent write state and helper accepted/result records share one confirmation id")

	// --- mismatched confirmation response: permit issued, Agent rejects it, zero helper calls ---
	mismatchPlan, _, mismatchTaskID := submitRestartTask(ctx, t, c, browser, session, node.ID, unitResourceID, 72, "confirm-mismatch")
	mismatchClient := func(base telemetry.TaskClient) telemetry.TaskClient {
		return &confirmationLoopClient{TaskClient: base, confirm: func(ctx context.Context, taskID, stepID string, request generated.TaskStepConfirmationRequest) (generated.TaskStepConfirmation, error) {
			response, err := base.ConfirmTaskStep(ctx, taskID, stepID, request)
			if err == nil {
				response.BindingDigest = "sha256:" + strings.Repeat("0", 64)
			}
			return response, err
		}}
	}
	c.NoError(runConfirmationLoop(ctx, t, c, topo, agentID, string(node.ID), socket, agentKey, unit, mismatchClient), "mismatched confirmation")
	mismatchTask := waitForTaskStatus(ctx, c, browser, mismatchTaskID, generated.TaskStatusFailed, 30*time.Second)
	c.Require(mismatchTask.Status == generated.TaskStatusFailed && unit.restartCount() == 1,
		"mismatched confirmation changed host state: status=%s restarts=%d", mismatchTask.Status, unit.restartCount())
	records, err = readConfirmationJournal(unit.journalPath)
	c.NoError(err, "read helper journal after mismatch")
	c.Require(len(confirmationTaskRecords(records, mismatchTaskID)) == 0, "mismatched confirmation reached the helper")
	count, err = agentProbe.scalarInt(ctx, `SELECT COUNT(*) FROM agent_task_write
		WHERE task_id = ? AND state = 'refused' AND failure_reason = 'binding_mismatch'`, mismatchTaskID)
	c.Require(err == nil && count == 1, "Agent mismatch write record count=%d err=%v", count, err)
	count, err = cpProbe.scalarInt(ctx, `SELECT COUNT(*) FROM task_step_confirmations WHERE task_id = ?`, mismatchTaskID)
	c.Require(err == nil && count == 1, "the Control Plane should have issued one rejected permit, count=%d err=%v", count, err)
	_ = mismatchPlan

	// --- lost confirmation response: CP permit exists, Agent refuses, zero helper calls ---
	lostPlan, _, lostTaskID := submitRestartTask(ctx, t, c, browser, session, node.ID, unitResourceID, 74, "confirm-lost")
	lostClient := func(base telemetry.TaskClient) telemetry.TaskClient {
		return &confirmationLoopClient{TaskClient: base, confirm: func(ctx context.Context, taskID, stepID string, request generated.TaskStepConfirmationRequest) (generated.TaskStepConfirmation, error) {
			_, _ = base.ConfirmTaskStep(ctx, taskID, stepID, request)
			return generated.TaskStepConfirmation{}, telemetry.ErrRetryable
		}}
	}
	c.NoError(runConfirmationLoop(ctx, t, c, topo, agentID, string(node.ID), socket, agentKey, unit, lostClient), "lost confirmation response")
	lostTask := waitForTaskStatus(ctx, c, browser, lostTaskID, generated.TaskStatusFailed, 30*time.Second)
	c.Require(lostTask.Status == generated.TaskStatusFailed && unit.restartCount() == 1,
		"lost confirmation changed host state: status=%s restarts=%d", lostTask.Status, unit.restartCount())
	records, err = readConfirmationJournal(unit.journalPath)
	c.NoError(err, "read helper journal after lost response")
	c.Require(len(confirmationTaskRecords(records, lostTaskID)) == 0, "lost confirmation reached the helper")
	count, err = agentProbe.scalarInt(ctx, `SELECT COUNT(*) FROM agent_task_write
		WHERE task_id = ? AND state = 'refused' AND failure_reason = 'confirmation_refused'`, lostTaskID)
	c.Require(err == nil && count == 1, "Agent lost-response write record count=%d err=%v", count, err)
	count, err = cpProbe.scalarInt(ctx, `SELECT COUNT(*) FROM task_step_confirmations WHERE task_id = ?`, lostTaskID)
	c.Require(err == nil && count == 1, "lost response permit count=%d err=%v", count, err)
	_ = lostPlan

	// --- revocation committed before confirmation: zero helper calls and no success ---
	revokePlan, _, revokeTaskID := submitRestartTask(ctx, t, c, browser, session, node.ID, unitResourceID, 76, "confirm-revoke")
	grantsPath := "/api/v1/agents/" + agentID + "/grants"
	status, raw, err = browser.do(ctx, http.MethodGet, grantsPath, nil, "")
	c.Require(err == nil && status == http.StatusOK, "read grants before revocation: status=%d err=%v", status, err)
	var grantsBefore generated.AgentGrants
	c.NoError(json.Unmarshal(raw, &grantsBefore), "decode grants before revocation")
	writePermission := string(domain.PermissionSystemdUnitWrite)
	writeIndex := slices.Index(grantsBefore.Permissions, writePermission)
	c.Require(writeIndex >= 0, "missing explicit unit write before revocation")
	reducedPermissions := slices.Delete(slices.Clone(grantsBefore.Permissions), writeIndex, writeIndex+1)
	var revokeErr error
	revokeClient := func(base telemetry.TaskClient) telemetry.TaskClient {
		return &confirmationLoopClient{TaskClient: base, progress: func(ctx context.Context, taskID string, report generated.TaskProgressReport) (generated.Task, error) {
			task, progressErr := base.ReportTaskProgress(ctx, taskID, report)
			if progressErr != nil {
				return task, progressErr
			}
			patch := generated.AgentGrantsPatch{ExpectedVersion: grantsBefore.Version, Permissions: reducedPermissions}
			code, body, patchErr := browser.do(ctx, http.MethodPatch, grantsPath, patch, "confirmation-revoke-unit-write")
			if patchErr != nil || code != http.StatusOK {
				revokeErr = errors.New("revocation route failed: " + problemText(body))
			}
			return task, nil
		}}
	}
	c.NoError(runConfirmationLoop(ctx, t, c, topo, agentID, string(node.ID), socket, agentKey, unit, revokeClient), "revocation race")
	c.Require(revokeErr == nil, "revocation patch: %v", revokeErr)
	revokeTask := fetchConfirmationTask(ctx, c, browser, revokeTaskID)
	c.Require(revokeTask.Status == generated.TaskStatusCancelling || revokeTask.Status == generated.TaskStatusCancelled,
		"revoked task status=%s, want cancelling or cancelled", revokeTask.Status)
	c.Require(unit.restartCount() == 1, "revocation race reached the helper: restarts=%d", unit.restartCount())
	records, err = readConfirmationJournal(unit.journalPath)
	c.NoError(err, "read helper journal after revocation")
	c.Require(len(confirmationTaskRecords(records, revokeTaskID)) == 0, "revoked confirmation reached the helper")
	count, err = agentProbe.scalarInt(ctx, `SELECT COUNT(*) FROM agent_task_write
		WHERE task_id = ? AND state = 'refused'`, revokeTaskID)
	c.Require(err == nil && count == 1, "Agent revoked write record count=%d err=%v", count, err)
	stopClient := signedTaskClient(c, topo, &taskWire{}, agentID, agentKey)
	stopped, err := stopClient.ReportTaskResult(ctx, revokeTaskID, generated.TaskResultReport{
		TaskID: generated.TaskID(revokeTaskID), AgentID: generated.AgentIdentityID(agentID), Attempt: 1,
		ReportedAt: time.Now().UTC(), Result: generated.TaskResult{Outcome: string(domain.TaskOutcomeCancelled)},
	})
	c.NoError(err, "confirm the safe stop for the revoked task")
	c.Require(stopped.Status == generated.TaskStatusCancelled, "revoked task status=%s after stop confirmation", stopped.Status)
	status, raw, err = browser.do(ctx, http.MethodGet, grantsPath, nil, "")
	c.Require(err == nil && status == http.StatusOK, "read grants after revocation: status=%d err=%v", status, err)
	var grantsAfter generated.AgentGrants
	c.NoError(json.Unmarshal(raw, &grantsAfter), "decode grants after revocation")
	restore := generated.AgentGrantsPatch{
		ExpectedVersion: grantsAfter.Version,
		Permissions:     append(slices.Clone(grantsAfter.Permissions), writePermission),
		Scopes:          grantsAfter.Scopes,
	}
	status, raw, err = browser.do(ctx, http.MethodPatch, grantsPath, restore, "confirmation-restore-unit-write")
	c.Require(err == nil && status == http.StatusOK, "restore unit grant: status=%d err=%v body=%s", status, err, problemText(raw))
	_ = revokePlan

	// --- restart both helper and Agent: old work unchanged, new work once, no duplicate ---
	beforeRestartRecords, err := readConfirmationJournal(unit.journalPath)
	c.NoError(err, "read journal before helper restart")
	helperServer.stop(t)
	helperServer = startConfirmationHelper(ctx, t, c, agentID, string(node.ID), agentKey, unit, socket, unit.journalPath)
	c.NoError(runConfirmationLoop(ctx, t, c, topo, agentID, string(node.ID), socket, agentKey, unit, nil), "idle poll after restart")
	c.Require(unit.restartCount() == 1, "idle poll after restart executed work: restarts=%d", unit.restartCount())
	status, raw, err = browser.do(ctx, http.MethodGet, "/api/v1/tasks/"+firstTaskID, nil, "")
	var firstAfterRestart generated.Task
	c.Require(err == nil && status == http.StatusOK && json.Unmarshal(raw, &firstAfterRestart) == nil &&
		firstAfterRestart.Status == generated.TaskStatusSucceeded, "finished task changed after restart: %s", problemText(raw))
	secondPlan, secondFingerprint, secondTaskID := submitRestartTask(ctx, t, c, browser, session, node.ID, unitResourceID, 78, "confirm-after-restart")
	c.NoError(runConfirmationLoop(ctx, t, c, topo, agentID, string(node.ID), socket, agentKey, unit, nil), "new work after restart")
	secondTask := waitForTaskStatus(ctx, c, browser, secondTaskID, generated.TaskStatusSucceeded, 30*time.Second)
	c.Require(unit.restartCount() == 2, "restarted helper restarts=%d, want 2", unit.restartCount())
	afterRestartRecords, err := readConfirmationJournal(unit.journalPath)
	c.NoError(err, "read journal after restarted work")
	c.Require(len(confirmationTaskRecords(afterRestartRecords, firstTaskID)) == 2 &&
		len(confirmationTaskRecords(beforeRestartRecords, firstTaskID)) == 2,
		"restart rewrote the finished task's helper records")
	secondRecords := confirmationTaskRecords(afterRestartRecords, secondTaskID)
	c.Require(len(secondRecords) == 2 && secondRecords[0].Phase == "accepted" && secondRecords[1].Phase == "result" &&
		secondRecords[0].ConfirmationID != "" && secondRecords[0].ConfirmationID != confirmationID,
		"restarted task confirmation records = %+v", secondRecords)
	count, err = cpProbe.scalarInt(ctx, `SELECT COUNT(*) FROM task_step_confirmations WHERE task_id = ? AND confirmation_id = ?`,
		secondTaskID, secondRecords[0].ConfirmationID)
	c.Require(err == nil && count == 1, "restarted task permit count=%d err=%v", count, err)
	count, err = cpProbe.scalarInt(ctx, `SELECT COUNT(*) FROM audit_events
		WHERE action = ? AND outcome = 'success' AND task_id = ? AND plan_id = ?
		  AND json_extract(detail, '$.confirmation_id') = ?`,
		domain.AuditActionTaskWriteConfirmed, secondTaskID, secondPlan, secondRecords[0].ConfirmationID)
	c.Require(err == nil && count == 1, "restarted task confirmation audit count=%d err=%v", count, err)
	entries, err := os.ReadDir(unit.journalPath + ".confirmations")
	c.NoError(err, "read durable confirmation markers")
	c.Require(len(entries) >= 2, "durable confirmation markers=%d, want at least two consumed permits", len(entries))
	count, err = cpProbe.scalarInt(ctx, `SELECT COUNT(*) FROM audit_events
		WHERE action = ? AND outcome = 'success' AND task_id = ? AND actor_id = ?
		  AND json_extract(detail, '$.confirmation_id') = ? AND json_extract(detail, '$.binding_digest') = ?`,
		domain.AuditActionTaskWriteConfirmed, secondTaskID, agentID, secondRecords[0].ConfirmationID,
		secondRecords[0].ConfirmationBindingDigest)
	c.Require(err == nil && count == 1, "restarted task audit correlation count=%d err=%v", count, err)
	_ = secondFingerprint
	_ = secondTask
	helperServer.stop(t)
	c.Step("mismatched, lost and revoked confirmations made zero helper calls; restarting both helper and Agent executed new work once and left finished work and durable markers unchanged")
	c.Pass()
}
