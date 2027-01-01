package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/harness/topology"
	"github.com/sagehou/FleetOps/internal/identity"
)

// Record delivery separately from the response observed by the task loop.
type taskWire struct {
	mu       sync.Mutex
	statuses []int
	paths    []string
	dropPath string
}

func (w *taskWire) RoundTrip(r *http.Request) (*http.Response, error) {
	w.mu.Lock()
	w.paths = append(w.paths, r.URL.Path)
	w.mu.Unlock()
	response, err := http.DefaultTransport.RoundTrip(r)
	if err == nil {
		w.mu.Lock()
		w.statuses = append(w.statuses, response.StatusCode)
		drop := w.dropPath == r.URL.Path && response.StatusCode == http.StatusOK
		if drop {
			w.dropPath = ""
		}
		w.mu.Unlock()
		if drop {
			_ = response.Body.Close()
			return nil, errLostTaskResponse
		}
	}
	return response, err
}

func (w *taskWire) requireStatuses(c *caseRecorder, want ...int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	c.Require(slices.Equal(w.statuses, want), "task HTTP statuses %v, want %v", w.statuses, want)
	w.statuses = nil
}

func (w *taskWire) requirePaths(c *caseRecorder, want ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	c.Require(slices.Equal(w.paths, want), "unexpected task request sequence: %v", w.paths)
}

func exerciseSignedTaskLoop(ctx context.Context, t *testing.T, c *caseRecorder, topo *topology.Topology,
	browser *acceptanceBrowser, agentID, planID, fingerprint, taskID string, key, wrongKey identity.KeyPair, grant generated.AgentCapabilityGrant) {
	t.Helper()
	db, err := state.Open(ctx, topo.AgentDataDir())
	c.NoError(err, "open enrolled Agent state")
	defer func() { _ = db.Close() }()
	attempts := state.NewTaskStore(db)
	enrolled, err := state.NewIdentityStore(db).Load(ctx)
	c.NoError(err, "load enrolled Agent for the restricted helper")
	c.Require(enrolled.AgentIdentityID == agentID, "unexpected enrolled Agent")
	executor, runner := taskHelperExecutor(ctx, t, c, topo.AgentDataDir(), agentID, enrolled.NodeID, key)
	wire := &taskWire{}
	poll := func(signingKey identity.KeyPair) error {
		client := signedTaskClient(c, topo, wire, agentID, signingKey)
		loop, err := agent.NewTaskLoop(agent.TaskLoopOptions{
			Client:       client,
			AgentID:      agentID,
			Attempts:     attempts,
			Writes:       state.NewTaskWriteStore(db),
			Executor:     executor,
			Capabilities: []generated.AgentCapabilityKind{generated.AgentCapabilityKindSystemdLifecycle},
		})
		c.NoError(err, "build Agent task loop")
		return loop.RunOnce(ctx)
	}
	requireUnclaimed := func() {
		status, body, err := browser.do(ctx, http.MethodGet, "/api/v1/tasks/"+taskID, nil, "")
		c.Require(err == nil && status == http.StatusOK, "read pending task: status=%d err=%v", status, err)
		var task generated.Task
		c.Require(decodeAcceptance(c, body, &task, "pending task"), "decode pending task")
		c.Require(task.Status == generated.TaskStatusApproved && task.ClaimedByAgentID == nil &&
			task.LeaseExpiresAt == nil, "expected unclaimed approved task, got %s", task.Status)
		runner.requireIdle(c)
	}
	setCapabilities := func(value generated.AgentCapabilityGrant) {
		status, _, err := browser.do(ctx, http.MethodPost, "/api/v1/agents/"+agentID+"/capabilities", value, "")
		c.Require(err == nil && status == http.StatusOK, "set task capabilities: status=%d err=%v", status, err)
	}

	err = poll(wrongKey)
	c.Require(errors.Is(err, telemetry.ErrPermanent), "wrong signing key: %v", err)
	wire.requireStatuses(c, http.StatusUnauthorized)
	requireUnclaimed()

	// Keep advertising lifecycle locally while the server-side grant is absent.
	setCapabilities(generated.AgentCapabilityGrant{Capabilities: []generated.AgentCapabilityGrantItem{
		{Kind: generated.AgentCapabilityKindInventory},
	}})
	c.NoError(poll(key), "poll without lifecycle grant")
	wire.requireStatuses(c, http.StatusOK)
	requireUnclaimed()
	c.Step("signed task loop rejected a different key and skipped an ungranted operation without a lease or execution")

	setCapabilities(grant)
	// The disposable Agent receives one explicit write permission through
	// the management API. A lifecycle capability alone must never add it.
	grantPath := "/api/v1/agents/" + agentID + "/grants"
	status, raw, err := browser.do(ctx, http.MethodGet, grantPath, nil, "")
	c.Require(err == nil && status == http.StatusOK, "read stored Agent grants: status=%d err=%v", status, err)
	var beforeGrant generated.AgentGrants
	c.NoError(json.Unmarshal(raw, &beforeGrant), "decode enrollment grants")
	c.Require(string(beforeGrant.AgentID) == agentID && beforeGrant.PermissionsExplicit && beforeGrant.Version > 0,
		"missing enrollment permission snapshot")
	for _, name := range beforeGrant.Permissions {
		c.Require(!domain.IsHostWritePermission(domain.Permission(name)), "capability granted a host write")
	}
	err = poll(key)
	c.Require(errors.Is(err, telemetry.ErrPermanent), "capability-only claim: %v", err)
	wire.requireStatuses(c, http.StatusForbidden)
	requireUnclaimed()
	c.Step("signed capability-only claim was denied without a lease or helper side effect")

	unitWrite := string(domain.PermissionSystemdUnitWrite)
	grantNode := enrolled.NodeID
	change := generated.AgentGrantsPatch{
		ExpectedVersion: beforeGrant.Version,
		Permissions:     append(slices.Clone(beforeGrant.Permissions), unitWrite),
		Scopes:          []generated.ResourceScope{{ScopeType: generated.ScopeTypeNode, ScopeID: &grantNode}},
	}
	status, raw, err = browser.do(ctx, http.MethodPatch, grantPath, change, "mcp-agent-unit-write")
	c.Require(err == nil && status == http.StatusOK, "grant unit writes: status=%d err=%v", status, err)
	var afterGrant generated.AgentGrants
	c.NoError(json.Unmarshal(raw, &afterGrant), "decode explicit unit grant")
	c.Require(afterGrant.Version > beforeGrant.Version && afterGrant.PermissionsExplicit && afterGrant.ScopesExplicit &&
		slices.Contains(afterGrant.Permissions, unitWrite) && len(afterGrant.Scopes) == 1 &&
		afterGrant.Scopes[0].ScopeType == generated.ScopeTypeNode && afterGrant.Scopes[0].ScopeID != nil &&
		*afterGrant.Scopes[0].ScopeID == grantNode, "unit grant was not bound to the enrolled node")
	c.Step("verified capability-only enrollment had no host writes, then granted systemd.unit.write on the enrolled node")

	c.NoError(poll(key), "execute approved task through the signed loop")
	wire.requireStatuses(c, http.StatusOK, http.StatusAccepted, http.StatusOK, http.StatusOK)
	c.NoError(poll(key), "poll after completion")
	wire.requireStatuses(c, http.StatusOK)
	runner.requireRestart(c, agentID, enrolled.NodeID, taskID, fingerprint)

	requireTaskTransitions(ctx, c, topo, agentID, planID, taskID)
	c.Step("signed task loop completed once with claim, progress, result and three matching Agent audit transitions")
}

func requireTaskTransitions(ctx context.Context, c *caseRecorder, topo *topology.Topology, agentID, planID, taskID string) {
	probe, err := newSQLiteProbe(filepath.Join(topo.ControlPlaneDataDir(), "fleetops.db"))
	c.NoError(err, "open Control Plane audit probe")
	defer func() { _ = probe.close() }()
	for _, status := range []string{"claimed", "running", "succeeded"} {
		count, err := probe.scalarInt(ctx, `SELECT COUNT(*) FROM audit_events
			WHERE action = ? AND outcome = 'success' AND task_id = ? AND plan_id = ?
			AND actor_kind = 'agent' AND actor_id = ? AND agent_id = ?
			AND json_extract(detail, '$.attempt') = 1 AND json_extract(detail, '$.task_status') = ?`,
			domain.AuditActionTaskTransitioned, taskID, planID, agentID, agentID, status)
		c.Require(err == nil && count == 1, "task audit status %s: count=%d err=%v", status, count, err)
	}
}

func signedTaskClient(c *caseRecorder, topo *topology.Topology, wire *taskWire, agentID string, key identity.KeyPair) *telemetry.HTTPClient {
	httpClient := &http.Client{
		Transport:     wire,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	client, err := telemetry.NewHTTPClient(telemetry.HTTPConfig{
		BaseURL:           topo.ControlPlaneURL(),
		AllowInsecureHTTP: true,
		Signer:            telemetry.KeySigner{AgentID: agentID, Key: key},
		Client:            httpClient,
	})
	c.NoError(err, "build signed task client")
	return client
}

// Delay delivery of one real response until the owner has revoked the Agent.
// All progress, result and subsequent claim requests use the enrolled client.
type delayedClaim struct {
	telemetry.TaskClient
	pending *telemetry.TaskClaimResponse
}

func (d *delayedClaim) ClaimTask(ctx context.Context, req telemetry.TaskClaimRequest) (telemetry.TaskClaimResponse, error) {
	if d.pending == nil {
		return d.TaskClient.ClaimTask(ctx, req)
	}
	response := *d.pending
	d.pending = nil
	return response, nil
}

func holdSignedTask(ctx context.Context, t *testing.T, c *caseRecorder, topo *topology.Topology,
	browser *acceptanceBrowser, agentID, taskID string, key identity.KeyPair) func() {
	t.Helper()
	wire := &taskWire{}
	client := signedTaskClient(c, topo, wire, agentID, key)
	capabilities := []generated.AgentCapabilityKind{generated.AgentCapabilityKindSystemdLifecycle}
	claim, err := client.ClaimTask(ctx, telemetry.TaskClaimRequest{AgentID: agentID, Capabilities: capabilities})
	c.NoError(err, "claim a task before Agent revocation")
	wire.requireStatuses(c, http.StatusOK)
	c.Require(len(claim.Tasks) == 1 && string(claim.Tasks[0].ID) == taskID &&
		claim.Tasks[0].Status == generated.TaskStatusClaimed, "expected the revocation task to be leased")

	return func() {
		db, err := state.Open(ctx, topo.AgentDataDir())
		c.NoError(err, "reopen the enrolled Agent after revocation")
		defer func() { _ = db.Close() }()
		enrolled, err := state.NewIdentityStore(db).Load(ctx)
		c.NoError(err, "read enrolled Agent identity")
		executor, runner := taskHelperExecutor(ctx, t, c, topo.AgentDataDir(), agentID, enrolled.NodeID, key)
		loop, err := agent.NewTaskLoop(agent.TaskLoopOptions{
			Client:       &delayedClaim{TaskClient: client, pending: &claim},
			AgentID:      agentID,
			Attempts:     state.NewTaskStore(db),
			Writes:       state.NewTaskWriteStore(db),
			Executor:     executor,
			Capabilities: capabilities,
		})
		c.NoError(err, "build delayed task loop")
		c.NoError(loop.RunOnce(ctx), "stop at the revoked progress checkpoint")
		wire.requireStatuses(c, http.StatusUnauthorized)
		runner.requireIdle(c)
		err = loop.RunOnce(ctx)
		c.Require(errors.Is(err, telemetry.ErrPermanent), "revoked Agent retried claim: %v", err)
		wire.requireStatuses(c, http.StatusUnauthorized)
		runner.requireIdle(c)

		wire.requirePaths(c, "/api/v1/agent/tasks/claim", "/api/v1/agent/tasks/"+taskID+"/progress", "/api/v1/agent/tasks/claim")
		status, body, err := browser.do(ctx, http.MethodGet, "/api/v1/tasks/"+taskID, nil, "")
		c.Require(err == nil && status == http.StatusOK, "read revoked task: status=%d err=%v", status, err)
		var task generated.Task
		c.Require(decodeAcceptance(c, body, &task, "revoked task") && task.Status == generated.TaskStatusCancelled,
			"expected cancelled task after identity revocation, got %s", task.Status)
		c.Step("revocation after claim returned 401 at progress and retry; no helper operation or result, task cancelled")
	}
}

// Keep the identity active while the administrator removes only the unit write.
// Both tasks come through MCP planning, human approval and execution.
func exerciseGrantWithdrawal(ctx context.Context, c *caseRecorder, topo *topology.Topology,
	browser *acceptanceBrowser, agentID string, key identity.KeyPair, approveRestart func(int, string) (string, string, string)) {
	_, _, runningID := approveRestart(56, "grant-running")
	wire := &taskWire{}
	client := signedTaskClient(c, topo, wire, agentID, key)
	claim, err := client.ClaimTask(ctx, telemetry.TaskClaimRequest{
		AgentID: agentID, Capabilities: []generated.AgentCapabilityKind{generated.AgentCapabilityKindSystemdLifecycle},
	})
	c.NoError(err, "claim before grant withdrawal")
	c.Require(len(claim.Tasks) == 1 && string(claim.Tasks[0].ID) == runningID, "unexpected grant withdrawal claim")
	attempt := int64(1)
	progress := generated.TaskProgressReport{
		TaskID: claim.Tasks[0].ID, AgentID: generated.AgentIdentityID(agentID),
		Attempt: &attempt, ReportedAt: time.Now().UTC(), ProgressPercent: 10,
	}
	running, err := client.ReportTaskProgress(ctx, runningID, progress)
	c.NoError(err, "start before grant withdrawal")
	c.Require(running.Status == generated.TaskStatusRunning && running.LeaseExpiresAt != nil, "missing running lease")
	_, _, pendingID := approveRestart(58, "grant-pending")
	c.Require(pendingID != runningID, "pending task reused running task")

	path := "/api/v1/agents/" + agentID + "/grants"
	status, raw, err := browser.do(ctx, http.MethodGet, path, nil, "")
	c.Require(err == nil && status == http.StatusOK, "read grants before withdrawal: status=%d err=%v", status, err)
	var before generated.AgentGrants
	c.NoError(json.Unmarshal(raw, &before), "decode current grants")
	write := string(domain.PermissionSystemdUnitWrite)
	index := slices.Index(before.Permissions, write)
	c.Require(index >= 0, "missing explicit unit write before withdrawal")
	replace := func(version int64, permissions []string, idem string) generated.AgentGrants {
		patch := generated.AgentGrantsPatch{ExpectedVersion: version, Permissions: permissions}
		code, body, err := browser.do(ctx, http.MethodPatch, path, patch, idem)
		c.Require(err == nil && code == http.StatusOK, "replace grants: status=%d err=%v", code, err)
		var next generated.AgentGrants
		c.NoError(json.Unmarshal(body, &next), "decode replaced grants")
		c.Require(next.Version > version && slices.Equal(next.Permissions, permissions), "unexpected replacement grants")
		return next
	}
	reduced := replace(before.Version, slices.Delete(slices.Clone(before.Permissions), index, index+1), "withdraw-unit-write")
	progress.ReportedAt = time.Now().UTC()
	stop, err := client.ReportTaskProgress(ctx, runningID, progress)
	c.NoError(err, "receive signed stop after grant withdrawal")
	c.Require(stop.Status == generated.TaskStatusCancelling && stop.LeaseExpiresAt != nil &&
		stop.LeaseExpiresAt.Equal(*running.LeaseExpiresAt) && stop.Result == nil, "withdrawal renewed or completed running work")
	result, err := client.ReportTaskResult(ctx, runningID, generated.TaskResultReport{
		TaskID: progress.TaskID, AgentID: progress.AgentID, Attempt: attempt, ReportedAt: time.Now().UTC(),
		Result: generated.TaskResult{Outcome: "cancelled"},
	})
	c.NoError(err, "confirm stop after grant withdrawal")
	c.Require(result.Status == generated.TaskStatusCancelled, "checkpoint stop was not confirmed")
	wire.requireStatuses(c, http.StatusOK, http.StatusAccepted, http.StatusAccepted, http.StatusOK)

	checkCancelled := func() {
		for _, id := range []string{runningID, pendingID} {
			code, body, err := browser.do(ctx, http.MethodGet, "/api/v1/tasks/"+id, nil, "")
			c.Require(err == nil && code == http.StatusOK, "read task after withdrawal: status=%d err=%v", code, err)
			var task generated.Task
			c.NoError(json.Unmarshal(body, &task), "decode task after withdrawal")
			c.Require(task.Status == generated.TaskStatusCancelled, "task %s status after withdrawal: %s", id, task.Status)
			if id == pendingID {
				c.Require(task.ClaimedByAgentID == nil, "pending task was leased during withdrawal")
			}
		}
	}
	checkCancelled()
	replace(reduced.Version, before.Permissions, "restore-unit-write")
	checkCancelled()
	c.Step("removing systemd.unit.write cancelled pending work and stopped a signed running lease without renewal; regrant revived neither task")
}
