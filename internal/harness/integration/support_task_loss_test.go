package integration

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/harness/topology"
	"github.com/sagehou/FleetOps/internal/identity"
)

var errLostTaskResponse = errors.New("simulated loss after task commit")

// Drop only a successful response. Requests still traverse the signed transport,
// real Control Plane and SQLite transaction before the Agent sees a failure.
func exerciseLostTaskResponses(ctx context.Context, t *testing.T, c *caseRecorder, topo *topology.Topology,
	agentID, planID, fingerprint, taskID string, key identity.KeyPair) {
	t.Helper()
	const claim = "/api/v1/agent/tasks/claim"
	path := "/api/v1/agent/tasks/" + taskID
	wire := &taskWire{}
	probe, err := newSQLiteProbe(filepath.Join(topo.ControlPlaneDataDir(), "fleetops.db"))
	c.NoError(err, "open Control Plane task probe")
	defer func() { _ = probe.close() }()
	requireAttempt := func(status string) {
		count, err := probe.scalarInt(ctx, `SELECT COUNT(*) FROM tasks t
			JOIN task_attempts a ON a.task_id = t.id
			WHERE t.id = ? AND t.plan_id = ? AND t.status = ?
			AND a.attempt = 1 AND a.agent_id = ?
			AND (SELECT COUNT(*) FROM task_attempts WHERE task_id = t.id) = 1
			AND (t.status != 'claimed' OR (t.claimed_by_agent_id = a.agent_id
				AND t.lease_expires_at = a.lease_expires_at))`, taskID, planID, status, agentID)
		c.Require(err == nil && count == 1, "expected one %s task on attempt one: %v", status, err)
	}

	// Rebuild both the client and loop on every poll, retaining the simulated
	// host so a second operation cannot hide behind a fresh command counter.
	var executor agent.TaskExecutor
	var runner *taskSystemctl
	var nodeID string
	poll := func(drop string, started bool) {
		db, err := state.Open(ctx, topo.AgentDataDir())
		c.NoError(err, "open Agent attempt ledger")
		defer func() { _ = db.Close() }()
		enrolled, err := state.NewIdentityStore(db).Load(ctx)
		c.NoError(err, "reload enrolled Agent")
		c.Require(enrolled.AgentIdentityID == agentID, "Agent changed during recovery")
		stored, err := identity.NewFileStore(topo.AgentDataDir()).Load()
		c.NoError(err, "reload Agent key")
		c.Require(stored.Fingerprint == key.Fingerprint, "unexpected key after restart")
		if executor == nil {
			nodeID = enrolled.NodeID
			executor, runner = taskHelperExecutor(ctx, t, c, topo.AgentDataDir(), agentID, nodeID, stored)
		}
		checkLedger := func(running bool) {
			var count int
			if running {
				err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_task
					WHERE task_id = ? AND attempt = 1 AND plan_fingerprint = ? AND state = ?
					AND started_at IS NOT NULL AND result_json IS NULL`, taskID, fingerprint, state.TaskAttemptRunning).Scan(&count)
				c.Require(err == nil && count == 1, "missing unacknowledged started attempt: %v", err)
				return
			}
			err := db.SQL().QueryRowContext(ctx, "SELECT COUNT(*) FROM agent_task WHERE task_id = ?", taskID).Scan(&count)
			c.Require(err == nil && count == 0, "unexpected local attempt before claim delivery: %v", err)
		}
		checkLedger(started)
		wire.mu.Lock()
		wire.dropPath = drop
		wire.mu.Unlock()
		loop, err := agent.NewTaskLoop(agent.TaskLoopOptions{
			Client:       signedTaskClient(c, topo, wire, agentID, stored),
			AgentID:      agentID,
			Attempts:     state.NewTaskStore(db),
			Writes:       state.NewTaskWriteStore(db),
			Executor:     executor,
			Capabilities: []generated.AgentCapabilityKind{generated.AgentCapabilityKindSystemdLifecycle},
		})
		c.NoError(err, "rebuild signed task loop")
		err = loop.RunOnce(ctx)
		if drop != "" {
			c.Require(errors.Is(err, errLostTaskResponse) && errors.Is(err, telemetry.ErrRetryable),
				"expected retryable response loss on %s, got %v", drop, err)
		} else {
			c.NoError(err, "poll after lost result")
		}
		checkLedger(drop != claim)
	}

	poll(claim, false)
	wire.requireStatuses(c, http.StatusOK)
	requireAttempt("claimed")
	runner.requireIdle(c)
	// The first claim committed but its response was lost. A restarted
	// client without the local adapter must not receive or extend that lease.
	var expiry string
	err = probe.db.QueryRowContext(ctx, "SELECT lease_expires_at FROM tasks WHERE id = ?", taskID).Scan(&expiry)
	c.NoError(err, "read original lease")
	client := signedTaskClient(c, topo, wire, agentID, key)
	retry, err := client.ClaimTask(ctx, telemetry.TaskClaimRequest{
		AgentID:      agentID,
		Capabilities: []generated.AgentCapabilityKind{generated.AgentCapabilityKindInventory},
	})
	c.NoError(err, "retry without local lifecycle support")
	c.Require(len(retry.Tasks) == 0, "held work leaked without local support")
	wire.requireStatuses(c, http.StatusOK)
	requireAttempt("claimed")
	unchanged, err := probe.scalarInt(ctx, "SELECT COUNT(*) FROM tasks WHERE id = ? AND lease_expires_at = ?", taskID, expiry)
	c.Require(err == nil && unchanged == 1, "local capability loss changed the lease: %v", err)
	runner.requireIdle(c)
	c.Step("lost claim response followed by reduced capabilities preserved the original lease without execution")
	poll(path+"/result", false)
	wire.requireStatuses(c, http.StatusOK, http.StatusAccepted, http.StatusOK, http.StatusOK)
	requireAttempt("succeeded")
	poll("", true)
	wire.requireStatuses(c, http.StatusOK)
	wire.requirePaths(c, claim, claim, claim, path+"/progress", path+"/steps/target-1/confirm", path+"/result", claim)
	requireAttempt("succeeded")
	runner.requireRestart(c, agentID, nodeID, taskID, fingerprint)
	requireTaskTransitions(ctx, c, topo, agentID, planID, taskID)
	c.Step("lost signed claim and result responses after commit; two ledger reopens, one attempt, one restart and no duplicate report")
}
