package integration

import (
	"context"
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

// Keep the wire assertions even when the loop tolerates a lost progress report.
type taskWire struct {
	mu       sync.Mutex
	statuses []int
}

func (w *taskWire) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := http.DefaultTransport.RoundTrip(r)
	if err == nil {
		w.mu.Lock()
		w.statuses = append(w.statuses, response.StatusCode)
		w.mu.Unlock()
	}
	return response, err
}

func (w *taskWire) requireStatuses(c *caseRecorder, want ...int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	c.Require(slices.Equal(w.statuses, want), "task HTTP statuses %v, want %v", w.statuses, want)
	w.statuses = nil
}

// No host adapter is installed. Only the approved synthetic step can succeed.
type syntheticRestart struct {
	taskID      string
	fingerprint string
	calls       int
}

func (e *syntheticRestart) Execute(_ context.Context, task generated.Task, progress agent.ProgressReporter) (generated.TaskResult, []generated.TaskStep) {
	e.calls++
	if string(task.ID) != e.taskID || task.PlanFingerprint == nil || *task.PlanFingerprint != e.fingerprint ||
		task.Status != generated.TaskStatusClaimed || len(task.Steps) != 1 || task.Steps[0].Operation != domain.OperationSystemdRestart {
		return generated.TaskResult{Outcome: "failed"}, nil
	}
	step := task.Steps[0]
	progress(50, step.StepID, nil)
	step.Status = generated.StepStatusSucceeded
	return generated.TaskResult{
		Outcome:        "succeeded",
		CompletedSteps: []string{step.StepID},
		FailedSteps:    []string{},
		ExitSummary:    map[string]any{"observed_state": "active"},
	}, []generated.TaskStep{step}
}

func exerciseSignedTaskLoop(ctx context.Context, t *testing.T, c *caseRecorder, topo *topology.Topology,
	browser *acceptanceBrowser, agentID, planID, fingerprint, taskID string, key, wrongKey identity.KeyPair, grant generated.AgentCapabilityGrant) {
	t.Helper()
	db, err := state.Open(ctx, topo.AgentDataDir())
	c.NoError(err, "open enrolled Agent state")
	defer func() { _ = db.Close() }()
	attempts := state.NewTaskStore(db)
	executor := &syntheticRestart{taskID: taskID, fingerprint: fingerprint}
	wire := &taskWire{}
	httpClient := &http.Client{
		Transport:     wire,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	poll := func(signingKey identity.KeyPair) error {
		client, err := telemetry.NewHTTPClient(telemetry.HTTPConfig{
			BaseURL:           topo.ControlPlaneURL(),
			AllowInsecureHTTP: true,
			Signer:            telemetry.KeySigner{AgentID: agentID, Key: signingKey},
			Client:            httpClient,
		})
		c.NoError(err, "build signed task client")
		loop, err := agent.NewTaskLoop(agent.TaskLoopOptions{
			Client:       client,
			AgentID:      agentID,
			Attempts:     attempts,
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
			task.LeaseExpiresAt == nil && executor.calls == 0, "expected unclaimed approved task, got %s and %d calls", task.Status, executor.calls)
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
	c.NoError(poll(key), "execute approved task through the signed loop")
	wire.requireStatuses(c, http.StatusOK, http.StatusAccepted, http.StatusOK)
	c.NoError(poll(key), "poll after completion")
	wire.requireStatuses(c, http.StatusOK)
	c.Require(executor.calls == 1, "synthetic executor ran %d times", executor.calls)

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
	c.Step("signed task loop completed once with claim, progress, result and three matching Agent audit transitions")
}
