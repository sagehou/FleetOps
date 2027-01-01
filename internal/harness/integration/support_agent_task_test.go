package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/harness/mock"
	"github.com/sagehou/FleetOps/internal/harness/topology"
	"github.com/sagehou/FleetOps/internal/host/systemd"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/privileged/helper"
	"github.com/sagehou/FleetOps/internal/privileged/node"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// agentStartupUnit is the simulated host of the restricted helper and of the
// Agent's read-only systemd observer. Only the restart verb changes state, and only
// after the helper recorded its acceptance, so any unexpected host call is visible.
type agentStartupUnit struct {
	mu       sync.Mutex
	audit    helper.MemoryAudit
	restarts int
}

// Run implements systemd.Runner with fixed argv only.
func (u *agentStartupUnit) Run(_ context.Context, argv []string) ([]byte, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(argv) == 0 {
		return nil, errors.New("empty systemctl argv")
	}
	switch argv[0] {
	case "list-units":
		if !slices.Equal(argv, []string{"list-units", "--all", "--no-legend", "--plain", "--", "nginx.service"}) {
			return nil, fmt.Errorf("unexpected list-units argv: %v", argv)
		}
		return []byte("nginx.service\n"), nil
	case "show":
		if len(argv) != 6 || argv[1] != "--no-pager" || argv[2] != "--timestamp=us+utc" ||
			!strings.HasPrefix(argv[3], "--property=") || argv[4] != "--" || argv[5] != "nginx.service" {
			return nil, fmt.Errorf("unexpected show argv: %v", argv)
		}
		if u.restarts == 0 {
			return []byte("Id=nginx.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=enabled\n"), nil
		}
		return []byte("Id=nginx.service\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n"), nil
	case "restart":
		if len(argv) != 4 || !strings.HasPrefix(argv[1], "--no-ask-") || argv[2] != "--" || argv[3] != "nginx.service" {
			return nil, fmt.Errorf("unexpected restart argv: %v", argv)
		}
		u.restarts++
		records := u.audit.Records()
		if len(records) == 0 || records[len(records)-1].Phase != "accepted" {
			return nil, errors.New("restart without prior helper acceptance")
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("unexpected systemctl verb %q", argv[0])
	}
}

func (u *agentStartupUnit) requireIdle(c *caseRecorder, handshakes int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	records := u.audit.Records()
	c.Require(u.restarts == 0 && len(records) == handshakes,
		"refused work reached the helper: restarts=%d records=%d, want 0 and %d",
		u.restarts, len(records), handshakes)
}

func (u *agentStartupUnit) restartCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.restarts
}

func (u *agentStartupUnit) records() []helper.AuditRecord {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.audit.Records()
}

// startAgentStartupHelper starts a real restricted helper over a private Unix
// socket with the simulated host. It returns the unit state and the read-only
// observer the Agent uses for its own target resolution.
func startAgentStartupHelper(ctx context.Context, t *testing.T, c *caseRecorder,
	agentID, nodeID string, key identity.KeyPair) (*agentStartupUnit, string, adapters.SystemdUnits) {
	t.Helper()
	unit := &agentStartupUnit{}
	scope := adapters.UnitScope{Patterns: []string{"nginx.service"}, Limit: 1}
	lifecycle, err := systemd.NewLifecycle(systemd.Config{
		Runner:     unit,
		Patterns:   scope.Patterns,
		Limit:      scope.Limit,
		RuntimeDir: t.TempDir(),
	})
	c.NoError(err, "configure simulated systemd lifecycle")
	host, err := node.New(node.Config{Units: lifecycle})
	c.NoError(err, "configure restricted helper host")
	dir, err := os.MkdirTemp("", "fleet-startup-")
	c.NoError(err, "create private helper socket directory")
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "helper.sock")
	server, err := helper.New(helper.Config{
		SocketPath:       socket,
		AllowedUIDs:      []uint32{uint32(os.Getuid())},
		AgentID:          agentID,
		NodeID:           nodeID,
		Keys:             []helper.TrustedKey{{Fingerprint: key.Fingerprint, PublicKey: key.PublicKey}},
		AllowedUnits:     scope.Patterns,
		Host:             host,
		Audit:            &unit.audit,
		RequestTimeout:   5 * time.Second,
		OperationTimeout: 3 * time.Second,
	})
	c.NoError(err, "configure restricted helper")
	c.NoError(server.Listen(), "listen on temporary helper socket")
	serveCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- server.Serve(serveCtx) }()
	t.Cleanup(func() {
		cancel()
		_ = server.Close()
		if serveErr := <-done; serveErr != nil {
			t.Errorf("serve restricted helper: %v", serveErr)
		}
	})
	return unit, socket, lifecycle.Reader()
}

// startupAgentRuntime is one Agent runtime started from the stored enrollment.
type startupAgentRuntime struct {
	cancel context.CancelFunc
	done   chan error
	err    error
	once   sync.Once
}

// startStoredAgentRuntime opens the production runtime with the enrolled data
// directory and no injected task client, so the stored transport wiring is what
// lets the task loop contact the Control Plane (#169).
func startStoredAgentRuntime(ctx context.Context, t *testing.T, c *caseRecorder,
	topo *topology.Topology, controlPlaneURL, helperSocket string,
	observer adapters.SystemdUnits) *startupAgentRuntime {
	t.Helper()
	scope := adapters.UnitScope{Patterns: []string{"nginx.service"}, Limit: 1}
	runtime, err := agent.New(ctx, agent.Options{
		DataDir:             topo.AgentDataDir(),
		Logger:              slog.New(slog.DiscardHandler),
		ServerURL:           controlPlaneURL,
		AllowInsecureHTTP:   true,
		SystemdScope:        scope,
		Host:                adapters.Host{Systemd: observer},
		PrivilegedHelper:    &agent.PrivilegedHelperOptions{SocketPath: helperSocket, Mode: agent.PrivilegedHelperModeRequired, Timeout: 5 * time.Second},
		TaskPolling:         true,
		TaskPollWaitSeconds: 1,
	})
	c.NoError(err, "start the Agent runtime from the stored enrollment")
	status := runtime.PrivilegedHelperStatus()
	c.Require(status.Connected && status.State == agent.HelperStateConnected,
		"the required restricted helper did not connect: %+v", status)
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- runtime.Run(runCtx) }()
	instance := &startupAgentRuntime{cancel: cancel, done: done}
	t.Cleanup(func() { _ = instance.stop() })
	return instance
}

func (s *startupAgentRuntime) stop() error {
	s.once.Do(func() {
		s.cancel()
		select {
		case s.err = <-s.done:
			if errors.Is(s.err, context.Canceled) {
				s.err = nil
			}
		case <-time.After(30 * time.Second):
			s.err = errors.New("the Agent runtime did not shut down within 30s")
		}
	})
	return s.err
}

func waitForTaskStatus(ctx context.Context, c *caseRecorder, browser *acceptanceBrowser,
	taskID string, want generated.TaskStatus, timeout time.Duration) generated.Task {
	c.t.Helper()
	deadline := time.Now().Add(timeout)
	var task generated.Task
	for {
		status, raw, err := browser.do(ctx, http.MethodGet, "/api/v1/tasks/"+taskID, nil, "")
		if err == nil && status == http.StatusOK {
			var current generated.Task
			if json.Unmarshal(raw, &current) == nil {
				task = current
				if task.Status == want {
					return task
				}
			}
		}
		if time.Now().After(deadline) {
			c.Fail("task %s is %s, want %s within %s", taskID, task.Status, want, timeout)
		}
		select {
		case <-ctx.Done():
			c.Fail("task %s stayed %s while waiting for %s: %v", taskID, task.Status, want, ctx.Err())
			return task
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// submitRestartTask plans, approves and executes one systemd unit restart through
// the same MCP and REST surfaces a user uses. The resulting task waits for an Agent.
func submitRestartTask(ctx context.Context, t *testing.T, c *caseRecorder, browser *acceptanceBrowser,
	session *mcpProbe, nodeID generated.NodeID, unitResourceID string, mcpID int, suffix string) (string, string, string) {
	t.Helper()
	planCall := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, mcpID, "tools/call", map[string]any{
		"name": "fleetops_plan_action",
		"arguments": map[string]any{
			"operation":       "systemd.unit.restart",
			"node_id":         nodeID,
			"targets":         []string{unitResourceID},
			"idempotency_key": "agent-startup-plan-" + suffix,
		},
	}), mcpHeaders(mock.MCPRevision2026, "tools/call", "fleetops_plan_action"))
	c.Require(planCall.status == http.StatusOK, "MCP plan_action returned %d (body %s)",
		planCall.status, truncateForReport(string(planCall.payload), 300))
	planResult := mcpResultMap(c, decodeMCPEnvelope(c, planCall, "MCP plan_action"), "MCP plan_action")
	c.Require(planResult["isError"] != true, "MCP plan_action returned an error: %v", planResult)
	planView, _ := planResult["structuredContent"].(map[string]any)
	planID, _ := planView["plan_id"].(string)
	fingerprint, _ := planView["fingerprint"].(string)
	c.Require(planID != "" && fingerprint != "", "MCP plan_action returned no plan id/fingerprint: %v", planView)
	c.Require(planView["requires_approval"] == true, "MCP plan_action did not require approval: %v", planView)

	reason := "approved by the Agent startup acceptance case"
	approval := generated.ApprovalDecision{
		Decision:            "approve",
		StepUpMethod:        generated.StepUpMethodTOTP,
		Reason:              &reason,
		ExpectedFingerprint: &fingerprint,
	}
	status, raw, err := browser.do(ctx, http.MethodPost, "/api/v1/plans/"+planID+"/approval", approval, "")
	var refusal generated.Problem
	c.Require(err == nil && status == http.StatusForbidden && json.Unmarshal(raw, &refusal) == nil &&
		string(refusal.Code) == "step_up_required",
		"a recovery session accepted a TOTP claim: status=%d err=%v body=%s", status, err, problemText(raw))
	approval.StepUpMethod = generated.StepUpMethodRecoveryCode
	status, raw, err = browser.do(ctx, http.MethodPost, "/api/v1/plans/"+planID+"/approval", approval, "")
	c.Require(err == nil && status == http.StatusOK, "plan approval returned status=%d err=%v body=%s",
		status, err, problemText(raw))

	executeCall := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, mcpID+1, "tools/call", map[string]any{
		"name": "fleetops_execute_approved_action",
		"arguments": map[string]any{
			"plan_id":          planID,
			"plan_fingerprint": fingerprint,
			"idempotency_key":  "agent-startup-exec-" + suffix,
		},
	}), mcpHeaders(mock.MCPRevision2026, "tools/call", "fleetops_execute_approved_action"))
	c.Require(executeCall.status == http.StatusOK, "MCP execute_approved_action returned %d (body %s)",
		executeCall.status, truncateForReport(string(executeCall.payload), 300))
	executeResult := mcpResultMap(c, decodeMCPEnvelope(c, executeCall, "MCP execute_approved_action"), "MCP execute_approved_action")
	c.Require(executeResult["isError"] != true, "MCP execute_approved_action returned an error: %v", executeResult)
	taskView, _ := executeResult["structuredContent"].(map[string]any)
	taskID, _ := taskView["task_id"].(string)
	c.Require(taskID != "", "MCP execute_approved_action returned no task id: %v", taskView)
	return planID, fingerprint, taskID
}

// grantUnitWrite adds the explicit systemd.unit.write permission on the enrolled
// node through the versioned management route and checks the stored snapshot.
func grantUnitWrite(ctx context.Context, c *caseRecorder, browser *acceptanceBrowser,
	agentID, nodeID, idempotencyKey string) {
	c.t.Helper()
	path := "/api/v1/agents/" + agentID + "/grants"
	status, raw, err := browser.do(ctx, http.MethodGet, path, nil, "")
	c.Require(err == nil && status == http.StatusOK, "read stored Agent grants: status=%d err=%v", status, err)
	var before generated.AgentGrants
	c.NoError(json.Unmarshal(raw, &before), "decode enrollment grants")
	c.Require(string(before.AgentID) == agentID && before.PermissionsExplicit && before.Version > 0,
		"missing enrollment permission snapshot")
	for _, name := range before.Permissions {
		c.Require(!domain.IsHostWritePermission(domain.Permission(name)), "capability granted a host write")
	}
	unitWrite := string(domain.PermissionSystemdUnitWrite)
	change := generated.AgentGrantsPatch{
		ExpectedVersion: before.Version,
		Permissions:     append(slices.Clone(before.Permissions), unitWrite),
		Scopes:          []generated.ResourceScope{{ScopeType: generated.ScopeTypeNode, ScopeID: &nodeID}},
	}
	status, raw, err = browser.do(ctx, http.MethodPatch, path, change, idempotencyKey)
	c.Require(err == nil && status == http.StatusOK, "grant systemd.unit.write: status=%d err=%v body=%s",
		status, err, problemText(raw))
	var after generated.AgentGrants
	c.NoError(json.Unmarshal(raw, &after), "decode explicit unit grant")
	c.Require(after.Version > before.Version && after.PermissionsExplicit && after.ScopesExplicit &&
		slices.Contains(after.Permissions, unitWrite) && len(after.Scopes) == 1 &&
		after.Scopes[0].ScopeType == generated.ScopeTypeNode && after.Scopes[0].ScopeID != nil &&
		*after.Scopes[0].ScopeID == nodeID, "unit grant was not bound to the enrolled node")
}

// requireHelperRestart checks exactly one accepted/result pair for taskID with the
// enrolled bindings and no other operation record for that task.
func requireHelperRestart(c *caseRecorder, records []helper.AuditRecord, taskID, agentID, nodeID, fingerprint string) {
	c.t.Helper()
	var accepted, result []helper.AuditRecord
	for _, record := range records {
		if record.TaskID != taskID || (record.Phase != "accepted" && record.Phase != "result") {
			continue
		}
		if record.Phase == "accepted" {
			accepted = append(accepted, record)
		} else {
			result = append(result, record)
		}
	}
	c.Require(len(accepted) == 1 && len(result) == 1,
		"task %s helper records: accepted=%d result=%d, want one each", taskID, len(accepted), len(result))
	for _, record := range []helper.AuditRecord{accepted[0], result[0]} {
		c.Require(record.Outcome == protocol.StatusOK && record.RequestID != "" &&
			record.RequestID == accepted[0].RequestID && record.StepID != "" && record.StepID == accepted[0].StepID &&
			record.AgentID == agentID && record.NodeID == nodeID && record.PlanFingerprint == fingerprint &&
			record.PlanBindingDigest != "" && record.Operation == domain.OperationSystemdRestart &&
			record.ResourceID == resourceid.Unit(nodeID, "nginx.service") &&
			record.ConfirmationID != "" && record.ConfirmationBindingDigest != "" &&
			record.ConfirmationExpiresAt != "" && record.Attempt == 1 && record.SubOperation == 0 &&
			record.ConfirmationID == accepted[0].ConfirmationID &&
			record.ConfirmationBindingDigest == accepted[0].ConfirmationBindingDigest,
			"helper %s record mismatch: outcome=%s reason=%s operation=%s resource=%s confirmation=%s",
			record.Phase, record.Outcome, record.ReasonCode, record.Operation, record.ResourceID, record.ConfirmationID)
	}
}

// helperConfirmationID returns the single write confirmation recorded for one task.
func helperConfirmationID(c *caseRecorder, records []helper.AuditRecord, taskID string) string {
	c.t.Helper()
	for _, record := range records {
		if record.TaskID == taskID && record.Phase == "accepted" {
			c.Require(record.ConfirmationID != "", "helper accepted record for %s carries no confirmation id", taskID)
			return record.ConfirmationID
		}
	}
	c.Fail("no helper accepted record for task %s", taskID)
	return ""
}

// operationRecordIndex reports where the accepted record for taskID sits so the
// caller can prove a later restart did not rewrite an earlier task.
func operationRecordIndex(records []helper.AuditRecord, taskID string) int {
	for index, record := range records {
		if record.TaskID == taskID && record.Phase == "accepted" {
			return index
		}
	}
	return -1
}
