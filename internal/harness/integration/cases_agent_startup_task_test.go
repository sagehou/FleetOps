package integration

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/harness/topology"
	"github.com/sagehou/FleetOps/internal/privileged/helper"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// TestAgentStartupSignedTask is the Issue #169 acceptance: the production Agent
// runtime started from the stored enrollment identity claims, runs and reports one
// approved systemd restart through the restricted helper. A capability-only Agent
// is refused with no lease and no host call, and a restarted Agent executes new
// work once without repeating the finished task.
func TestAgentStartupSignedTask(t *testing.T) {
	c := newCase(t, "agent-startup-signed-task", "e2e", "#169", "",
		"stored enrollment transport -> signed claim/progress/result through a restricted helper -> capability-only refusal with zero side effects -> restart executes new work once and never repeats finished work")

	binaries := binariesDir()
	if binaries == "" {
		c.Skip("the Agent startup case needs FLEETOPS_HARNESS_BINARIES; run make integration")
	}
	ctx, cancel := timeoutContext(t, 6*time.Minute)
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
	node := createMCPNode(ctx, c, browser, "agent-startup-owned", "agent-startup-node")
	// A global policy is required: without one the Control Plane has no config
	// revision to publish, and the Agent would claim with its empty default set.
	status, raw, err := browser.do(ctx, http.MethodPost, "/api/v1/collection-policies", generated.CollectionPolicyCreate{
		Name:       "agent-startup-global",
		Scope:      generated.CollectionPolicyScopeGlobal,
		Categories: []generated.MetricCategory{generated.MetricCategoryBasic},
		Sampling: generated.SamplingPolicy{
			NormalSeconds: 10, AnomalySeconds: 5, SevereAnomalySeconds: 5,
		},
		Upload: generated.UploadPolicy{
			NormalSeconds: 60, AnomalySeconds: 60, SevereAnomalyInitialSeconds: 60,
		},
	}, "agent-startup-policy-create")
	c.Require(err == nil && status == http.StatusCreated, "create the global collection policy: status=%d err=%v body=%s",
		status, err, problemText(raw))
	agentID, agentKey := enrollMCPAgent(ctx, t, c, topo, browser, node.ID, binaries, controlPlaneURL)
	c.Step("created one global collection policy and enrolled the real Agent %s on node %s", agentID, node.ID)

	// Capabilities without a host write grant: the lifecycle capability alone must
	// never let the Agent claim the approved restart.
	grant := generated.AgentCapabilityGrant{Capabilities: []generated.AgentCapabilityGrantItem{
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
	}}
	status, raw, err = browser.do(ctx, http.MethodPost, "/api/v1/agents/"+agentID+"/capabilities", grant, "")
	c.Require(err == nil && status == http.StatusOK, "granting systemd_lifecycle returned status=%d err=%v body=%s",
		status, err, problemText(raw))

	unitResourceID := resourceid.Unit(domain.NodeID(node.ID), "nginx.service")
	inventory := generated.InventoryReport{
		BatchID:         generated.BatchID(uuid.NewString()),
		NodeID:          node.ID,
		AgentIdentityID: generated.AgentIdentityID(agentID),
		CollectedAt:     time.Now().UTC(),
		Resources: []generated.Resource{{
			ID:          generated.ResourceID(unitResourceID),
			Kind:        generated.ResourceKindSystemdUnit,
			NodeID:      &node.ID,
			DisplayName: "nginx.service",
			Visibility:  generated.ResourceVisibilityActive,
		}},
	}
	status, raw = signedAgentREST(ctx, t, controlPlaneURL, agentID, agentKey, "/api/v1/agent/inventory", inventory)
	c.Require(status == http.StatusOK, "signed inventory returned %d (body %s)", status, problemText(raw))
	heartbeat := generated.HeartbeatRequest{
		AgentID:        generated.AgentIdentityID(agentID),
		SentAt:         time.Now().UTC(),
		AgentVersion:   "agent-startup-harness",
		ConfigRevision: 0,
	}
	status, raw = signedAgentREST(ctx, t, controlPlaneURL, agentID, agentKey, "/api/v1/agent/heartbeat", heartbeat)
	c.Require(status == http.StatusOK, "signed heartbeat returned %d (body %s)", status, problemText(raw))

	session := newSessionMCPProbe(browser, controlPlaneURL)
	firstPlanID, firstFingerprint, firstTaskID := submitRestartTask(ctx, t, c, browser, session, node.ID, unitResourceID, 50, "capability-only")
	unit, helperSocket, observer := startAgentStartupHelper(ctx, t, c, agentID, string(node.ID), agentKey)
	c.Step("approved task %s exists; the restricted helper listens on a private socket with the enrolled key pinned", firstTaskID)

	// --- production startup with capability but no write grant: zero side effects ---
	first := startStoredAgentRuntime(ctx, t, c, topo, controlPlaneURL, helperSocket, observer)
	agentProbe, err := newSQLiteProbe(filepath.Join(topo.AgentDataDir(), "agent-state.db"))
	c.NoError(err, "open the Agent database for the accepted configuration")
	defer func() { _ = agentProbe.close() }()
	_, err = waitForCount(ctx, agentProbe,
		`SELECT COUNT(*) FROM agent_config_revision
		 WHERE singleton = 1 AND revision >= 1 AND enabled_capabilities LIKE '%systemd_lifecycle%'`,
		30*time.Second)
	c.Require(err == nil, "the Agent did not accept a configuration carrying systemd_lifecycle: %v", err)
	probe, err := newSQLiteProbe(filepath.Join(topo.ControlPlaneDataDir(), "fleetops.db"))
	c.NoError(err, "open the Control Plane database for the denial observation")
	defer func() { _ = probe.close() }()
	_, err = waitForCount(ctx, probe, `SELECT COUNT(*) FROM audit_events
		WHERE action = ? AND outcome = 'denied' AND actor_kind = 'agent' AND actor_id = ?
		  AND json_extract(detail, '$.reason') = 'agent_403'`,
		60*time.Second, domain.AuditActionAuthorizationDenied, agentID)
	c.Require(err == nil, "the capability-only claim was not audited as denied: %v", err)

	status, raw, err = browser.do(ctx, http.MethodGet, "/api/v1/tasks/"+firstTaskID, nil, "")
	var pending generated.Task
	c.Require(err == nil && status == http.StatusOK && json.Unmarshal(raw, &pending) == nil &&
		pending.Status == generated.TaskStatusApproved && pending.ClaimedByAgentID == nil &&
		pending.LeaseExpiresAt == nil,
		"the capability-only claim leased or changed the task: status=%d body=%s", status, problemText(raw))
	unit.requireIdle(c, 1)
	c.Step("production Agent startup polled with the signed stored transport; the capability-only claim was denied with an audited refusal, no lease and only the helper handshake")

	// --- explicit grant: one signed claim, running checkpoint, helper call, result ---
	grantUnitWrite(ctx, c, browser, agentID, string(node.ID), "agent-startup-unit-write")
	firstTask := waitForTaskStatus(ctx, c, browser, firstTaskID, generated.TaskStatusSucceeded, 90*time.Second)
	c.Require(len(firstTask.Steps) == 1 && firstTask.Steps[0].Status == generated.StepStatusSucceeded &&
		firstTask.Steps[0].ResultSummary["observed_state"] == "active",
		"the executed task steps are %+v, want one succeeded step observing active", firstTask.Steps)
	requireHelperRestart(c, unit.records(), firstTaskID, agentID, string(node.ID), firstFingerprint)
	confirmationID := helperConfirmationID(c, unit.records(), firstTaskID)
	_, err = waitForCount(ctx, probe, `SELECT COUNT(*) FROM task_step_confirmations
		WHERE task_id = ? AND attempt = 1 AND step_id = ? AND confirmation_id = ?
		  AND agent_id = ? AND operation = ? AND plan_fingerprint = ? AND sub_operation = 0`,
		15*time.Second, firstTaskID, firstTask.Steps[0].StepID, confirmationID, agentID,
		domain.OperationSystemdRestart, firstFingerprint)
	c.Require(err == nil, "the Control Plane did not persist the matching write confirmation: %v", err)
	_, err = waitForCount(ctx, probe, `SELECT COUNT(*) FROM audit_events
		WHERE action = ? AND outcome = 'success' AND task_id = ? AND actor_id = ?
		  AND json_extract(detail, '$.confirmation_id') = ?
		  AND json_extract(detail, '$.attempt') = 1
		  AND json_extract(detail, '$.step_id') = ?
		  AND json_extract(detail, '$.binding_digest') = ?
		  AND json_extract(detail, '$.resource_ids') IS NOT NULL`,
		15*time.Second, domain.AuditActionTaskWriteConfirmed, firstTaskID, agentID, confirmationID,
		firstTask.Steps[0].StepID, helperConfirmationBindingDigest(unit.records(), firstTaskID))
	c.Require(err == nil, "the task.write_confirmed audit is missing or not correlated: %v", err)
	_, err = waitForCount(ctx, agentProbe, `SELECT COUNT(*) FROM agent_task_write
		WHERE task_id = ? AND attempt = 1 AND step_id = ? AND state = 'confirmed'
		  AND confirmation_id = ? AND confirmation_audit_id IS NOT NULL`,
		15*time.Second, firstTaskID, firstTask.Steps[0].StepID, confirmationID)
	c.Require(err == nil, "the Agent did not persist the confirmed write record: %v", err)
	c.Require(unit.restartCount() == 1, "helper restarts=%d, want 1", unit.restartCount())
	requireTaskTransitions(ctx, c, topo, agentID, firstPlanID, firstTaskID)
	c.Step("explicit systemd.unit.write let the running Agent claim, checkpoint, restart nginx.service once through the helper and report a matching result")

	if err := first.stop(); err != nil {
		c.Fail("stop the Agent runtime after the first task: %v", err)
	}

	// --- restart: new work runs once, finished work is never repeated ---
	secondPlanID, secondFingerprint, secondTaskID := submitRestartTask(ctx, t, c, browser, session, node.ID, unitResourceID, 52, "after-restart")
	second := startStoredAgentRuntime(ctx, t, c, topo, controlPlaneURL, helperSocket, observer)
	secondTask := waitForTaskStatus(ctx, c, browser, secondTaskID, generated.TaskStatusSucceeded, 90*time.Second)
	c.Require(len(secondTask.Steps) == 1 && secondTask.Steps[0].Status == generated.StepStatusSucceeded &&
		secondTask.Steps[0].ResultSummary["observed_state"] == "active",
		"the restarted task steps are %+v, want one succeeded step observing active", secondTask.Steps)
	records := unit.records()
	requireHelperRestart(c, records, firstTaskID, agentID, string(node.ID), firstFingerprint)
	requireHelperRestart(c, records, secondTaskID, agentID, string(node.ID), secondFingerprint)
	c.Require(operationRecordIndex(records, firstTaskID) < operationRecordIndex(records, secondTaskID),
		"the restarted Agent repeated the finished task before the new one")
	c.Require(unit.restartCount() == 2, "helper restarts=%d, want one per task", unit.restartCount())
	requireTaskTransitions(ctx, c, topo, agentID, secondPlanID, secondTaskID)

	status, raw, err = browser.do(ctx, http.MethodGet, "/api/v1/tasks/"+firstTaskID, nil, "")
	var finished generated.Task
	c.Require(err == nil && status == http.StatusOK && json.Unmarshal(raw, &finished) == nil &&
		finished.Status == generated.TaskStatusSucceeded && len(finished.Steps) == 1,
		"the finished task changed after restart: status=%d body=%s", status, problemText(raw))
	if err := second.stop(); err != nil {
		c.Fail("stop the restarted Agent runtime: %v", err)
	}
	c.Step("restart built the signed transport again, executed the new approved task once and left the finished task and its helper records unchanged")
	c.Pass()
}

// helperConfirmationBindingDigest returns the binding digest recorded for one task's permit.
func helperConfirmationBindingDigest(records []helper.AuditRecord, taskID string) string {
	for _, record := range records {
		if record.TaskID == taskID && record.Phase == "accepted" {
			return record.ConfirmationBindingDigest
		}
	}
	return ""
}
