package agent

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/privileged/helper"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// Use the real executor and Unix helper. Only the control-plane peer and the host
// are synthetic. The stored task transport is injected by the test.
func TestSignedHelperCheckpoint(t *testing.T) {
	t.Parallel()
	t.Run("refused before execution", func(t *testing.T) { checkHelperCheckpoint(t, true) })
	t.Run("lost result and restart", func(t *testing.T) { checkHelperCheckpoint(t, false) })
}

func checkHelperCheckpoint(t *testing.T, denied bool) {
	t.Helper()
	peer, options := newTaskPeer(t)
	task := helperRestartTask(t)
	peer.mu.Lock()
	peer.task = task
	peer.helperTask = true
	peer.denyProgress = denied
	peer.mu.Unlock()

	audit := &helper.MemoryAudit{}
	host, socket := startBoundHelper(t, options.DataDir, peer.agentID, taskPeerNodeID, audit)
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "app-1", Name: "app-1", Status: "running"}}}
	options.Host = adapters.Host{Docker: docker}
	options.PrivilegedHelper = &PrivilegedHelperOptions{
		SocketPath: socket,
		Mode:       PrivilegedHelperModeRequired,
		Timeout:    2 * time.Second,
	}
	caps := []generated.AgentCapabilityKind{generated.AgentCapabilityKindDockerLifecycle}
	poll := func() error {
		ctx := context.Background()
		resolved := storedTaskOptions(t, options)
		db, err := state.Open(ctx, options.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		loop, status, err := buildTaskLoop(ctx, resolved, db, config.Revision{EnabledCapabilities: caps}, nil)
		if err != nil || !status.Connected || status.Fallback || !loop.Enabled() {
			t.Fatalf("required helper not connected: %+v, %v", status, err)
		}
		return loop.RunOnce(ctx)
	}
	err := poll()
	if denied {
		if err != nil {
			t.Fatal(err)
		}
	} else {
		if !errors.Is(err, telemetry.ErrRetryable) || len(host.Calls()) != 1 {
			t.Fatalf("expected one host call and an unacknowledged result, got %v, %v", host.Calls(), err)
		}
		// Reopen the durable ledger and redeliver the same lease. The peer
		// requires an unknown result for the original attempt.
		if err := poll(); err != nil {
			t.Fatal(err)
		}
	}

	peer.mu.Lock()
	defer peer.mu.Unlock()
	if !slices.Equal(peer.advertised, caps) || peer.progress != 1 || len(docker.LifecycleCalls) != 0 {
		t.Fatalf("capabilities=%v progress=%d local calls=%v", peer.advertised, peer.progress, docker.LifecycleCalls)
	}
	var records []helper.AuditRecord
	for _, record := range audit.Records() {
		if record.Operation == task.Type {
			records = append(records, record)
		}
	}
	if denied {
		if peer.claims != 1 || peer.results != 0 || len(host.Calls()) != 0 || len(records) != 0 {
			t.Fatal("refused checkpoint reached the helper or reported a result")
		}
		return
	}
	if peer.claims != 2 || peer.results != 2 || !slices.Equal(host.Calls(), []string{task.Type + ":app-1"}) {
		t.Fatalf("claims=%d results=%d host=%v", peer.claims, peer.results, host.Calls())
	}
	if len(records) != 2 || records[0].Phase != "accepted" || records[1].Phase != "result" ||
		records[1].Outcome != protocol.StatusOK || records[0].AuditID == "" || records[0].AuditID != records[1].AuditID {
		t.Fatal("missing correlated helper acceptance and result")
	}
	for _, record := range records {
		if record.AgentID != peer.agentID || record.NodeID != taskPeerNodeID || record.TaskID != string(task.ID) ||
			record.StepID != task.Steps[0].StepID || record.PlanBindingDigest != *task.PlanBindingDigest {
			t.Fatal("helper audit does not match the signed claim")
		}
	}
}

func helperRestartTask(t *testing.T) generated.Task {
	t.Helper()
	node := taskPeerNodeID
	resource := resourceid.Container(node, "app-1")
	hash, err := protocol.ParametersHash(resource)
	if err != nil {
		t.Fatal(err)
	}
	plan := protocol.Plan{
		TaskType: domain.OperationDockerRestart,
		Risk:     "medium",
		Targets:  []protocol.PlanScope{{Type: "node", ID: node}, {Type: "resource", ID: resource}},
		Steps: []protocol.PlanStep{{
			StepID:         "target-1",
			Operation:      domain.OperationDockerRestart,
			FailurePolicy:  "stop_dependents",
			ParametersHash: hash,
		}},
		ImpactDigest: domain.ImpactSnapshotDigest(domain.ImpactSnapshot{}),
	}
	digest, err := plan.BindingDigest()
	if err != nil {
		t.Fatal(err)
	}
	task := claimedTask()
	task.Type = plan.TaskType
	task.Risk = generated.RiskLevelMedium
	task.PlanFingerprint = &digest
	task.PlanBindingDigest = &digest
	task.ImpactDigest = &plan.ImpactDigest
	task.Targets = []generated.ResourceScope{
		{ScopeType: generated.ScopeTypeNode, ScopeID: &node},
		{ScopeType: generated.ScopeTypeResource, ScopeID: &resource},
	}
	task.Steps = []generated.TaskStep{{
		StepID:         plan.Steps[0].StepID,
		Operation:      task.Type,
		FailurePolicy:  generated.TaskStepFailurePolicyStopDependents,
		ParametersHash: &hash,
		Status:         generated.StepStatusPending,
	}}
	return task
}
