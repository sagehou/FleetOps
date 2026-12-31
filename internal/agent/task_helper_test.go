package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/privileged/helper"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// Use the real executor and Unix helper. Only the control-plane peer and the host
// are synthetic. The runtime wires the stored task transport from the enrolled key.
func TestSignedHelperCheckpoint(t *testing.T) {
	t.Parallel()
	t.Run("refused before execution", func(t *testing.T) { checkHelperCheckpoint(t, helperScenario{denyProgress: true}) })
	t.Run("lost result and restart", func(t *testing.T) { checkHelperCheckpoint(t, helperScenario{}) })
}

func TestSignedHelperAuditFailure(t *testing.T) {
	t.Parallel()
	checkHelperCheckpoint(t, helperScenario{rejectAcceptance: true})
}

type helperScenario struct {
	denyProgress     bool
	rejectAcceptance bool
}

// Reject the pre-dispatch record only. The helper must still journal the refusal.
type rejectAcceptanceSink struct{ helper.AuditSink }

func (s rejectAcceptanceSink) Record(ctx context.Context, record helper.AuditRecord) error {
	if record.Phase == "accepted" {
		return errors.New("simulated audit write failure")
	}
	return s.AuditSink.Record(ctx, record)
}

func checkHelperCheckpoint(t *testing.T, scenario helperScenario) {
	t.Helper()
	peer, options := newTaskPeer(t)
	task := helperRestartTask(t)
	peer.mu.Lock()
	peer.task = task
	peer.helperTask = true
	peer.denyProgress = scenario.denyProgress
	peer.expectFailure = scenario.rejectAcceptance
	peer.mu.Unlock()

	ctx := context.Background()
	caps := []generated.AgentCapabilityKind{generated.AgentCapabilityKindDockerLifecycle}
	revision := config.DefaultRevision(peer.now)
	revision.Revision = 1
	revision.EnabledCapabilities = caps
	initial, err := New(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	applyErr := initial.Config().Apply(ctx, revision, peer.now)
	if err := initial.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if applyErr != nil {
		t.Fatal(applyErr)
	}
	peer.requireNoRequests(t)

	path := filepath.Join(t.TempDir(), "helper.jsonl")
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "app-1", Name: "app-1", Status: "running"}}}
	options.Host = adapters.Host{Docker: docker}
	var calls []string
	poll := func(t *testing.T) error {
		t.Helper()
		journal, err := helper.OpenJournal(helper.JournalConfig{Path: path})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := journal.Close(); err != nil {
				t.Error(err)
			}
		})
		var sink helper.AuditSink = journal
		if scenario.rejectAcceptance {
			sink = rejectAcceptanceSink{journal}
		}
		host, socket := startBoundHelper(t, options.DataDir, peer.agentID, taskPeerNodeID, sink)
		options.PrivilegedHelper = &PrivilegedHelperOptions{
			SocketPath: socket,
			Mode:       PrivilegedHelperModeRequired,
			Timeout:    2 * time.Second,
		}
		runtime := openSignedTaskRuntime(t, options)
		status := runtime.PrivilegedHelperStatus()
		if !status.Connected || status.Fallback || !runtime.taskLoop.Enabled() {
			t.Fatalf("required helper not connected: %+v", status)
		}
		if runtime.Config().LastError() != nil || runtime.Config().Active().Revision != revision.Revision {
			t.Fatal("runtime did not reload the accepted policy")
		}
		err = runtime.taskLoop.RunOnce(ctx)
		calls = append(calls, host.Calls()...)
		return err
	}
	refused := scenario.denyProgress || scenario.rejectAcceptance
	if !t.Run("first poll", func(t *testing.T) {
		err := poll(t)
		if refused {
			if err != nil || len(calls) != 0 {
				t.Fatalf("refused poll: calls=%v err=%v", calls, err)
			}
		} else if !errors.Is(err, telemetry.ErrRetryable) || len(calls) != 1 {
			t.Fatalf("expected one host call and an unacknowledged result, got %v, %v", calls, err)
		}
	}) {
		return
	}
	if !refused {
		// Subtest cleanup closes both the runtime and helper before reopening
		// their state and redelivering the same lease.
		t.Run("restart", func(t *testing.T) {
			if err := poll(t); err != nil {
				t.Fatal(err)
			}
		})
	}

	peer.mu.Lock()
	defer peer.mu.Unlock()
	if !slices.Equal(peer.advertised, caps) || peer.progress != 1 || len(docker.LifecycleCalls) != 0 {
		t.Fatalf("capabilities=%v progress=%d local calls=%v", peer.advertised, peer.progress, docker.LifecycleCalls)
	}
	records := helperOperationRecords(t, path, task.Type)
	if scenario.denyProgress {
		if peer.claims != 1 || peer.results != 0 || len(records) != 0 {
			t.Fatal("refused checkpoint reached the helper or reported a result")
		}
		return
	}
	if scenario.rejectAcceptance {
		if peer.claims != 1 || peer.results != 1 || len(records) != 1 || records[0].Phase != "result" ||
			records[0].Outcome != protocol.StatusDenied || records[0].ReasonCode != protocol.ReasonAuditUnavailable ||
			records[0].TaskID != string(task.ID) {
			t.Fatal("missing audit failure refusal or signed failure result")
		}
		return
	}
	if peer.claims != 2 || peer.results != 2 || !slices.Equal(calls, []string{task.Type + ":app-1"}) {
		t.Fatalf("claims=%d results=%d host=%v", peer.claims, peer.results, calls)
	}
	if len(records) != 2 || records[0].Phase != "accepted" || records[1].Phase != "result" ||
		records[1].Outcome != protocol.StatusOK || records[0].AuditID == "" || records[0].AuditID != records[1].AuditID {
		t.Fatal("missing correlated helper acceptance and result")
	}
	for _, record := range records {
		if record.AgentID != peer.agentID || record.NodeID != taskPeerNodeID || record.TaskID != string(task.ID) ||
			record.StepID != task.Steps[0].StepID || record.PlanBindingDigest != *task.PlanBindingDigest ||
			record.RequestID == "" || record.RequestID != records[0].RequestID ||
			record.ResourceID != *task.Targets[1].ScopeID || record.PlanFingerprint != *task.PlanFingerprint {
			t.Fatal("helper audit does not match the signed claim")
		}
	}
}

func helperOperationRecords(t *testing.T, path, operation string) []helper.AuditRecord {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	var records []helper.AuditRecord
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var record helper.AuditRecord
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		if record.Operation == operation {
			records = append(records, record)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return records
}

func helperRestartTask(t *testing.T) generated.Task {
	t.Helper()
	node := taskPeerNodeID
	resource := resourceid.Container(node, "app-1")
	hash, err := protocol.ParametersHash(resource)
	if err != nil {
		t.Fatal(err)
	}
	targets := []domain.ResourceScope{
		{Type: contract.ScopeTypeNode, ID: node},
		{Type: contract.ScopeTypeResource, ID: resource},
	}
	impact := domain.ImpactSnapshot{
		DirectlyChanged:      []domain.ImpactedResource{},
		IndirectlyAffected:   []domain.ImpactedResource{},
		BlockedRelationships: []domain.ResourceRelationship{},
	}
	assessment, err := domain.AssessRisk([]string{domain.OperationDockerRestart}, targets, impact)
	if err != nil {
		t.Fatal(err)
	}
	plan := &domain.Plan{
		TaskType:         domain.OperationDockerRestart,
		Risk:             assessment.Risk,
		RequiresApproval: assessment.RequiresApproval,
		DryRunOnly:       false,
		Targets:          targets,
		Steps: []domain.PlanStep{{
			StepID:         "target-1",
			Operation:      domain.OperationDockerRestart,
			FailurePolicy:  contract.TaskStepFailurePolicyStopDependents,
			ParametersHash: hash,
			ParameterNames: []string{domain.OperationParameterResourceID},
			Reversible:     true,
		}},
		Impact: impact,
	}
	fingerprint, err := domain.PlanFingerprint(plan)
	if err != nil {
		t.Fatal(err)
	}
	bindingDigest, err := domain.PlanBindingDigest(plan)
	if err != nil {
		t.Fatal(err)
	}
	impactDigest := domain.ImpactSnapshotDigest(plan.Impact)
	task := claimedTask()
	task.Type = plan.TaskType
	task.Risk = generated.RiskLevel(plan.Risk)
	task.PlanFingerprint = &fingerprint
	task.PlanBindingDigest = &bindingDigest
	task.ImpactDigest = &impactDigest
	task.Targets = []generated.ResourceScope{
		{ScopeType: generated.ScopeTypeNode, ScopeID: &node},
		{ScopeType: generated.ScopeTypeResource, ScopeID: &resource},
	}
	task.Steps = []generated.TaskStep{{
		StepID:         plan.Steps[0].StepID,
		Operation:      plan.Steps[0].Operation,
		FailurePolicy:  generated.TaskStepFailurePolicyStopDependents,
		ParametersHash: &hash,
		Status:         generated.StepStatusPending,
	}}
	return task
}
