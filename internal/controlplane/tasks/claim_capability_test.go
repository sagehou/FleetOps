package tasks_test

import (
	"context"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestClaimSkipsUnsupportedBacklog covers Issue #165: older same-node tasks the Agent lacks
// capability for must not hide valid work, spoofed actor capabilities change nothing, and an
// all-unsupported poll reports the capability refusal count without leasing any task.
func TestClaimSkipsUnsupportedBacklog(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	createdAt := h.seedClaimBacklog(t, testNodeID, "docker.restart")

	// The stored Agent holds only systemd_lifecycle; its self-declared Docker capability is ignored.
	spoofed := agentActor(testAgentID)
	spoofed.Capabilities = []domain.AgentCapabilityKind{contract.AgentCapabilityKindDockerLifecycle}
	refused, err := h.engine.ClaimTask(ctx, spoofed, app.ClaimInput{AgentID: testAgentID})
	if err != nil || refused.Task != nil || refused.Refusals[string(domain.ClaimRejectedCapability)] != tasks.MaxClaimCandidates {
		t.Fatalf("unsupported-only poll = task %+v refusals %v err %v, want no task and %d capability refusals",
			refused.Task, refused.Refusals, err, tasks.MaxClaimCandidates)
	}

	h.insertPlan(t, testPlanID, "approved", "")
	local := h.submit(t, testPlanID)
	claim, err := h.engine.ClaimTask(ctx, spoofed, app.ClaimInput{AgentID: testAgentID})
	if err != nil || claim.Task == nil || claim.Task.ID != local.ID || claim.Attempt != 1 ||
		claim.Task.Status() != contract.TaskStatusClaimed || claim.LeaseExpiry.IsZero() {
		t.Fatalf("claim = %+v err %v, want local task %s on attempt 1 with a lease", claim, err, local.ID)
	}
	retry, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{AgentID: testAgentID})
	if err != nil || retry.Task == nil || retry.Task.ID != local.ID || retry.Attempt != claim.Attempt ||
		!retry.LeaseExpiry.Equal(claim.LeaseExpiry) {
		t.Fatalf("retry = %+v err %v, want task %s on attempt %d with lease %s", retry, err, local.ID, claim.Attempt, claim.LeaseExpiry)
	}
	attempts, err := h.store.Tasks().ListTaskAttempts(ctx, local.ID)
	if err != nil || len(attempts) != 1 || attempts[0].Attempt != 1 || attempts[0].AgentID != testAgentID {
		t.Fatalf("attempts = %+v err %v, want one attempt held by the local Agent", attempts, err)
	}

	// The unsupported tasks stay approved, unleased and unmodified.
	for id, created := range createdAt {
		old, err := h.store.Tasks().GetTask(ctx, id)
		if err != nil {
			t.Fatalf("read unsupported task %s: %v", id, err)
		}
		if old.Status() != contract.TaskStatusApproved || old.ClaimedByAgentID != nil || old.LeaseExpiresAt != nil ||
			!old.CreatedAt.Equal(created) || !old.UpdatedAt.Equal(created) {
			t.Fatalf("claim changed unsupported task %s", id)
		}
	}
}
