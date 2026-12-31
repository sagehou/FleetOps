package tasks_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// TestClaimReachesWorkBehindOtherNodes is the service-level regression for Issue #163: an Agent
// must reach its own valid task even when more than the candidate limit of older tasks belong to
// other nodes. The old scan cut the oldest 32 rows before the service could see the Agent's node,
// so the local task was never offered while those other-node rows filled every poll.
func TestClaimReachesWorkBehindOtherNodes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)

	createdAt := h.seedClaimBacklog(t, testOtherNodeID, domain.OperationSystemdRestart)

	// The Agent's own task is submitted last, through the real submission path.
	h.insertPlan(t, testPlanID, "approved", "")
	local := h.submit(t, testPlanID)
	for id, created := range createdAt {
		if !local.CreatedAt.After(created) {
			t.Fatalf("local task %s created at %s is not after old task %s at %s",
				local.ID, local.CreatedAt, id, created)
		}
	}

	// Unauthorized callers are refused before any candidate can be leased.
	if _, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{AgentID: testOtherAgent, SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle}}); !isPermissionDenied(err) {
		t.Fatalf("an Agent claiming for another identity = %v, want permission denied", err)
	}
	if _, err := h.engine.ClaimTask(ctx, operator(), systemdClaim()); !isPermissionDenied(err) {
		t.Fatalf("a human claiming Agent work = %v, want permission denied", err)
	}
	narrowed := agentActor(testAgentID)
	narrowed.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}}
	if _, err := h.engine.ClaimTask(ctx, narrowed, systemdClaim()); !isPermissionDenied(err) {
		t.Fatalf("an Agent whose grant excludes its node = %v, want permission denied", err)
	}

	// The first legitimate poll reaches the local task behind the older other-node backlog.
	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if claim.Task == nil {
		t.Fatalf("first claim returned no task behind %d older other-node tasks; refusals = %v",
			len(createdAt), claim.Refusals)
	}
	if claim.Task.ID != local.ID {
		t.Fatalf("first claim got task %s, want the local task %s", claim.Task.ID, local.ID)
	}
	if claim.Attempt != 1 {
		t.Fatalf("attempt = %d, want 1", claim.Attempt)
	}
	if claim.Task.Status() != contract.TaskStatusClaimed {
		t.Fatalf("status = %q, want claimed", claim.Task.Status())
	}
	if claim.LeaseExpiry.IsZero() {
		t.Fatalf("a claim must carry its lease expiry")
	}

	// An authorized retry returns the same task on the same attempt and lease.
	retry, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim())
	if err != nil {
		t.Fatalf("retry claim: %v", err)
	}
	if retry.Task == nil || retry.Task.ID != local.ID {
		t.Fatalf("retry = %+v, want task %s", retry.Task, local.ID)
	}
	if retry.Attempt != claim.Attempt {
		t.Fatalf("retry attempt = %d, want %d", retry.Attempt, claim.Attempt)
	}
	if !retry.LeaseExpiry.Equal(claim.LeaseExpiry) {
		t.Fatalf("retry lease = %s, want %s", retry.LeaseExpiry, claim.LeaseExpiry)
	}
	attempts, err := h.store.Tasks().ListTaskAttempts(ctx, local.ID)
	if err != nil {
		t.Fatalf("list attempts: %v", err)
	}
	if len(attempts) != 1 || attempts[0].Attempt != 1 || attempts[0].AgentID != testAgentID {
		t.Fatalf("attempts = %+v, want the single attempt 1 held by the local Agent", attempts)
	}

	for id, created := range createdAt {
		old, err := h.store.Tasks().GetTask(ctx, id)
		if err != nil {
			t.Fatalf("read old task %s: %v", id, err)
		}
		if old.Status() != contract.TaskStatusApproved || old.ClaimedByAgentID != nil || old.LeaseExpiresAt != nil ||
			!old.CreatedAt.Equal(created) || !old.UpdatedAt.Equal(created) {
			t.Fatalf("claim changed other-node task %s", id)
		}
	}
}

// seedClaimBacklog creates more than one poll's worth of work before the local submission.
func (h *harness) seedClaimBacklog(t *testing.T, nodeID, operation string) map[domain.TaskID]domain.Timestamp {
	t.Helper()
	ctx := context.Background()
	ensureTestOperationPermission(t, h, operation)
	const backlog = 33
	// The old backlog is written through the real repository in one transaction so the fixture
	// does not pay for thirty-three service submissions and audit chains.
	createdAt := make(map[domain.TaskID]domain.Timestamp, backlog)
	principal := domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID}
	err := h.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		for index := 0; index < backlog; index++ {
			created := testNow.Add(-time.Duration(backlog-index) * time.Minute)
			id := fmt.Sprintf("16300000-0000-4000-8000-%012d", index)
			task, buildErr := domain.NewTask(id, operation, contract.RiskLevelHigh, principal, created)
			if buildErr != nil {
				return buildErr
			}
			task.PlanFingerprint = testFingerprint
			task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: nodeID}}
			deadline := testNow.Add(2 * time.Hour)
			task.ExpiresAt = &deadline
			step, stepErr := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, operation)
			if stepErr != nil {
				return stepErr
			}
			step.FailurePolicy = contract.TaskStepFailurePolicyStopDependents
			step.ParametersHash = "sha256:params"
			task.Steps = []domain.TaskStep{*step}
			if triggerErr := task.ApplyTrigger("approval_not_required", created); triggerErr != nil {
				return triggerErr
			}
			if createErr := repos.Tasks().CreateTask(ctx, *task); createErr != nil {
				return fmt.Errorf("seed old task %s: %w", id, createErr)
			}
			createdAt[id] = created
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed backlog: %v", err)
	}
	return createdAt
}
