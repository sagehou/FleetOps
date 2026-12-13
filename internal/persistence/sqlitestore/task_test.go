package sqlitestore_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Task Engine storage fixtures.
//
// The identifiers are fixed so a failure message names the row a reader can find, and the plan row
// is inserted through SQL because #25/#42 own plan creation. The task rows go through the real
// repository, which is what the tests are about.

const (
	taskTestUserID      = "1a1a1a1a-1111-4111-8111-111111111111"
	taskTestNodeID      = "2b2b2b2b-2222-4222-8222-222222222222"
	taskTestAgentID     = "3c3c3c3c-3333-4333-8333-333333333333"
	taskTestPlanID      = "4d4d4d4d-4444-4444-8444-444444444444"
	taskTestTaskID      = "5e5e5e5e-5555-4555-8555-555555555555"
	taskTestOtherID     = "6f6f6f6f-6666-4666-8666-666666666666"
	taskTestNodeGroup   = "7a7a7a7a-7777-4777-8777-777777777777"
	taskTestFingerprint = "sha256:task-engine-fingerprint"
)

// taskTestNow is the fixed epoch the task fixtures use.
var taskTestNow = time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)

// seedTaskGraph creates the account, node, group and Agent identity the task rows reference.
func seedTaskGraph(t *testing.T, store interface {
	Users() persistence.UserRepository
	NodeGroups() persistence.NodeGroupRepository
	Nodes() persistence.NodeRepository
	Agents() persistence.AgentRepository
}) {
	t.Helper()
	ctx := context.Background()
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: taskTestUserID, Username: "task-owner", DisplayName: "Task Owner",
		Status: persistence.UserStatusActive, CreatedAt: taskTestNow, UpdatedAt: taskTestNow,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	group, err := domain.NewNodeGroup(taskTestNodeGroup, "task-group", taskTestNow)
	if err != nil {
		t.Fatalf("build group: %v", err)
	}
	if err := store.NodeGroups().CreateNodeGroup(ctx, *group); err != nil {
		t.Fatalf("create group: %v", err)
	}
	node, err := domain.NewNode(taskTestNodeID, "task-node", taskTestNow)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	node.NodeGroupID = stringPointer(taskTestNodeGroup)
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity(taskTestAgentID, taskTestNodeID, "fingerprint-task-agent",
		contract.AgentKeyAlgorithmMLDsaX65, taskTestNow)
	if err != nil {
		t.Fatalf("build agent: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", taskTestNow); err != nil {
		t.Fatalf("activate agent: %v", err)
	}
	identity.Capabilities = []domain.AgentCapability{{Kind: contract.AgentCapabilityKindSystemdLifecycle}}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, taskTestUserID); err != nil {
		t.Fatalf("create agent: %v", err)
	}
}

// stringPointer returns a pointer to a literal identifier.
func stringPointer(value string) *string { return &value }

// insertTaskPlan writes one plan row with one step and the requested lifecycle state.
//
// Plan creation belongs to #25/#42, so the row is written directly through SQL. That is honest
// about what this Issue owns: the Task Engine reads a plan and binds it, it does not decide one.
func insertTaskPlan(t *testing.T, ctx context.Context, store *sqlitestore.Store, status string) {
	t.Helper()
	steps := `[{"step_id":"restart","operation":"systemd.restart","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	targets := `[{"scope_type":"node","scope_id":"` + taskTestNodeID + `"}]`
	instant := taskTestNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	expires := taskTestNow.Add(2 * time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	if _, err := store.Database().Writer().ExecContext(ctx, `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 created_by_kind, created_by_id, created_at, expires_at)
		VALUES (?, 'systemd.restart', 'high', ?, ?, ?, ?, '{}', 1, 'user', ?, ?, ?)`,
		taskTestPlanID, status, taskTestFingerprint, targets, steps, taskTestUserID,
		instant, expires); err != nil {
		t.Fatalf("insert plan: %v", err)
	}
}

// sqlitestoreConfig is the shared test configuration for a temporary database.
func sqlitestoreConfig(directory string) sqlitestore.Config {
	return sqlitestore.Config{
		Path:             directory + "/data/controlplane.sqlite",
		BackupDirectory:  directory + "/backups",
		RestoreWorkspace: directory + "/restore",
	}
}

// openConfiguredStore opens a store with an explicit configuration.
//
// It does not register cleanup, because the restart test has to close and reopen the same file.
func openConfiguredStore(ctx context.Context, config sqlitestore.Config) (*sqlitestore.Store, error) {
	return sqlitestore.New(ctx, config)
}

// newTaskFixture builds the canonical approved task.
func newTaskFixture(t *testing.T, id string, status domain.TaskStatus, expiresAt *domain.Timestamp) domain.Task {
	t.Helper()
	task, err := domain.NewTask(id, "systemd.restart", contract.RiskLevelHigh,
		domain.Principal{Kind: contract.PrincipalKindUser, ID: taskTestUserID}, taskTestNow)
	if err != nil {
		t.Fatalf("build task: %v", err)
	}
	planID := domain.PlanID(taskTestPlanID)
	task.PlanID = &planID
	task.PlanFingerprint = taskTestFingerprint
	task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: taskTestNodeID}}
	task.ExpiresAt = expiresAt
	step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, "systemd.restart")
	if err != nil {
		t.Fatalf("build step: %v", err)
	}
	step.FailurePolicy = contract.TaskStepFailurePolicyStopDependents
	task.Steps = []domain.TaskStep{*step}
	if status != task.Status() {
		if err := task.ApplyTrigger(triggerToReach(status), taskTestNow); err != nil {
			t.Fatalf("drive task to %s: %v", status, err)
		}
	}
	return *task
}

// triggerToReach returns the trigger sequence head that reaches one status from `queued`.
func triggerToReach(status domain.TaskStatus) string {
	switch status {
	case contract.TaskStatusApproved:
		return "approval_not_required"
	default:
		return ""
	}
}

// TestTaskCreationIsPersistedBeforeAcknowledgment covers the "persist accepted work before
// acknowledging it" rule: the task row, its steps and its plan binding are committed together.
func TestTaskCreationIsPersistedBeforeAcknowledgment(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertTaskPlan(t, ctx, store, "approved")

	task := newTaskFixture(t, taskTestTaskID, contract.TaskStatusApproved, nil)
	if err := store.Tasks().CreateTask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	stored, err := store.Tasks().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Status() != contract.TaskStatusApproved {
		t.Fatalf("status = %q, want approved", stored.Status())
	}
	if stored.PlanFingerprint != taskTestFingerprint {
		t.Fatalf("fingerprint = %q", stored.PlanFingerprint)
	}
	if len(stored.Steps) != 1 || stored.Steps[0].StepID != "restart" {
		t.Fatalf("steps = %+v, want the one planned step", stored.Steps)
	}
	if stored.Steps[0].Status() != contract.TaskStepLifecycleInitial {
		t.Fatalf("step status = %q, want pending", stored.Steps[0].Status())
	}
	// The plan binding is part of the same commit, so "one plan, one execution" holds from the
	// first instant the task exists.
	plan, err := store.Tasks().GetStoredPlan(ctx, taskTestPlanID)
	if err != nil {
		t.Fatalf("get plan: %v", err)
	}
	if plan.TaskID == nil || *plan.TaskID != taskTestTaskID {
		t.Fatalf("plan binding = %v, want the created task", plan.TaskID)
	}
	// A second task on the same plan is refused by the schema, not by a service check.
	duplicate := newTaskFixture(t, taskTestOtherID, contract.TaskStatusApproved, nil)
	if err := store.Tasks().CreateTask(ctx, duplicate); !errors.Is(err, persistence.ErrConflict) {
		t.Fatalf("second task on one plan must conflict, got %v", err)
	}
}

// TestTaskClaimIsCompareAndSet is the concurrency acceptance case: many claimers race for one task
// and exactly one wins, with one attempt row written.
func TestTaskClaimIsCompareAndSet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertTaskPlan(t, ctx, store, "approved")
	task := newTaskFixture(t, taskTestTaskID, contract.TaskStatusApproved, nil)
	if err := store.Tasks().CreateTask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}

	const claimers = 8
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		winners int
		granted []persistence.TaskClaimGrant
	)
	start := make(chan struct{})
	for index := 0; index < claimers; index++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			grant, err := store.Tasks().GrantClaim(ctx, persistence.TaskClaimRequest{
				AgentID:        taskTestAgentID,
				Now:            taskTestNow,
				LeaseExpiresAt: taskTestNow.Add(time.Minute),
			}, task.ID)
			if err != nil {
				if !errors.Is(err, persistence.ErrConflict) && !errors.Is(err, persistence.ErrBusy) {
					t.Errorf("unexpected claim error: %v", err)
				}
				return
			}
			mu.Lock()
			winners++
			granted = append(granted, grant)
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()

	if winners != 1 {
		t.Fatalf("winners = %d, want exactly 1: a duplicate claim executed work twice", winners)
	}
	attempts, err := store.Tasks().ListTaskAttempts(ctx, task.ID)
	if err != nil {
		t.Fatalf("list attempts: %v", err)
	}
	if len(attempts) != 1 {
		t.Fatalf("attempt rows = %d, want 1", len(attempts))
	}
	if granted[0].Attempt != 1 {
		t.Fatalf("attempt = %d, want 1", granted[0].Attempt)
	}
	stored, err := store.Tasks().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Status() != contract.TaskStatusClaimed {
		t.Fatalf("status = %q, want claimed", stored.Status())
	}
	if stored.ClaimedByAgentID == nil || *stored.ClaimedByAgentID != taskTestAgentID {
		t.Fatalf("claimed_by = %v", stored.ClaimedByAgentID)
	}
}

// TestExpiredLeaseReturnsTaskToTheQueue proves an expired lease is not a failure: the task returns
// to `approved` and can be claimed again with a new attempt number.
func TestExpiredLeaseReturnsTaskToTheQueue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertTaskPlan(t, ctx, store, "approved")
	task := newTaskFixture(t, taskTestTaskID, contract.TaskStatusApproved, nil)
	if err := store.Tasks().CreateTask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	leaseExpiry := taskTestNow.Add(30 * time.Second)
	if _, err := store.Tasks().GrantClaim(ctx, persistence.TaskClaimRequest{
		AgentID: taskTestAgentID, Now: taskTestNow, LeaseExpiresAt: leaseExpiry,
	}, task.ID); err != nil {
		t.Fatalf("grant claim: %v", err)
	}
	// Nothing has expired yet.
	before, err := store.Tasks().ExpiredLeases(ctx, taskTestNow.Add(10*time.Second), 10)
	if err != nil {
		t.Fatalf("scan leases: %v", err)
	}
	if len(before) != 0 {
		t.Fatalf("live lease reported as expired: %+v", before)
	}
	after, err := store.Tasks().ExpiredLeases(ctx, leaseExpiry.Add(time.Second), 10)
	if err != nil {
		t.Fatalf("scan leases: %v", err)
	}
	if len(after) != 1 || after[0].ID != task.ID {
		t.Fatalf("expired leases = %+v, want the one task", after)
	}

	// Apply the domain transition the sweeper applies.
	stored, err := store.Tasks().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	now := leaseExpiry.Add(time.Second)
	if err := stored.ApplyTrigger("lease_expired", now); err != nil {
		t.Fatalf("lease_expired: %v", err)
	}
	stored.LeaseExpiresAt = nil
	stored.ClaimedByAgentID = nil
	if err := store.Tasks().SetTaskState(ctx, stored, contract.TaskStatusClaimed); err != nil {
		t.Fatalf("persist lease expiry: %v", err)
	}
	recovered, err := store.Tasks().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if recovered.Status() != contract.TaskStatusApproved {
		t.Fatalf("status after lease expiry = %q, want approved (never failed)", recovered.Status())
	}
	if recovered.FinishedAt != nil {
		t.Fatalf("a lease expiry must not finish the task")
	}
	// Re-claim takes attempt 2, so a late report from attempt 1 is distinguishable.
	second, err := store.Tasks().GrantClaim(ctx, persistence.TaskClaimRequest{
		AgentID: taskTestAgentID, Now: now, LeaseExpiresAt: now.Add(time.Minute),
	}, task.ID)
	if err != nil {
		t.Fatalf("re-claim: %v", err)
	}
	if second.Attempt != 2 {
		t.Fatalf("second attempt = %d, want 2", second.Attempt)
	}
}

// TestLateResultFromSupersededAttemptIsRefused covers the "a lost lease cannot report over its
// successor" rule.
func TestLateResultFromSupersededAttemptIsRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertTaskPlan(t, ctx, store, "approved")
	task := newTaskFixture(t, taskTestTaskID, contract.TaskStatusApproved, nil)
	if err := store.Tasks().CreateTask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	if _, err := store.Tasks().GrantClaim(ctx, persistence.TaskClaimRequest{
		AgentID: taskTestAgentID, Now: taskTestNow, LeaseExpiresAt: taskTestNow.Add(10 * time.Second),
	}, task.ID); err != nil {
		t.Fatalf("grant first claim: %v", err)
	}
	// Expire attempt 1 and re-claim as attempt 2.
	claimed, err := store.Tasks().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	now := taskTestNow.Add(11 * time.Second)
	if err := claimed.ApplyTrigger("lease_expired", now); err != nil {
		t.Fatalf("lease_expired: %v", err)
	}
	claimed.LeaseExpiresAt = nil
	claimed.ClaimedByAgentID = nil
	if err := store.Tasks().SetTaskState(ctx, claimed, contract.TaskStatusClaimed); err != nil {
		t.Fatalf("persist lease expiry: %v", err)
	}
	if _, err := store.Tasks().GrantClaim(ctx, persistence.TaskClaimRequest{
		AgentID: taskTestAgentID, Now: now, LeaseExpiresAt: now.Add(time.Minute),
	}, task.ID); err != nil {
		t.Fatalf("grant second claim: %v", err)
	}

	_, _, err = store.Tasks().RecordResult(ctx, persistence.TaskResultUpdate{
		TaskID:     task.ID,
		AgentID:    taskTestAgentID,
		Attempt:    1,
		Status:     contract.TaskStatusSucceeded,
		Result:     domain.TaskResult{Outcome: domain.TaskOutcomeSucceeded},
		UpdatedAt:  now,
		FinishedAt: now,
	})
	if !errors.Is(err, persistence.ErrLeaseLost) {
		t.Fatalf("late result from attempt 1 = %v, want ErrLeaseLost", err)
	}
	stored, err := store.Tasks().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Status() != contract.TaskStatusClaimed {
		t.Fatalf("status = %q, want claimed: a stale report must not change state", stored.Status())
	}
}

// TestDuplicateResultIsIdempotent proves a replayed report is acknowledged without rewriting the
// terminal outcome.
func TestDuplicateResultIsIdempotent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertTaskPlan(t, ctx, store, "approved")
	task := newTaskFixture(t, taskTestTaskID, contract.TaskStatusApproved, nil)
	if err := store.Tasks().CreateTask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	if _, err := store.Tasks().GrantClaim(ctx, persistence.TaskClaimRequest{
		AgentID: taskTestAgentID, Now: taskTestNow, LeaseExpiresAt: taskTestNow.Add(time.Minute),
	}, task.ID); err != nil {
		t.Fatalf("grant claim: %v", err)
	}
	first, replayed, err := store.Tasks().RecordResult(ctx, persistence.TaskResultUpdate{
		TaskID:  task.ID,
		AgentID: taskTestAgentID,
		Attempt: 1,
		Status:  contract.TaskStatusSucceeded,
		Result: domain.TaskResult{
			Outcome:        domain.TaskOutcomeSucceeded,
			CompletedSteps: []string{"restart"},
		},
		UpdatedAt:  taskTestNow.Add(time.Second),
		FinishedAt: taskTestNow.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("record result: %v", err)
	}
	if replayed {
		t.Fatalf("the first report must not be reported as a replay")
	}
	if first.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("status = %q, want succeeded", first.Status())
	}
	// A second report that claims a different outcome must not overwrite the stored one.
	second, replayed, err := store.Tasks().RecordResult(ctx, persistence.TaskResultUpdate{
		TaskID:     task.ID,
		AgentID:    taskTestAgentID,
		Attempt:    1,
		Status:     contract.TaskStatusFailed,
		Result:     domain.TaskResult{Outcome: domain.TaskOutcomeFailed},
		UpdatedAt:  taskTestNow.Add(2 * time.Second),
		FinishedAt: taskTestNow.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("duplicate result: %v", err)
	}
	if !replayed {
		t.Fatalf("the duplicate report must be reported as a replay")
	}
	if second.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("status = %q, want succeeded: a late result overwrote a terminal state", second.Status())
	}
	if second.Result == nil || second.Result.Outcome != domain.TaskOutcomeSucceeded {
		t.Fatalf("result = %+v, want the original outcome", second.Result)
	}
}

// TestUnknownOutcomeCannotBeOverwrittenByAResult proves `unknown` is not resolvable by a plain
// result report: only reconciliation may leave it.
func TestUnknownOutcomeCannotBeOverwrittenByAResult(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertTaskPlan(t, ctx, store, "approved")
	task := newTaskFixture(t, taskTestTaskID, contract.TaskStatusApproved, nil)
	if err := store.Tasks().CreateTask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	if _, err := store.Tasks().GrantClaim(ctx, persistence.TaskClaimRequest{
		AgentID: taskTestAgentID, Now: taskTestNow, LeaseExpiresAt: taskTestNow.Add(time.Minute),
	}, task.ID); err != nil {
		t.Fatalf("grant claim: %v", err)
	}
	if _, _, err := store.Tasks().RecordResult(ctx, persistence.TaskResultUpdate{
		TaskID:        task.ID,
		AgentID:       taskTestAgentID,
		Attempt:       1,
		Status:        contract.TaskStatusUnknown,
		Result:        domain.TaskResult{Outcome: domain.TaskOutcomeUnknown},
		UpdatedAt:     taskTestNow.Add(time.Second),
		FinishedAt:    taskTestNow.Add(time.Second),
		UnknownReason: "timeout_after_side_effect",
	}); err != nil {
		t.Fatalf("record unknown result: %v", err)
	}
	_, _, err := store.Tasks().RecordResult(ctx, persistence.TaskResultUpdate{
		TaskID:     task.ID,
		AgentID:    taskTestAgentID,
		Attempt:    1,
		Status:     contract.TaskStatusFailed,
		Result:     domain.TaskResult{Outcome: domain.TaskOutcomeFailed},
		UpdatedAt:  taskTestNow.Add(2 * time.Second),
		FinishedAt: taskTestNow.Add(2 * time.Second),
	})
	if !errors.Is(err, persistence.ErrTaskAwaitingReconciliation) {
		t.Fatalf("result after unknown = %v, want ErrTaskAwaitingReconciliation", err)
	}
	stored, err := store.Tasks().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Status() != contract.TaskStatusUnknown {
		t.Fatalf("status = %q, want unknown", stored.Status())
	}
	if stored.UnknownReason == "" {
		t.Fatalf("an unknown task must record why it is unknown")
	}
}

// TestTaskLogsAreBounded proves the per-task log budget is enforced by storage, not by a caller's
// discipline.
func TestTaskLogsAreBounded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertTaskPlan(t, ctx, store, "approved")
	task := newTaskFixture(t, taskTestTaskID, contract.TaskStatusApproved, nil)
	if err := store.Tasks().CreateTask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	const budget = 3
	lines := make([]persistence.TaskLogLine, 0, 6)
	for index := 0; index < 6; index++ {
		lines = append(lines, persistence.TaskLogLine{
			Stream:     persistence.TaskLogStdout,
			OccurredAt: taskTestNow,
			Line:       fmt.Sprintf("line-%d", index),
		})
	}
	dropped, err := store.Tasks().AppendTaskLogs(ctx, task.ID, 1, budget, lines)
	if err != nil {
		t.Fatalf("append logs: %v", err)
	}
	if dropped != 3 {
		t.Fatalf("dropped = %d, want 3: the budget must be enforced and reported", dropped)
	}
	count, err := store.Tasks().CountTaskLogs(ctx, task.ID)
	if err != nil {
		t.Fatalf("count logs: %v", err)
	}
	if count != budget {
		t.Fatalf("stored lines = %d, want %d", count, budget)
	}
	stored, err := store.Tasks().TaskLogs(ctx, task.ID, 1, 10)
	if err != nil {
		t.Fatalf("read logs: %v", err)
	}
	if len(stored) != budget || stored[0].Sequence != 1 || stored[budget-1].Sequence != budget {
		t.Fatalf("sequences = %+v, want 1..%d", stored, budget)
	}
	// A second append after the budget is exhausted drops everything and says so.
	dropped, err = store.Tasks().AppendTaskLogs(ctx, task.ID, 1, budget, lines[:1])
	if err != nil {
		t.Fatalf("append after budget: %v", err)
	}
	if dropped != 1 {
		t.Fatalf("dropped after budget = %d, want 1", dropped)
	}
}

// TestTaskListScopeIsAppliedBeforePaging proves a page boundary cannot leak a task outside the
// caller's scope.
func TestTaskListScopeIsAppliedBeforePaging(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertTaskPlan(t, ctx, store, "approved")
	task := newTaskFixture(t, taskTestTaskID, contract.TaskStatusApproved, nil)
	if err := store.Tasks().CreateTask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}

	unrestricted, err := store.Tasks().ListTasks(ctx, persistence.TaskFilter{
		Scoped: true, Unrestricted: true,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("unrestricted list: %v", err)
	}
	if len(unrestricted.Items) != 1 {
		t.Fatalf("unrestricted items = %d, want 1", len(unrestricted.Items))
	}

	scopedElsewhere, err := store.Tasks().ListTasks(ctx, persistence.TaskFilter{
		Scoped:         true,
		AllowedNodeIDs: []domain.NodeID{taskTestOtherID},
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("scoped list: %v", err)
	}
	if len(scopedElsewhere.Items) != 0 {
		t.Fatalf("a caller outside the task's node saw %d tasks", len(scopedElsewhere.Items))
	}

	byGroup, err := store.Tasks().ListTasks(ctx, persistence.TaskFilter{
		Scoped:          true,
		AllowedGroupIDs: []domain.NodeGroupID{taskTestNodeGroup},
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("group list: %v", err)
	}
	if len(byGroup.Items) != 1 {
		t.Fatalf("a group-scoped caller saw %d tasks, want 1", len(byGroup.Items))
	}

	emptyScope, err := store.Tasks().ListTasks(ctx, persistence.TaskFilter{
		Scoped: true,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("empty scope list: %v", err)
	}
	if len(emptyScope.Items) != 0 {
		t.Fatalf("an empty scope saw %d tasks; it must see none", len(emptyScope.Items))
	}
}

// TestTaskCancellationLedgerIsAppendOnly proves a recorded cancellation decision cannot be
// rewritten, which is what makes the refusal auditable later.
func TestTaskCancellationLedgerIsAppendOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertTaskPlan(t, ctx, store, "approved")
	task := newTaskFixture(t, taskTestTaskID, contract.TaskStatusApproved, nil)
	if err := store.Tasks().CreateTask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	sequence, err := store.Tasks().NextCancellationSequence(ctx, task.ID)
	if err != nil {
		t.Fatalf("next sequence: %v", err)
	}
	if sequence != 1 {
		t.Fatalf("first sequence = %d, want 1", sequence)
	}
	if err := store.Tasks().RecordCancellation(ctx, persistence.TaskCancelRecord{
		TaskID:      task.ID,
		Sequence:    sequence,
		RequestedAt: taskTestNow,
		ActorKind:   contract.PrincipalKindUser,
		ActorID:     taskTestUserID,
		ReasonCode:  "operator_request",
		Outcome:     persistence.TaskCancellationAccepted,
	}); err != nil {
		t.Fatalf("record cancellation: %v", err)
	}
	if _, err := store.Database().Writer().ExecContext(ctx,
		"UPDATE task_cancellations SET outcome = 'refused' WHERE task_id = ?", task.ID); err == nil {
		t.Fatal("UPDATE on task_cancellations succeeded; the append-only trigger is missing")
	}
	if _, err := store.Database().Writer().ExecContext(ctx,
		"DELETE FROM task_cancellations WHERE task_id = ?", task.ID); err == nil {
		t.Fatal("DELETE on task_cancellations succeeded; the append-only trigger is missing")
	}
	// A refusal must carry its code; the schema refuses one without it.
	if err := store.Tasks().RecordCancellation(ctx, persistence.TaskCancelRecord{
		TaskID:      task.ID,
		Sequence:    2,
		RequestedAt: taskTestNow,
		ActorKind:   contract.PrincipalKindUser,
		ActorID:     taskTestUserID,
		ReasonCode:  "operator_request",
		Outcome:     persistence.TaskCancellationRefused,
	}); err == nil {
		t.Fatal("a refusal without a refusal code was accepted")
	}
}

// TestTaskStateSurvivesReopen is the restart case at the storage level: the rows a claim wrote are
// readable by a fresh process opening the same file.
func TestTaskStateSurvivesReopen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	directory := t.TempDir()
	config := sqlitestoreConfig(directory)
	store, err := openConfiguredStore(ctx, config)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertTaskPlan(t, ctx, store, "approved")
	task := newTaskFixture(t, taskTestTaskID, contract.TaskStatusApproved, nil)
	if err := store.Tasks().CreateTask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	if _, err := store.Tasks().GrantClaim(ctx, persistence.TaskClaimRequest{
		AgentID: taskTestAgentID, Now: taskTestNow, LeaseExpiresAt: taskTestNow.Add(time.Minute),
	}, task.ID); err != nil {
		t.Fatalf("grant claim: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	reopened, err := openConfiguredStore(ctx, config)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if _, err := reopened.Migrate(ctx); err != nil {
		t.Fatalf("migrate reopened: %v", err)
	}
	stored, err := reopened.Tasks().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("get task after reopen: %v", err)
	}
	if stored.Status() != contract.TaskStatusClaimed {
		t.Fatalf("status after reopen = %q, want claimed", stored.Status())
	}
	if stored.ClaimedByAgentID == nil || *stored.ClaimedByAgentID != taskTestAgentID {
		t.Fatalf("lease lost across restart: claimed_by = %v", stored.ClaimedByAgentID)
	}
	attempts, err := reopened.Tasks().ListTaskAttempts(ctx, task.ID)
	if err != nil {
		t.Fatalf("attempts after reopen: %v", err)
	}
	if len(attempts) != 1 || attempts[0].Attempt != 1 {
		t.Fatalf("attempts after reopen = %+v, want the one granted attempt", attempts)
	}
}
