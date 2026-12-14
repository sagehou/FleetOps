package sqlitestore_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Per-node package upgrade lock fixtures (Issue #26).
//
// The lock is a storage fact, not a service check: it is inserted in the same transaction as the
// task and released by a trigger on the task's terminal state. These tests therefore drive the
// real repository and the real schema, and assert the row rather than a returned flag.

const (
	lockNodeID      = domain.NodeID("2b2b2b2b-2222-4222-8222-222222222222")
	lockPlanOne     = domain.PlanID("4d4d4d4d-4444-4444-8444-444444444444")
	lockPlanTwo     = domain.PlanID("5c5c5c5c-5555-4555-8555-555555555555")
	lockTaskOne     = domain.TaskID("5e5e5e5e-5555-4555-8555-555555555555")
	lockTaskTwo     = domain.TaskID("6a6a6a6a-6666-4666-8666-666666666666")
	lockTaskThree   = domain.TaskID("7b7b7b7b-7777-4777-8777-777777777777")
	lockFingerprint = "sha256:package-lock-fingerprint"
)

// insertUpgradePlan writes one approved package-upgrade plan row.
//
// Plan creation belongs to #25/#42, so the row is written through SQL. The lock under test is a
// storage constraint, and this is the minimum a task needs to reference a real plan.
func insertUpgradePlan(ctx context.Context, t *testing.T, store *sqlitestore.Store, planID domain.PlanID) {
	t.Helper()
	steps := `[{"step_id":"package-batch-1","operation":"package.upgrade","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	targets := `[{"scope_type":"node","scope_id":"` + string(lockNodeID) + `"}]`
	instant := taskTestNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	expires := taskTestNow.Add(2 * time.Hour).UTC().Format("2006-01-02T15:04:05.000000000Z")
	if _, err := store.Database().Writer().ExecContext(ctx, `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 created_by_kind, created_by_id, created_at, expires_at)
		VALUES (?, 'package.upgrade', 'high', 'approved', ?, ?, ?, '{}', 1, 'user', ?, ?, ?)`,
		planID, lockFingerprint, targets, steps, taskTestUserID, instant, expires); err != nil {
		t.Fatalf("insert upgrade plan %s: %v", planID, err)
	}
}

// packageTaskFor builds the approved task row a submission would create.
func packageTaskFor(t *testing.T, taskID domain.TaskID, planID domain.PlanID) domain.Task {
	t.Helper()
	task, err := domain.NewTask(string(taskID), "package.upgrade", contract.RiskLevelHigh,
		domain.Principal{Kind: contract.PrincipalKindUser, ID: taskTestUserID}, taskTestNow)
	if err != nil {
		t.Fatalf("build task: %v", err)
	}
	boundPlan := planID
	task.PlanID = &boundPlan
	task.PlanFingerprint = lockFingerprint
	task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: string(lockNodeID)}}
	deadline := taskTestNow.Add(2 * time.Hour)
	task.ExpiresAt = &deadline
	step, err := domain.HydrateTaskStep("package-batch-1", contract.TaskStepLifecycleInitial, "package.upgrade")
	if err != nil {
		t.Fatalf("build step: %v", err)
	}
	step.FailurePolicy = contract.TaskStepFailurePolicyStopDependents
	step.ParametersHash = "sha256:params"
	task.Steps = []domain.TaskStep{*step}
	if err := task.ApplyTrigger("approval_not_required", taskTestNow); err != nil {
		t.Fatalf("approve the fixture task: %v", err)
	}
	return *task
}

// lockCount reads the lock row count for the fixture node.
func lockCount(ctx context.Context, t *testing.T, store *sqlitestore.Store) int {
	t.Helper()
	var count int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM package_upgrade_locks WHERE node_id = ?`, string(lockNodeID)).Scan(&count); err != nil {
		t.Fatalf("count locks: %v", err)
	}
	return count
}

// TestPackageUpgradeLockAllowsOneLiveUpgradePerNode proves the lock makes a second concurrent
// upgrade on the same node a storage conflict instead of two package managers fighting for one
// host.
func TestPackageUpgradeLockAllowsOneLiveUpgradePerNode(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertUpgradePlan(ctx, t, store, lockPlanOne)
	insertUpgradePlan(ctx, t, store, lockPlanTwo)

	first := packageTaskFor(t, lockTaskOne, lockPlanOne)
	if err := store.Tasks().CreateTask(ctx, first); err != nil {
		t.Fatalf("create first task: %v", err)
	}
	if err := store.Tasks().AcquirePackageUpgradeLock(ctx, lockNodeID, lockPlanOne, lockTaskOne,
		domain.Timestamp(taskTestNow)); err != nil {
		t.Fatalf("acquire the first lock: %v", err)
	}
	if got := lockCount(ctx, t, store); got != 1 {
		t.Fatalf("locks = %d, want 1", got)
	}

	second := packageTaskFor(t, lockTaskTwo, lockPlanTwo)
	if err := store.Tasks().CreateTask(ctx, second); err != nil {
		t.Fatalf("create second task: %v", err)
	}
	err := store.Tasks().AcquirePackageUpgradeLock(ctx, lockNodeID, lockPlanTwo, lockTaskTwo,
		domain.Timestamp(taskTestNow))
	if !errors.Is(err, persistence.ErrPackageUpgradeInProgress) {
		t.Fatalf("second acquire = %v, want ErrPackageUpgradeInProgress", err)
	}
	if got := lockCount(ctx, t, store); got != 1 {
		t.Fatalf("locks = %d after the refused acquire, want 1", got)
	}
}

// TestPackageUpgradeLockReleasesOnATerminalTaskState proves the release is a trigger on the task
// state, so no result or cancel path has to remember to unlock the node.
func TestPackageUpgradeLockReleasesOnATerminalTaskState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertUpgradePlan(ctx, t, store, lockPlanOne)
	insertUpgradePlan(ctx, t, store, lockPlanTwo)

	first := packageTaskFor(t, lockTaskOne, lockPlanOne)
	if err := store.Tasks().CreateTask(ctx, first); err != nil {
		t.Fatalf("create first task: %v", err)
	}
	if err := store.Tasks().AcquirePackageUpgradeLock(ctx, lockNodeID, lockPlanOne, lockTaskOne,
		domain.Timestamp(taskTestNow)); err != nil {
		t.Fatalf("acquire lock: %v", err)
	}

	// Driving the row to a terminal state is exactly what the release trigger observes.
	instant := taskTestNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	if _, err := store.Database().Writer().ExecContext(ctx,
		`UPDATE tasks SET status = 'succeeded', finished_at = ? WHERE id = ?`,
		instant, string(lockTaskOne)); err != nil {
		t.Fatalf("set terminal status: %v", err)
	}
	if got := lockCount(ctx, t, store); got != 0 {
		t.Fatalf("locks = %d after the terminal state, want 0", got)
	}

	// The node is free again: a second upgrade can be submitted.
	second := packageTaskFor(t, lockTaskTwo, lockPlanTwo)
	if err := store.Tasks().CreateTask(ctx, second); err != nil {
		t.Fatalf("create second task: %v", err)
	}
	if err := store.Tasks().AcquirePackageUpgradeLock(ctx, lockNodeID, lockPlanTwo, lockTaskTwo,
		domain.Timestamp(taskTestNow)); err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
}

// TestPackageUpgradeLockSurvivesAnUnknownOutcome proves `unknown` does not release the node: an
// unconfirmed upgrade may have applied packages, so reconciliation owns the node until a human
// decides.
func TestPackageUpgradeLockSurvivesAnUnknownOutcome(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertUpgradePlan(ctx, t, store, lockPlanOne)
	insertUpgradePlan(ctx, t, store, lockPlanTwo)

	first := packageTaskFor(t, lockTaskOne, lockPlanOne)
	if err := store.Tasks().CreateTask(ctx, first); err != nil {
		t.Fatalf("create first task: %v", err)
	}
	if err := store.Tasks().AcquirePackageUpgradeLock(ctx, lockNodeID, lockPlanOne, lockTaskOne,
		domain.Timestamp(taskTestNow)); err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	// `unknown` is not a terminal state, so the row keeps its open shape: no finished_at, but
	// the schema requires the machine reason that made the outcome uncertain.
	if _, err := store.Database().Writer().ExecContext(ctx,
		`UPDATE tasks SET status = 'unknown', unknown_reason = 'package_upgrade_timeout' WHERE id = ?`,
		string(lockTaskOne)); err != nil {
		t.Fatalf("set unknown status: %v", err)
	}
	if got := lockCount(ctx, t, store); got != 1 {
		t.Fatalf("locks = %d after an unknown outcome, want 1: reconciliation owns the node", got)
	}

	second := packageTaskFor(t, lockTaskTwo, lockPlanTwo)
	if err := store.Tasks().CreateTask(ctx, second); err != nil {
		t.Fatalf("create second task: %v", err)
	}
	err := store.Tasks().AcquirePackageUpgradeLock(ctx, lockNodeID, lockPlanTwo, lockTaskTwo,
		domain.Timestamp(taskTestNow))
	if !errors.Is(err, persistence.ErrPackageUpgradeInProgress) {
		t.Fatalf("acquire after unknown = %v, want ErrPackageUpgradeInProgress", err)
	}
}

// TestPackageUpgradeLockIsReleasedWhenTheTaskRowIsDeleted proves a retention delete cannot strand
// the node forever.
func TestPackageUpgradeLockIsReleasedWhenTheTaskRowIsDeleted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	insertUpgradePlan(ctx, t, store, lockPlanOne)

	first := packageTaskFor(t, lockTaskOne, lockPlanOne)
	if err := store.Tasks().CreateTask(ctx, first); err != nil {
		t.Fatalf("create task: %v", err)
	}
	if err := store.Tasks().AcquirePackageUpgradeLock(ctx, lockNodeID, lockPlanOne, lockTaskOne,
		domain.Timestamp(taskTestNow)); err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	if _, err := store.Database().Writer().ExecContext(ctx,
		`DELETE FROM tasks WHERE id = ?`, string(lockTaskOne)); err != nil {
		t.Fatalf("delete task: %v", err)
	}
	if got := lockCount(ctx, t, store); got != 0 {
		t.Fatalf("locks = %d after the task row was deleted, want 0", got)
	}
}

// TestPackageUpgradeLockRefusesAnIncompleteRequest proves the repository refuses a lock it could
// not describe, so a partial row never becomes a node-wide block.
func TestPackageUpgradeLockRefusesAnIncompleteRequest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)

	cases := []struct {
		name   string
		nodeID domain.NodeID
		planID domain.PlanID
		taskID domain.TaskID
	}{
		{name: "no node", planID: lockPlanOne, taskID: lockTaskOne},
		{name: "no plan", nodeID: lockNodeID, taskID: lockTaskOne},
		{name: "no task", nodeID: lockNodeID, planID: lockPlanOne},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			err := store.Tasks().AcquirePackageUpgradeLock(ctx, testCase.nodeID, testCase.planID,
				testCase.taskID, domain.Timestamp(taskTestNow))
			if !errors.Is(err, persistence.ErrInvalidRecord) {
				t.Fatalf("acquire = %v, want ErrInvalidRecord", err)
			}
		})
	}
	if got := lockCount(ctx, t, store); got != 0 {
		t.Fatalf("locks = %d after invalid requests, want 0", got)
	}
}
