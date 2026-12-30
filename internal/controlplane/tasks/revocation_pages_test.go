package tasks_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneagents "github.com/sagehou/FleetOps/internal/controlplane/agents"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Give every row the same creation timestamp. The expected state is keyed by
// task ID so a missed cancellation cannot be hidden by stopping unrelated work.
func seedRevocationBatch(t *testing.T, h *harness, count int) map[string]domain.TaskStatus {
	t.Helper()
	want := make(map[string]domain.TaskStatus)
	node := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: testNodeID}
	group := domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: testNodeGroup}
	other := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: testOtherNodeID}
	expires := testNow.Add(time.Hour)
	err := h.store.WriteTx(context.Background(), func(ctx context.Context, repos persistence.Repositories) error {
		for i := range count + 4 {
			id := fmt.Sprintf("abcd0000-0000-4000-8000-%012d", i)
			scope := node
			want[id] = contract.TaskStatusCancelled
			switch i {
			case count:
				scope, want[id] = other, contract.TaskStatusApproved
			case count + 1:
				scope, want[id] = group, contract.TaskStatusApproved
			case count + 2:
				scope, want[id] = domain.InstanceScope(), contract.TaskStatusApproved
			case count + 3:
				want[id] = contract.TaskStatusSucceeded
			}
			task, err := domain.HydrateTask(id, contract.TaskStatusApproved, domain.OperationSystemdRestart,
				contract.RiskLevelHigh, operator().Principal)
			if err != nil {
				return err
			}
			step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, domain.OperationSystemdRestart)
			if err != nil {
				return err
			}
			step.FailurePolicy = contract.TaskStepFailurePolicyStopDependents
			step.ParametersHash = "sha256:params"
			task.Steps = []domain.TaskStep{*step}
			task.CreatedAt, task.UpdatedAt = testNow, testNow
			task.ExpiresAt = &expires
			task.Targets = []domain.ResourceScope{scope}
			if err := repos.Tasks().CreateTask(ctx, *task); err != nil {
				return err
			}
			if want[id] == contract.TaskStatusSucceeded {
				terminal, err := domain.HydrateTask(id, contract.TaskStatusSucceeded, task.Type, task.Risk, task.CreatedBy)
				if err != nil {
					return err
				}
				terminal.FinishedAt = &task.UpdatedAt
				terminal.UpdatedAt = task.UpdatedAt
				if err := repos.Tasks().SetTaskState(ctx, *terminal, contract.TaskStatusApproved); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed revocation batch: %v", err)
	}
	return want
}

func checkRevocationBatch(t *testing.T, h *harness, want map[string]domain.TaskStatus, committed bool) {
	t.Helper()
	rows, err := h.store.Database().Reader().QueryContext(context.Background(), `
		SELECT t.id, t.status, t.cancellation_requested_at IS NOT NULL, count(a.id)
		  FROM tasks t LEFT JOIN audit_events a
		    ON a.task_id = t.id AND a.action = ? AND json_extract(a.detail, '$.trigger') = 'permission_revoked'
		 GROUP BY t.id`, domain.AuditActionTaskTransitioned)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	seen := 0
	for rows.Next() {
		var id, status string
		var requested, audits int
		if err := rows.Scan(&id, &status, &requested, &audits); err != nil {
			t.Fatal(err)
		}
		expected, ok := want[id]
		if !ok {
			t.Fatalf("unexpected task %s", id)
		}
		changes := 0
		if expected == contract.TaskStatusCancelled || expected == contract.TaskStatusCancelling {
			if committed {
				changes = 1
			} else {
				expected = contract.TaskStatusApproved
			}
		}
		if status != string(expected) || requested != changes || audits != changes {
			t.Fatalf("task %s: status=%s requested=%d audits=%d, want %s and %d changes",
				id, status, requested, audits, expected, changes)
		}
		seen++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if seen != len(want) {
		t.Fatalf("found %d tasks, want %d", seen, len(want))
	}
}

func TestAgentRevocationDrainsEveryApprovedPage(t *testing.T) {
	t.Parallel()
	for _, count := range []int{200, 201, 401} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			ctx := context.Background()
			h := newHarness(t)
			want := seedRevocationBatch(t, h, count)
			agents := newAgentService(t, h)
			if _, err := agents.RevokeAgent(ctx, operator(), testAgentID, "operator", ""); err != nil {
				t.Fatal(err)
			}
			checkRevocationBatch(t, h, want, true)

			// A later approval on the same node belongs to a replacement identity.
			h.clock.Advance(time.Second)
			h.insertPlan(t, testPlanID, "approved", "")
			later := h.submit(t, testPlanID)
			want[later.ID] = contract.TaskStatusApproved
			again, err := agents.RevokeAgent(ctx, operator(), testAgentID, "operator", "")
			if err != nil || !again.Replayed {
				t.Fatalf("replay: replayed=%t err=%v", again.Replayed, err)
			}
			checkRevocationBatch(t, h, want, true)
		})
	}
}

func TestAgentRevocationDrainsLeasesAcrossPages(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	const count = persistence.MaxPageLimit + 1
	want := seedRevocationBatch(t, h, count)
	// Seed the storage boundary directly to exercise more outstanding claims
	// than a single polling Agent would normally hold.
	request := persistence.TaskClaimRequest{
		AgentID: testAgentID, Now: testNow, LeaseExpiresAt: testNow.Add(time.Minute),
	}
	if err := h.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		for id, status := range want {
			if status == contract.TaskStatusCancelled {
				if _, err := repos.Tasks().GrantClaim(ctx, request, id); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	last := fmt.Sprintf("abcd0000-0000-4000-8000-%012d", count-1)
	running, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), app.TaskProgress{
		TaskID: last, AgentID: testAgentID, Attempt: 1, Progress: 40,
	})
	if err != nil || running.Status() != contract.TaskStatusRunning {
		t.Fatalf("start last task: status=%s err=%v", running.Status(), err)
	}
	want[last] = contract.TaskStatusCancelling
	agents := newAgentService(t, h)
	if _, err := agents.RevokeAgent(ctx, operator(), testAgentID, "operator", ""); err != nil {
		t.Fatal(err)
	}
	checkRevocationBatch(t, h, want, true)
}

// Fail the first transition on page two after page one has written its audit rows.
type secondPageAuditFailure struct {
	tasks.AuditTxRecorder
	calls int
}

func (a *secondPageAuditFailure) RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	a.calls++
	if a.calls == persistence.MaxPageLimit+1 {
		return domain.AuditEvent{}, errors.New("injected second-page audit failure")
	}
	return a.AuditTxRecorder.RecordTx(ctx, repos, event)
}

type countingTaskRevoker struct {
	engine *tasks.Service
	count  int
}

func (r *countingTaskRevoker) CancelOnPermissionRevocation(ctx context.Context, id domain.AgentIdentityID, reason string) (int, error) {
	count, err := r.engine.CancelOnPermissionRevocation(ctx, id, reason)
	r.count = count
	return count, err
}

func TestAgentRevocationRollsBackAndReplaysAfterRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fault := &secondPageAuditFailure{}
	h := newHarnessWith(t, func(cfg *tasks.Config) {
		fault.AuditTxRecorder = cfg.AuditTx
		cfg.AuditTx = fault
	})
	want := seedRevocationBatch(t, h, persistence.MaxPageLimit+1)
	revoker := &countingTaskRevoker{engine: h.engine}
	agents, err := controlplaneagents.New(controlplaneagents.Config{
		Store: h.store, Clock: h.clock, TaskRevoker: revoker,
	})
	if err != nil {
		t.Fatal(err)
	}
	events := h.events.Subscribe(t.Context())
	_, err = agents.RevokeAgent(ctx, operator(), testAgentID, "operator", "")
	if err == nil || fault.calls != persistence.MaxPageLimit+1 || revoker.count != 0 {
		t.Fatalf("failed revocation: err=%v audit calls=%d committed=%d", err, fault.calls, revoker.count)
	}
	select {
	case event := <-events:
		t.Fatalf("published a rolled-back change for %s", event.TaskID)
	default:
	}
	checkRevocationBatch(t, h, want, false)

	path := h.store.Path()
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path: path, BackupDirectory: t.TempDir(), RestoreWorkspace: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	identity, err := store.Agents().GetAgentIdentity(ctx, testAgentID)
	if err != nil || identity.Status() != contract.AgentIdentityStatusRevoked {
		t.Fatalf("identity revocation was lost on restart: %v", err)
	}
	audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: h.clock})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := tasks.New(tasks.Config{Store: store, Clock: h.clock, AuditTx: audit, Tx: store, ReadTx: store})
	if err != nil {
		t.Fatal(err)
	}
	restarted := &harness{store: store, clock: h.clock, engine: engine}
	agents = newAgentService(t, restarted)
	// Both retries observe an already revoked identity. Only one writer
	// should find tasks to transition, including those on the second page.
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 2 {
		wg.Go(func() {
			<-start
			result, err := agents.RevokeAgent(ctx, operator(), testAgentID, "operator", "")
			if err != nil || !result.Replayed {
				t.Errorf("replay after restart: replayed=%t err=%v", result.Replayed, err)
			}
		})
	}
	close(start)
	wg.Wait()
	checkRevocationBatch(t, restarted, want, true)
	changed, err := engine.CancelOnPermissionRevocation(ctx, testAgentID, "operator")
	if err != nil || changed != 0 {
		t.Fatalf("expected an idempotent retry, got count=%d err=%v", changed, err)
	}
}

func (r *countingTaskRevoker) ChangeGrantsTx(ctx context.Context, repos persistence.Repositories, change func() error) (func(), error) {
	return r.engine.ChangeGrantsTx(ctx, repos, change)
}
