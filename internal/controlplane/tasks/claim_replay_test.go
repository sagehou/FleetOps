package tasks_test

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestClaimReplayRechecksNodeScope sends concurrent polls for the same identity
// with different resolved grants, both before and after reopening SQLite.
func TestClaimReplayRechecksNodeScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, state := range []contract.TaskStatus{contract.TaskStatusClaimed, contract.TaskStatusRunning, contract.TaskStatusCancelling} {
		t.Run(string(state), func(t *testing.T) {
			h := newHarness(t)
			id := claimReplayPrepare(t, h, state)
			task, err := h.store.Tasks().GetTask(ctx, id)
			if err != nil || task.Status() != state {
				t.Fatalf("initial task status %q, want %q: %v", task.Status(), state, err)
			}
			attempts, err := h.store.Tasks().ListTaskAttempts(ctx, id)
			if err != nil || len(attempts) != 1 {
				t.Fatalf("expected one initial attempt: %v", err)
			}
			for _, phase := range []string{"live", "reopened"} {
				if phase == "reopened" {
					h = reopenClaimReplayHarness(t, h)
				}
				h.clock.Advance(time.Second)
				t.Run(phase, func(t *testing.T) {
					checkClaimReplays(t, h, id, attempts[0].LeaseExpiresAt)
					current, err := h.store.Tasks().GetTask(ctx, id)
					if err != nil || !reflect.DeepEqual(current, task) {
						t.Fatalf("task changed during replay: %v", err)
					}
					got, err := h.store.Tasks().ListTaskAttempts(ctx, id)
					if err != nil || !reflect.DeepEqual(got, attempts) {
						t.Fatalf("attempts changed during replay: %v", err)
					}
				})
			}
		})
	}
}

func checkClaimReplays(t *testing.T, h *harness, id domain.TaskID, expiry domain.Timestamp) {
	t.Helper()
	empty := agentActor(testAgentID)
	empty.Scopes = nil
	other := agentActor(testAgentID)
	other.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}}
	actors := []app.Actor{agentActor(testAgentID), empty, other}
	type result struct {
		authorized bool
		claim      app.TaskClaim
		err        error
	}
	start := make(chan struct{})
	results := make(chan result, len(actors))
	for i, actor := range actors {
		go func() {
			<-start
			claim, err := h.engine.ClaimTask(context.Background(), actor, app.ClaimInput{AgentID: testAgentID})
			results <- result{i == 0, claim, err}
		}()
	}
	close(start)
	for range actors {
		got := <-results
		claim := got.claim
		if got.authorized {
			if got.err != nil || claim.Task == nil || claim.Task.ID != id || claim.Attempt != 1 || !claim.LeaseExpiry.Equal(expiry) {
				t.Errorf("authorized retry did not return the original lease: %v", got.err)
			}
		} else if !isPermissionDenied(got.err) || claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() || len(claim.Refusals) != 0 {
			t.Errorf("expected permission_denied without task or lease details: %v", got.err)
		}
	}
}

func claimReplayPrepare(t *testing.T, h *harness, state contract.TaskStatus) domain.TaskID {
	t.Helper()
	ctx := context.Background()
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{AgentID: testAgentID})
	if err != nil {
		t.Fatalf("initial claim: %v", err)
	}
	if claim.Task == nil || claim.Task.ID != task.ID || claim.Attempt != 1 || claim.LeaseExpiry.IsZero() {
		t.Fatalf("initial claim = %+v, want task %s attempt 1 with a lease", claim, task.ID)
	}
	switch state {
	case contract.TaskStatusClaimed:
		// The initial claim already created this state.
	case contract.TaskStatusRunning:
		_, err = h.engine.StartExecution(ctx, agentActor(testAgentID), task.ID, claim.Attempt)
	case contract.TaskStatusCancelling:
		_, err = h.engine.CancelTask(ctx, operator(), task.ID, app.CancellationReason{Code: "operator_request"})
	default:
		t.Fatalf("unsupported replay state %q", state)
	}
	if err != nil {
		t.Fatal(err)
	}
	return task.ID
}

func reopenClaimReplayHarness(t *testing.T, h *harness) *harness {
	t.Helper()
	ctx := context.Background()
	path := h.store.Path()
	if err := h.store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	root := filepath.Dir(filepath.Dir(path))
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             path,
		BackupDirectory:  filepath.Join(root, "backups"),
		RestoreWorkspace: filepath.Join(root, "restore"),
	})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate reopened store: %v", err)
	}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: h.clock})
	if err != nil {
		t.Fatalf("build reopened audit service: %v", err)
	}
	engine, err := tasks.New(tasks.Config{
		Store:   store,
		AuditTx: auditService,
		Tx:      store,
		ReadTx:  store,
		Clock:   h.clock,
	})
	if err != nil {
		t.Fatalf("build reopened task engine: %v", err)
	}
	return &harness{store: store, engine: engine, clock: h.clock}
}
