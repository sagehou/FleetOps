package tasks_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

func TestExecutionCheckpointRollbackAndRetry(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	writer := &driftAudit{}
	h := newHarnessWith(t, func(cfg *tasks.Config) {
		writer.AuditTxRecorder = cfg.AuditTx
		cfg.AuditTx = writer
	})
	id := claimReplayPrepare(t, h, contract.TaskStatusClaimed)
	events := h.events.Subscribe(ctx)
	before, err := h.store.Tasks().GetTask(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := h.store.Tasks().LatestAttempt(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	count := len(h.auditEvents(t, id))
	h.clock.Advance(20 * time.Second)
	progress := app.TaskProgress{TaskID: id, AgentID: testAgentID, Attempt: 1, Progress: 23}
	writer.failAfter = domain.AuditActionTaskTransitioned
	if _, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), progress); err == nil {
		t.Fatal("acknowledged a start whose audit failed")
	}
	select {
	case event := <-events:
		t.Fatalf("published a rolled back start: %+v", event)
	default:
	}
	writer.failAfter = ""
	h = reopenClaimReplayHarness(t, h)
	stored, err := h.store.Tasks().GetTask(ctx, id)
	if err != nil || !reflect.DeepEqual(stored, before) || len(h.auditEvents(t, id)) != count {
		t.Fatalf("uncommitted start, progress or audit survived restart: %v", err)
	}
	latest, err := h.store.Tasks().LatestAttempt(ctx, id)
	if err != nil || !reflect.DeepEqual(latest, attempt) {
		t.Fatalf("rolled back renewal survived restart: %v", err)
	}
	for range 2 {
		got, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), progress)
		if err != nil || got.Status() != contract.TaskStatusRunning || got.ProgressPercent != progress.Progress ||
			got.LeaseExpiresAt == nil || !got.LeaseExpiresAt.After(attempt.LeaseExpiresAt) {
			t.Fatalf("retry did not commit start, progress and renewal: %v", err)
		}
		latest, err = h.store.Tasks().LatestAttempt(ctx, id)
		if err != nil || !latest.LeaseExpiresAt.Equal(*got.LeaseExpiresAt) || len(h.auditEvents(t, id)) != count+1 {
			t.Fatalf("renewal diverged or start was audited twice: %v", err)
		}
	}
}

func TestExecutionCheckpointFencesStaleWork(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"capability", "scope", "expired", "stale_attempt", "cancelling"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			runner := &disableBeforeWrite{}
			h := newHarnessWith(t, func(cfg *tasks.Config) {
				runner.TransactionRunner = cfg.Tx
				cfg.Tx = runner
			})
			status := contract.TaskStatusRunning
			if change == "cancelling" {
				status = contract.TaskStatusCancelling
			}
			id := claimReplayPrepare(t, h, status)
			before, err := h.store.Tasks().GetTask(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			attempt, err := h.store.Tasks().LatestAttempt(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			events := h.events.Subscribe(ctx)
			report := app.TaskProgress{TaskID: id, AgentID: testAgentID, Attempt: 1, Progress: 60}
			if change == "stale_attempt" {
				report.Attempt = 2
			}
			runner.disable = func() error {
				h.clock.Advance(10 * time.Second)
				switch change {
				case "capability":
					setStoredAgentCapabilities(t, h)
				case "scope":
					return h.store.Auth().SetScopes(ctx, testUserID, []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}})
				case "expired":
					h.clock.Advance(attempt.LeaseExpiresAt.Sub(h.clock.Now()))
				}
				return nil
			}
			got, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), report)
			if runner.disable != nil {
				t.Fatal("checkpoint bypassed the transaction")
			}
			switch change {
			case "capability", "scope":
				if !isPermissionDenied(err) {
					t.Fatalf("grant change was not enforced: %v", err)
				}
			case "cancelling":
				if err != nil || got.Status() != contract.TaskStatusCancelling {
					t.Fatalf("expected stop signal: %v", err)
				}
			default:
				if problem, ok := app.AsAuthError(err); !ok || problem.Code != app.AuthCodeStateTransitionRejected {
					t.Fatalf("expected stale lease rejection: %v", err)
				}
			}
			after, err := h.store.Tasks().GetTask(ctx, id)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("checkpoint changed the task: %v", err)
			}
			latest, err := h.store.Tasks().LatestAttempt(ctx, id)
			if err != nil || !reflect.DeepEqual(attempt, latest) {
				t.Fatalf("checkpoint changed the attempt: %v", err)
			}
			select {
			case event := <-events:
				t.Fatalf("unexpected progress notification: %+v", event)
			default:
			}
		})
	}
}
