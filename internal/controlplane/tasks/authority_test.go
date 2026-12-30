package tasks_test

import (
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func TestTaskWriterRechecksSubmitter(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"submit", "submit_scope", "replay", "claim", "reclaim", "renew"} {
		t.Run(action, func(t *testing.T) {
			ctx := t.Context()
			barrier := &disableBeforeWrite{}
			h := newHarnessWith(t, func(cfg *tasks.Config) {
				barrier.TransactionRunner = cfg.Tx
				cfg.Tx = barrier
			})
			h.insertPlan(t, testPlanID, "approved", "")
			var before domain.Task
			if action != "submit" && action != "submit_scope" {
				before = h.submit(t, testPlanID)
			}
			if action == "reclaim" || action == "renew" {
				claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim())
				if err != nil || claim.Task == nil {
					t.Fatalf("initial claim: %v", err)
				}
				before = storedTask(t, h, before.ID)
			}
			barrier.disable = func() error {
				if action == "submit_scope" {
					return h.store.Auth().SetScopes(ctx, testUserID, []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}})
				}
				return h.store.Auth().SetRole(ctx, testUserID, domain.RoleViewer, testUserID, testNow)
			}
			var err error
			switch action {
			case "submit", "submit_scope", "replay":
				var result app.IdempotentResult[domain.Task]
				result, err = h.engine.SubmitTask(ctx, operator(), testPlanID, h.planFingerprint(t, testPlanID), "submit-"+testPlanID)
				if result.Value.ID != "" || result.Replayed {
					t.Fatal("submission disclosed a task after the caller lost permission")
				}
			case "claim", "reclaim":
				var claim app.TaskClaim
				claim, err = h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim())
				if claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
					t.Fatal("claim disclosed work after the creator lost permission")
				}
			case "renew":
				_, err = h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), app.TaskProgress{
					TaskID: before.ID, AgentID: testAgentID, Attempt: 1, Progress: 10,
				})
			}
			if barrier.disable != nil || !isPermissionDenied(err) {
				t.Fatalf("expected denial after entering writer: %v", err)
			}
			if before.ID == "" {
				if _, err := h.store.Tasks().FindTaskByPlan(ctx, testPlanID); !errors.Is(err, persistence.ErrNotFound) {
					t.Fatalf("unexpected plan binding: %v", err)
				}
			} else {
				requireStoredTaskUnchanged(t, h, before)
			}
		})
	}
}

func TestClaimRejectsPartialTargetCoverage(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", `[{"scope_type":"node","scope_id":"`+testNodeID+
		`"},{"scope_type":"node","scope_id":"`+testOtherNodeID+`"}]`)
	task := h.submit(t, testPlanID)
	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim())
	if !isPermissionDenied(err) || claim.Task != nil {
		t.Fatalf("partial target coverage released work: %v", err)
	}
	requireTaskAttempts(t, h, task.ID, 0)
	requireStoredTaskUnchanged(t, h, task)
}
