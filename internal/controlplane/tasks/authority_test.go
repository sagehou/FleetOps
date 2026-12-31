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

// seedRawTask inserts an approved unleased task row with an explicit task type and step operation.
func seedRawTask(t *testing.T, h *harness, id domain.TaskID, taskType, stepOperation string) domain.Task {
	t.Helper()
	task, err := domain.NewTask(id, taskType, contract.RiskLevelHigh,
		domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID}, testNow)
	if err != nil {
		t.Fatalf("build raw task: %v", err)
	}
	task.PlanFingerprint = testFingerprint
	task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
	deadline := testNow.Add(tasks.DefaultTaskTTL)
	task.ExpiresAt = &deadline
	step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, stepOperation)
	if err != nil {
		t.Fatalf("build raw task step: %v", err)
	}
	step.FailurePolicy = contract.TaskStepFailurePolicyStopDependents
	step.ParametersHash = "sha256:params"
	task.Steps = []domain.TaskStep{*step}
	if err := task.ApplyTrigger("approval_not_required", testNow); err != nil {
		t.Fatalf("approve raw task: %v", err)
	}
	if err := h.store.Tasks().CreateTask(t.Context(), *task); err != nil {
		t.Fatalf("create raw task: %v", err)
	}
	return *task
}

// TestSubmitAndReplayRequireExactHostWritePermission covers #289 dispatch checks at submission
// and replay: the requester actor and its current persistent grants must both hold the exact
// host write for every step, and unregistered or mismatched steps are refused without binding.
func TestSubmitAndReplayRequireExactHostWritePermission(t *testing.T) {
	t.Parallel()

	t.Run("submit missing persistent host write", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.insertPlan(t, testPlanID, "approved", "")
		clearTestUserCustomRoles(t, h)
		result, err := h.engine.SubmitTask(t.Context(), operator(), testPlanID,
			h.planFingerprint(t, testPlanID), "missing-write")
		if !isPermissionDenied(err) || result.Replayed || result.Value.ID != "" {
			t.Fatalf("submit without persistent host write = %+v, %v; want permission_denied", result, err)
		}
		if _, err := h.store.Tasks().FindTaskByPlan(t.Context(), testPlanID); !errors.Is(err, persistence.ErrNotFound) {
			t.Fatalf("refused submit bound a task: %v", err)
		}
	})

	t.Run("replay missing persistent host write", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.insertPlan(t, testPlanID, "approved", "")
		task := h.submit(t, testPlanID)
		clearTestUserCustomRoles(t, h)
		result, err := h.engine.SubmitTask(t.Context(), operator(), testPlanID,
			h.planFingerprint(t, testPlanID), "submit-"+testPlanID)
		if !isPermissionDenied(err) || result.Replayed || result.Value.ID != "" {
			t.Fatalf("replay without persistent host write = %+v, %v; want permission_denied", result, err)
		}
		requireStoredTaskUnchanged(t, h, task)
	})

	t.Run("actor holds a different host write", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.insertPlan(t, testPlanID, "approved", "")
		actor := operator()
		actor.Permissions = append(domain.PermissionsForRole(domain.RoleOperator), domain.PermissionPackageUpgrade)
		result, err := h.engine.SubmitTask(t.Context(), actor, testPlanID,
			h.planFingerprint(t, testPlanID), "wrong-write")
		if !isPermissionDenied(err) || result.Replayed || result.Value.ID != "" {
			t.Fatalf("submit with wrong actor host write = %+v, %v; want permission_denied", result, err)
		}
		if _, err := h.store.Tasks().FindTaskByPlan(t.Context(), testPlanID); !errors.Is(err, persistence.ErrNotFound) {
			t.Fatalf("wrong-host-write submit bound a task: %v", err)
		}
	})

	t.Run("task type differs from step operation", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		steps := `[{"step_id":"restart","operation":"` + domain.OperationSystemdStop +
			`","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
		h.insertPlanWithOperation(t, testPlanID, "approved", domain.OperationSystemdRestart, "", steps)
		result, err := h.engine.SubmitTask(t.Context(), operator(), testPlanID,
			h.planFingerprint(t, testPlanID), "type-mismatch")
		if !isPermissionDenied(err) || result.Replayed || result.Value.ID != "" {
			t.Fatalf("submit with mismatched task type and step = %+v, %v; want permission_denied", result, err)
		}
		if _, err := h.store.Tasks().FindTaskByPlan(t.Context(), testPlanID); !errors.Is(err, persistence.ErrNotFound) {
			t.Fatalf("mismatched submit bound a task: %v", err)
		}
	})

	t.Run("unregistered operation", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		steps := `[{"step_id":"teleport","operation":"systemd.unit.teleport","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
		h.insertPlanWithOperation(t, testPlanID, "approved", "systemd.unit.teleport", "", steps)
		result, err := h.engine.SubmitTask(t.Context(), operator(), testPlanID,
			h.planFingerprint(t, testPlanID), "unregistered-operation")
		if !isPermissionDenied(err) || result.Replayed || result.Value.ID != "" {
			t.Fatalf("submit with unregistered operation = %+v, %v; want permission_denied", result, err)
		}
		if _, err := h.store.Tasks().FindTaskByPlan(t.Context(), testPlanID); !errors.Is(err, persistence.ErrNotFound) {
			t.Fatalf("unregistered operation submit bound a task: %v", err)
		}
	})
}

// TestClaimReclaimAndProgressRequireExactStepPermissions covers #289 creator and executor checks
// on new claims, held-lease replays and progress checkpoints. A stale or hand-written actor cannot
// substitute for the Agent's explicit persistent permission or its matching capability.
func TestClaimReclaimAndProgressRequireExactStepPermissions(t *testing.T) {
	t.Parallel()

	t.Run("claim rejects creator permission loss", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.insertPlan(t, testPlanID, "approved", "")
		task := h.submit(t, testPlanID)
		before := storedTask(t, h, task.ID)
		clearTestUserCustomRoles(t, h)
		claim, err := h.engine.ClaimTask(t.Context(), agentActor(testAgentID), systemdClaim())
		if !isPermissionDenied(err) || claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
			t.Fatalf("claim after creator permission loss = %+v, %v; want permission_denied", claim, err)
		}
		requireStoredTaskUnchanged(t, h, before)
		requireTaskAttempts(t, h, task.ID, 0)
	})

	t.Run("claim rejects empty persisted agent permission", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.insertPlan(t, testPlanID, "approved", "")
		task := h.submit(t, testPlanID)
		if err := h.store.RBAC().SetAgentPermissionGrants(t.Context(), testAgentID,
			[]domain.Permission{}, testUserID, testNow); err != nil {
			t.Fatalf("clear agent permission: %v", err)
		}
		claim, err := h.engine.ClaimTask(t.Context(), agentActor(testAgentID), systemdClaim())
		if !isPermissionDenied(err) || claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
			t.Fatalf("claim without persisted permission = %+v, %v; want permission_denied", claim, err)
		}
		requireTaskAttempts(t, h, task.ID, 0)
	})

	t.Run("claim rejects wrong persisted agent permission", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.insertPlan(t, testPlanID, "approved", "")
		task := h.submit(t, testPlanID)
		if err := h.store.RBAC().SetAgentPermissionGrants(t.Context(), testAgentID,
			[]domain.Permission{domain.PermissionPackageUpgrade}, testUserID, testNow); err != nil {
			t.Fatalf("set wrong agent permission: %v", err)
		}
		actor := resolvedAgentActor(t, h, testAgentID)
		claim, err := h.engine.ClaimTask(t.Context(), actor, systemdClaim())
		if !isPermissionDenied(err) || claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
			t.Fatalf("claim with wrong persisted permission = %+v, %v; want permission_denied", claim, err)
		}
		requireTaskAttempts(t, h, task.ID, 0)
	})

	t.Run("claim rejects persisted permission without matching capability", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.insertPlan(t, testPlanID, "approved", "")
		task := h.submit(t, testPlanID)
		setStoredAgentCapabilities(t, h, contract.AgentCapabilityKindDockerLifecycle)
		actor := resolvedAgentActor(t, h, testAgentID)
		claim, err := h.engine.ClaimTask(t.Context(), actor, systemdClaim())
		if err != nil && !isPermissionDenied(err) {
			t.Fatalf("claim with missing matching capability = %v", err)
		}
		if claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
			t.Fatalf("claim with missing matching capability = %+v, want no lease", claim)
		}
		requireTaskAttempts(t, h, task.ID, 0)
	})

	t.Run("claim rejects task type mismatch", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		task := seedRawTask(t, h, "dddd0000-0000-4000-8000-000000000001",
			domain.OperationSystemdRestart, domain.OperationSystemdStop)
		before := storedTask(t, h, task.ID)
		claim, err := h.engine.ClaimTask(t.Context(), agentActor(testAgentID), systemdClaim())
		if !isPermissionDenied(err) || claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
			t.Fatalf("claim of mismatched task/step = %+v, %v; want permission_denied", claim, err)
		}
		requireStoredTaskUnchanged(t, h, before)
		requireTaskAttempts(t, h, task.ID, 0)
	})

	t.Run("claim rejects unregistered operation", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		task := seedRawTask(t, h, "dddd0000-0000-4000-8000-000000000002",
			"systemd.unit.teleport", "systemd.unit.teleport")
		before := storedTask(t, h, task.ID)
		claim, err := h.engine.ClaimTask(t.Context(), agentActor(testAgentID), systemdClaim())
		if !isPermissionDenied(err) || claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
			t.Fatalf("claim of unregistered operation = %+v, %v; want permission_denied", claim, err)
		}
		requireStoredTaskUnchanged(t, h, before)
		requireTaskAttempts(t, h, task.ID, 0)
	})

	t.Run("reclaim rejects wrong persisted agent permission", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.insertPlan(t, testPlanID, "approved", "")
		task := h.submit(t, testPlanID)
		if _, err := h.engine.ClaimTask(t.Context(), agentActor(testAgentID), systemdClaim()); err != nil {
			t.Fatalf("initial claim: %v", err)
		}
		before := storedTask(t, h, task.ID)
		if err := h.store.RBAC().SetAgentPermissionGrants(t.Context(), testAgentID,
			[]domain.Permission{domain.PermissionPackageUpgrade}, testUserID, testNow); err != nil {
			t.Fatalf("set wrong agent permission: %v", err)
		}
		actor := resolvedAgentActor(t, h, testAgentID)
		claim, err := h.engine.ClaimTask(t.Context(), actor, systemdClaim())
		if !isPermissionDenied(err) || claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
			t.Fatalf("reclaim with wrong persisted permission = %+v, %v; want permission_denied", claim, err)
		}
		requireStoredTaskUnchanged(t, h, before)
		requireTaskAttempts(t, h, task.ID, 1)
	})

	t.Run("reclaim rejects creator permission loss", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.insertPlan(t, testPlanID, "approved", "")
		task := h.submit(t, testPlanID)
		if _, err := h.engine.ClaimTask(t.Context(), agentActor(testAgentID), systemdClaim()); err != nil {
			t.Fatalf("initial claim: %v", err)
		}
		before := storedTask(t, h, task.ID)
		clearTestUserCustomRoles(t, h)
		claim, err := h.engine.ClaimTask(t.Context(), agentActor(testAgentID), systemdClaim())
		if !isPermissionDenied(err) || claim.Task != nil || claim.Attempt != 0 || !claim.LeaseExpiry.IsZero() {
			t.Fatalf("reclaim after creator permission loss = %+v, %v; want permission_denied", claim, err)
		}
		requireStoredTaskUnchanged(t, h, before)
		requireTaskAttempts(t, h, task.ID, 1)
	})

	t.Run("progress rejects creator permission loss", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.insertPlan(t, testPlanID, "approved", "")
		task := h.submit(t, testPlanID)
		if _, err := h.engine.ClaimTask(t.Context(), agentActor(testAgentID), systemdClaim()); err != nil {
			t.Fatalf("initial claim: %v", err)
		}
		before := storedTask(t, h, task.ID)
		auditBefore := len(h.auditEvents(t, task.ID))
		clearTestUserCustomRoles(t, h)
		_, err := h.engine.ReportTaskProgress(t.Context(), agentActor(testAgentID), app.TaskProgress{
			TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 10,
		})
		if !isPermissionDenied(err) {
			t.Fatalf("progress after creator permission loss = %v, want permission_denied", err)
		}
		requireStoredTaskUnchanged(t, h, before)
		requireTaskAttempts(t, h, task.ID, 1)
		if got := len(h.auditEvents(t, task.ID)); got != auditBefore {
			t.Fatalf("denied progress changed audit events: %d, want %d", got, auditBefore)
		}
	})

	t.Run("progress rejects wrong persisted agent permission", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.insertPlan(t, testPlanID, "approved", "")
		task := h.submit(t, testPlanID)
		if _, err := h.engine.ClaimTask(t.Context(), agentActor(testAgentID), systemdClaim()); err != nil {
			t.Fatalf("initial claim: %v", err)
		}
		before := storedTask(t, h, task.ID)
		auditBefore := len(h.auditEvents(t, task.ID))
		if err := h.store.RBAC().SetAgentPermissionGrants(t.Context(), testAgentID,
			[]domain.Permission{domain.PermissionPackageUpgrade}, testUserID, testNow); err != nil {
			t.Fatalf("set wrong agent permission: %v", err)
		}
		actor := resolvedAgentActor(t, h, testAgentID)
		_, err := h.engine.ReportTaskProgress(t.Context(), actor, app.TaskProgress{
			TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 10,
		})
		if !isPermissionDenied(err) {
			t.Fatalf("progress with wrong persisted permission = %v, want permission_denied", err)
		}
		requireStoredTaskUnchanged(t, h, before)
		requireTaskAttempts(t, h, task.ID, 1)
		if got := len(h.auditEvents(t, task.ID)); got != auditBefore {
			t.Fatalf("denied progress changed audit events: %d, want %d", got, auditBefore)
		}
	})
}
