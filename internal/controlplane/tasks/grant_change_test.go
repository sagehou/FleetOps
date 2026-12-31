package tasks_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func seedGrantChange(t *testing.T, h *harness) {
	t.Helper()
	ctx := t.Context()
	clearTestUserCustomRoles(t, h)
	if err := h.store.Auth().SetRole(ctx, testUserID, domain.RoleAdmin, testUserID, testNow); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{testAgentID, testOtherAgent} {
		if err := h.store.RBAC().SetAgentPermissionGrants(ctx, id, []domain.Permission{domain.PermissionSystemdUnitWrite}, testUserID, testNow); err != nil {
			t.Fatal(err)
		}
		if err := h.store.RBAC().SetAgentScopeGrants(ctx, id, []domain.ResourceScope{domain.InstanceScope()}, testUserID, testNow); err != nil {
			t.Fatal(err)
		}
	}
}

// Both Agents cover instance work. Only the first Agent covers the group.
// Losing the first Agent must preserve the instance job and the other node.
func TestGrantChangeRevokesOnlyLastExecutorAcrossPages(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fault := &secondPageAuditFailure{}
	h := newHarnessWith(t, func(cfg *tasks.Config) {
		fault.AuditTxRecorder = cfg.AuditTx
		cfg.AuditTx = fault
	})
	seedGrantChange(t, h)
	const count = persistence.MaxPageLimit + 1
	want := seedRevocationBatch(t, h, count)
	want[fmt.Sprintf("abcd0000-0000-4000-8000-%012d", count+1)] = contract.TaskStatusCancelled
	events := h.events.Subscribe(ctx)
	var notify func()
	change := func() error {
		notify = nil
		return h.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
			var err error
			notify, err = h.engine.ChangeGrantsTx(ctx, repos, func() error {
				return repos.Agents().SetAgentCapabilities(ctx, testAgentID, nil, testUserID, testNow)
			})
			return err
		})
	}
	if err := change(); err == nil || notify != nil || fault.calls != count {
		t.Fatalf("second-page rollback: calls=%d err=%v", fault.calls, err)
	}
	checkRevocationBatch(t, h, want, false)
	agent, err := h.store.Agents().GetAgentIdentity(ctx, testAgentID)
	if err != nil || len(agent.Capabilities) != 1 {
		t.Fatalf("capability was not rolled back: %v", err)
	}
	if err := change(); err != nil || notify == nil {
		t.Fatalf("retry failed: %v", err)
	}
	checkRevocationBatch(t, h, want, true)
	select {
	case <-events:
		t.Fatal("published before the caller confirmed commit")
	default:
	}
	notify()
	select {
	case <-events:
	default:
		t.Fatal("no notification after commit")
	}
	if err := change(); err != nil || notify != nil {
		t.Fatalf("idempotent retry changed work: %v", err)
	}
	setStoredAgentCapabilities(t, h, contract.AgentCapabilityKindSystemdLifecycle)
	h = reopenClaimReplayHarness(t, h)
	checkRevocationBatch(t, h, want, true)
}

func TestGrantChangeStopsRunningAndCancelsClaimed(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	seedGrantChange(t, h)
	want := seedRevocationBatch(t, h, 2)
	const runningID = "abcd0000-0000-4000-8000-000000000000"
	for id, status := range want {
		if status != contract.TaskStatusCancelled {
			continue
		}
		_, err := h.store.Tasks().GrantClaim(ctx, persistence.TaskClaimRequest{
			AgentID: testAgentID, Now: testNow, LeaseExpiresAt: testNow.Add(time.Minute),
		}, id)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.engine.StartExecution(ctx, agentActor(testAgentID), runningID, 1); err != nil {
		t.Fatal(err)
	}
	want[runningID] = contract.TaskStatusCancelling
	want["abcd0000-0000-4000-8000-000000000003"] = contract.TaskStatusCancelled
	admin := adminActor()
	service := newAgentService(t, h)
	view, err := service.SetGrants(ctx, admin, testAgentID, app.AgentGrantInput{
		Permissions: []domain.Permission{},
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
	})
	if err != nil || len(view.EffectivePermissions) != 0 {
		t.Fatalf("commit revocation: %v", err)
	}
	checkRevocationBatch(t, h, want, true)
	before := storedTask(t, h, runningID)
	h.clock.Advance(time.Second)
	stop, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), app.TaskProgress{
		TaskID: runningID, AgentID: testAgentID, Attempt: 1, Progress: 88,
	})
	if err != nil || stop.Status() != contract.TaskStatusCancelling {
		t.Fatalf("missing stop signal: %v", err)
	}
	requireStoredTaskUnchanged(t, h, before)
}

func TestRoleChangeRevokesHostTasksInWriter(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	seedGrantChange(t, h)
	service, owner := grantManager(t, h)
	role, err := service.CreateRole(ctx, owner, app.RoleCreateInput{
		Name: "unit-writer", Permissions: []domain.Permission{domain.PermissionSystemdUnitWrite},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AssignCustomRole(ctx, owner, testUserID, role.ID, true); err != nil {
		t.Fatal(err)
	}
	want := seedRevocationBatch(t, h, 1)
	operatorRole := domain.RoleOperator
	if _, err := service.UpdateUser(ctx, owner, testUserID, app.UserPatchInput{Role: &operatorRole}); err != nil {
		t.Fatal(err)
	}
	checkRevocationBatch(t, h, want, false)
	if err := service.ArchiveRole(ctx, owner, role.ID); err != nil {
		t.Fatal(err)
	}
	for id, status := range want {
		if status == contract.TaskStatusApproved {
			want[id] = contract.TaskStatusCancelled
		}
	}
	checkRevocationBatch(t, h, want, true)
	admin := domain.RoleAdmin
	if _, err := service.UpdateUser(ctx, owner, testUserID, app.UserPatchInput{Role: &admin}); err != nil {
		t.Fatal(err)
	}
	h = reopenClaimReplayHarness(t, h)
	checkRevocationBatch(t, h, want, true)
	for _, id := range []string{testAgentID, testOtherAgent} {
		grants, err := h.store.RBAC().ListAgentPermissionGrants(ctx, id)
		if err != nil || len(grants) != 0 {
			t.Fatalf("role restoration resurrected Agent grants: %v, %v", grants, err)
		}
	}
}

func TestScopeClearRevokesAcrossPagesAndSurvivesRestart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	seedGrantChange(t, h)
	const count = persistence.MaxPageLimit + 1
	want := seedRevocationBatch(t, h, count)
	want[fmt.Sprintf("abcd0000-0000-4000-8000-%012d", count+1)] = contract.TaskStatusCancelled
	admin := adminActor()
	service := newAgentService(t, h)
	base, _, err := h.store.RBAC().AgentGrantVersion(ctx, testAgentID)
	if err != nil {
		t.Fatal(err)
	}
	clearRequest := app.AgentGrantInput{Scopes: []domain.ResourceScope{}, IdempotencyKey: "scope-01"}
	first, err := service.ReplaceGrants(ctx, admin, testAgentID, clearRequest, base)
	if err != nil || first.Replayed || len(first.Value.Scopes) != 0 || len(first.Value.Permissions) != 1 {
		t.Fatalf("clear scopes only: %v", err)
	}
	checkRevocationBatch(t, h, want, true)
	version, explicit, err := h.store.RBAC().AgentGrantVersion(ctx, testAgentID)
	if err != nil || !explicit {
		t.Fatalf("scope marker missing: %v", err)
	}
	h = reopenClaimReplayHarness(t, h)
	service = newAgentService(t, h)
	current, marked, err := h.store.RBAC().AgentGrantVersion(ctx, testAgentID)
	if err != nil || !marked || current != version {
		t.Fatalf("restart changed scope state: %v", err)
	}
	retry, err := service.ReplaceGrants(ctx, admin, testAgentID, clearRequest, base)
	if err != nil || !retry.Replayed || retry.Value.Version != version {
		t.Fatalf("restart lost idempotent response: %v", err)
	}
	var linked int
	err = h.store.Database().Reader().QueryRowContext(ctx, `
		SELECT count(*) FROM audit_events g JOIN audit_events t
		  ON json_extract(g.detail, '$.grant_change_id') = json_extract(t.detail, '$.grant_change_id')
		 WHERE g.action = ? AND json_extract(g.detail, '$.owner_id') = ?
		   AND json_extract(g.detail, '$.reason_code') = 'agent_grants_replaced'
		   AND json_extract(g.detail, '$.version_after') = ?
		   AND t.action = ? AND t.task_id IS NOT NULL`,
		domain.AuditActionAgentGrantsChanged, testUserID, version, domain.AuditActionTaskTransitioned).Scan(&linked)
	if err != nil || linked != count+1 {
		t.Fatalf("linked revocations after restart = %d, want %d: %v", linked, count+1, err)
	}
	actor, err := service.ResolveAgentActor(ctx, testAgentID)
	if err != nil || len(actor.Scopes) != 0 {
		t.Fatalf("restart restored the bound node: %v", err)
	}
	if _, err := service.SetGrants(ctx, admin, testAgentID, app.AgentGrantInput{Scopes: []domain.ResourceScope{domain.InstanceScope()}}); err != nil {
		t.Fatal(err)
	}
	checkRevocationBatch(t, h, want, true)
}

func grantManager(t *testing.T, h *harness) (*authsvc.Service, app.AuthContext) {
	t.Helper()
	ctx := t.Context()
	owner := app.AuthContext{User: domain.User{
		ID: "28900000-0000-4000-8000-000000000001", Username: "grant-owner",
		Role: domain.RoleOwner, Status: domain.UserStatusActive, Scopes: []domain.ResourceScope{domain.InstanceScope()},
	}}
	if err := h.store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: owner.User.ID, Username: owner.User.Username, DisplayName: "Grant Owner",
		Status: persistence.UserStatusActive, CreatedAt: testNow, UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.Auth().SetRole(ctx, owner.User.ID, owner.User.Role, owner.User.ID, testNow); err != nil {
		t.Fatal(err)
	}
	if err := h.store.Auth().SetScopes(ctx, owner.User.ID, owner.User.Scopes); err != nil {
		t.Fatal(err)
	}
	current, err := authsvc.CurrentUserGrants(ctx, h.store, owner.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	owner.User.Permissions = current.Permissions
	owner.EffectiveScopes = current.Scopes
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: h.store, Clock: h.clock})
	if err != nil {
		t.Fatal(err)
	}
	service, err := authsvc.New(h.store, authsvc.Config{Clock: h.clock, Audit: auditService, ChangeGrantsTx: h.engine.ChangeGrantsTx})
	if err != nil {
		t.Fatal(err)
	}
	return service, owner
}

func TestUserScopeRevocationAcrossPages(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fault := &secondPageAuditFailure{}
	h := newHarnessWith(t, func(cfg *tasks.Config) {
		fault.AuditTxRecorder = cfg.AuditTx
		cfg.AuditTx = fault
	})
	seedGrantChange(t, h)
	service, owner := grantManager(t, h)
	const count = persistence.MaxPageLimit + 1
	want := seedRevocationBatch(t, h, count)
	for id, state := range want {
		if state == contract.TaskStatusApproved {
			want[id] = contract.TaskStatusCancelled
		}
	}
	before, err := service.UserScopes(ctx, owner, testUserID)
	if err != nil || !domain.HasInstanceScope(before.Scopes) {
		t.Fatalf("missing original scope: %v", err)
	}
	head, err := h.store.Audit().AuditHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkRollback := func() {
		t.Helper()
		checkRevocationBatch(t, h, want, false)
		current, err := service.UserScopes(ctx, owner, testUserID)
		if err != nil || !domain.HasInstanceScope(current.Scopes) || current.Version != before.Version {
			t.Fatalf("failed revocation changed scopes: %+v %v", current, err)
		}
		got, err := h.store.Audit().AuditHead(ctx)
		if err != nil || got != head || grantRollbackAuditCount(t, h, domain.AuditActionUserUpdated, "") != 0 {
			t.Fatalf("failed scope replacement changed audit head: %+v %v", got, err)
		}
		_, err = h.store.Auth().GetIdempotency(ctx, owner.User.ID, "user.scopes/"+testUserID, auth.Digest("scope-05"))
		if !errors.Is(err, persistence.ErrNotFound) {
			t.Fatalf("rollback left a receipt: %v", err)
		}
	}
	restart := func() {
		t.Helper()
		h = reopenClaimReplayHarness(t, h)
		service, err = authsvc.New(h.store, authsvc.Config{Clock: h.clock, ChangeGrantsTx: h.engine.ChangeGrantsTx})
		if err != nil {
			t.Fatal(err)
		}
	}
	events := h.events.Subscribe(ctx)
	replace := func() (app.IdempotentResult[app.UserScopeSnapshot], error) {
		return service.ReplaceUserScopes(ctx, owner, testUserID, []domain.ResourceScope{}, before.Version, "scope-05")
	}
	if _, err := replace(); err == nil || fault.calls != count {
		t.Fatalf("expected second-page failure, calls=%d: %v", fault.calls, err)
	}
	select {
	case <-events:
		t.Fatal("scope rollback published a notification")
	default:
	}
	checkRollback()
	restart()
	checkRollback()
	first, err := replace()
	if err != nil || first.Replayed || first.Value.Version <= before.Version || len(first.Value.Scopes) != 0 {
		t.Fatalf("retry did not clear user scopes: %+v %v", first, err)
	}
	checkRevocationBatch(t, h, want, true)
	restart()
	current, err := service.UserScopes(ctx, owner, testUserID)
	if err != nil || len(current.Scopes) != 0 || current.Version != first.Value.Version {
		t.Fatalf("restart lost cleared user scope: %+v %v", current, err)
	}
	retry, err := replace()
	if err != nil || !retry.Replayed || retry.Value.Version != first.Value.Version {
		t.Fatalf("restart lost scope receipt: %+v %v", retry, err)
	}
	var linked int
	err = h.store.Database().Reader().QueryRowContext(ctx, `
		SELECT count(*) FROM audit_events u JOIN audit_events t
		  ON json_extract(u.detail, '$.grant_change_id') = json_extract(t.detail, '$.grant_change_id')
		 WHERE u.action = ? AND json_extract(u.detail, '$.user_id') = ?
		   AND json_extract(u.detail, '$.reason_code') = 'user_scopes_replaced'
		   AND json_extract(u.detail, '$.scope_count') = 0
		   AND json_extract(u.detail, '$.version_before') = ?
		   AND json_extract(u.detail, '$.version_after') = ?
		   AND t.action = ? AND t.task_id IS NOT NULL`,
		domain.AuditActionUserUpdated, testUserID, before.Version, current.Version, domain.AuditActionTaskTransitioned).Scan(&linked)
	if err != nil || linked != count+3 || grantRollbackAuditCount(t, h, domain.AuditActionUserUpdated, "") != 1 {
		t.Fatalf("account audit linked %d revocations: %v", linked, err)
	}
	if _, err := service.ReplaceUserScopes(ctx, owner, testUserID, before.Scopes, first.Value.Version, "scope-06"); err != nil {
		t.Fatal(err)
	}
	again, err := replace()
	if err != nil || !again.Replayed || again.Value.Version != first.Value.Version {
		t.Fatalf("lost original receipt: %+v %v", again, err)
	}
	current, err = service.UserScopes(ctx, owner, testUserID)
	if err != nil || !domain.HasInstanceScope(current.Scopes) {
		t.Fatalf("replay cleared newer grants: %v", err)
	}
	checkRevocationBatch(t, reopenClaimReplayHarness(t, h), want, true)
}

func TestRevocationStopOutcomeAfterRestart(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		outcome domain.TaskOutcome
		status  domain.TaskStatus
		trigger string
	}{
		{domain.TaskOutcomeCancelled, contract.TaskStatusCancelled, "stopped_at_checkpoint"},
		{domain.TaskOutcomeUnknown, contract.TaskStatusUnknown, "stop_unconfirmed"},
	} {
		t.Run(string(tc.outcome), func(t *testing.T) {
			ctx := t.Context()
			h := newHarness(t)
			seedGrantChange(t, h)
			h.insertPlan(t, testPlanID, "approved", "")
			task := h.submit(t, testPlanID)
			actor := resolvedAgentActor(t, h)
			if _, err := h.engine.ClaimTask(ctx, actor, systemdClaim()); err != nil {
				t.Fatal(err)
			}
			if _, err := h.engine.StartExecution(ctx, actor, task.ID, 1); err != nil {
				t.Fatal(err)
			}
			progress := app.TaskProgress{TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 20}
			h.clock.Advance(time.Second)
			if _, err := h.engine.ReportTaskProgress(ctx, actor, progress); err != nil {
				t.Fatal(err)
			}
			if _, err := newAgentService(t, h).SetGrants(ctx, adminActor(), testAgentID, app.AgentGrantInput{
				Permissions: []domain.Permission{},
				Scopes:      []domain.ResourceScope{domain.InstanceScope()},
			}); err != nil {
				t.Fatal(err)
			}

			h = reopenClaimReplayHarness(t, h)
			actor = resolvedAgentActor(t, h)
			pending := storedTask(t, h, task.ID)
			if pending.Status() != contract.TaskStatusCancelling || pending.CancellationRequested == nil ||
				pending.FinishedAt != nil || pending.Result != nil {
				t.Fatal("stop request must survive restart without claiming a host outcome")
			}
			h.clock.Advance(time.Second)
			progress.Progress++
			stop, err := h.engine.ReportTaskProgress(ctx, actor, progress)
			if err != nil || stop.Status() != contract.TaskStatusCancelling {
				t.Fatalf("missing stop signal after restart: %v", err)
			}
			requireStoredTaskUnchanged(t, h, pending)

			report := app.TaskResultReport{
				TaskID: task.ID, AgentID: testAgentID, Attempt: 1,
				Result: domain.TaskResult{Outcome: tc.outcome},
			}
			if _, err := h.engine.ReportTaskResult(ctx, actor, report); err != nil {
				t.Fatal(err)
			}
			final := storedTask(t, h, task.ID)
			if final.Status() != tc.status || final.Result == nil || final.Result.Outcome != tc.outcome {
				t.Fatalf("unexpected persisted stop outcome: %s", final.Status())
			}
			report.Result.Outcome = domain.TaskOutcomeSucceeded
			_, err = h.engine.ReportTaskResult(ctx, actor, report)
			if tc.status == contract.TaskStatusUnknown {
				if final.FinishedAt != nil || final.UnknownReason == "" || !isAuthCode(err, app.AuthCodeTaskUnknownOutcome) {
					t.Fatalf("unconfirmed stop must require reconciliation: %v", err)
				}
			} else if final.FinishedAt == nil || err != nil {
				t.Fatalf("confirmed stop must be terminal: %v", err)
			}
			requireStoredTaskUnchanged(t, h, final)
			var requests, outcomes int
			for _, event := range h.auditEvents(t, task.ID) {
				switch event.Detail["trigger"] {
				case "permission_revoked":
					requests++
				case tc.trigger:
					outcomes++
				}
			}
			if requests != 1 || outcomes != 1 {
				t.Fatalf("stop requests = %d, outcomes = %d", requests, outcomes)
			}
		})
	}
}
