package tasks_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func accountDisable(t *testing.T, h *harness) func() error {
	t.Helper()
	ctx := t.Context()
	if err := h.store.Auth().SetRole(ctx, testUserID, domain.RoleOperator, testUserID, testNow); err != nil {
		t.Fatal(err)
	}
	admin := app.AuthContext{User: domain.User{
		ID: "99999999-9999-4999-8999-999999999999", Username: "administrator",
		Role: domain.RoleOwner, Status: domain.UserStatusActive, Scopes: []domain.ResourceScope{domain.InstanceScope()},
	}}
	if err := h.store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: admin.User.ID, Username: admin.User.Username, DisplayName: "Administrator",
		Status: persistence.UserStatusActive, CreatedAt: testNow, UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.Auth().SetRole(ctx, admin.User.ID, admin.User.Role, admin.User.ID, testNow); err != nil {
		t.Fatal(err)
	}
	if err := h.store.Auth().SetScopes(ctx, admin.User.ID, admin.User.Scopes); err != nil {
		t.Fatal(err)
	}
	disable := func(cfg authsvc.Config) func() error {
		service, err := authsvc.New(h.store, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return func() error {
			status := domain.UserStatusDisabled
			_, err := service.UpdateUser(ctx, admin, testUserID, app.UserPatchInput{Status: &status})
			return err
		}
	}
	err := disable(authsvc.Config{Clock: h.clock})()
	if problem, ok := app.AsAuthError(err); !ok || problem.Code != app.AuthCodeDependencyUnavailable {
		t.Fatalf("missing task revocation must fail closed: %v", err)
	}
	account, err := h.store.Users().GetUser(ctx, testUserID)
	if err != nil || account.Status != persistence.UserStatusActive {
		t.Fatalf("account changed without a task revoker: %v", err)
	}
	return disable(authsvc.Config{Clock: h.clock, RevokeUserTasksTx: h.engine.RevokeUserTasksTx})
}

func TestUserDisableRollsBackAndRetriesAllPages(t *testing.T) {
	t.Parallel()
	fault := &secondPageAuditFailure{}
	h := newHarnessWith(t, func(cfg *tasks.Config) {
		fault.AuditTxRecorder = cfg.AuditTx
		cfg.AuditTx = fault
	})
	want := seedRevocationBatch(t, h, persistence.MaxPageLimit+1)
	// Unlike a single Agent revocation, disabling the creator also cancels
	// the other node, group and instance jobs in this fixture.
	for id, status := range want {
		if status == contract.TaskStatusApproved {
			want[id] = contract.TaskStatusCancelled
		}
	}
	disable := accountDisable(t, h)
	events := h.events.Subscribe(t.Context())
	if err := disable(); err == nil || fault.calls != persistence.MaxPageLimit+1 {
		t.Fatalf("expected second-page rollback, got %v after %d calls", err, fault.calls)
	}
	select {
	case event := <-events:
		t.Fatalf("uncommitted event for %s", event.TaskID)
	default:
	}
	checkRevocationBatch(t, h, want, false)
	checkIdentity := func(active bool) {
		t.Helper()
		account, err := h.store.Users().GetUser(t.Context(), testUserID)
		if err != nil || (account.Status == persistence.UserStatusActive) != active {
			t.Fatalf("wrong account status %s: %v", account.Status, err)
		}
		for _, id := range []string{testAgentID, testOtherAgent} {
			agent, err := h.store.Agents().GetAgentIdentity(t.Context(), id)
			if err != nil || agent.IsActive() != active {
				t.Fatalf("wrong Agent status %s: %v", agent.Status(), err)
			}
		}
	}
	checkIdentity(true)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 2 {
		wg.Go(func() {
			<-start
			if err := disable(); err != nil {
				t.Errorf("retry disable: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()
	checkIdentity(false)
	checkRevocationBatch(t, h, want, true)
	select {
	case <-events:
	default:
		t.Fatal("no event for committed revocations")
	}
}

// Force the administrative write between the initial read and the task write.
type disableBeforeWrite struct {
	tasks.TransactionRunner
	disable func() error
}

func (r *disableBeforeWrite) WriteTx(ctx context.Context, fn func(context.Context, persistence.Repositories) error) error {
	if r.disable != nil {
		disable := r.disable
		r.disable = nil
		if err := disable(); err != nil {
			return err
		}
	}
	return r.TransactionRunner.WriteTx(ctx, fn)
}

func TestUserDisableWinsStaleTaskWrites(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"submit", "claim"} {
		t.Run(action, func(t *testing.T) {
			runner := &disableBeforeWrite{}
			h := newHarnessWith(t, func(cfg *tasks.Config) {
				runner.TransactionRunner = cfg.Tx
				cfg.Tx = runner
			})
			h.insertPlan(t, testPlanID, "approved", "")
			if action == "claim" {
				h.submit(t, testPlanID)
			}
			runner.disable = accountDisable(t, h)
			var err error
			if action == "submit" {
				_, err = h.engine.SubmitTask(t.Context(), operator(), testPlanID, h.planFingerprint(t, testPlanID), "stale-submit")
			} else {
				_, err = h.engine.ClaimTask(t.Context(), agentActor(testAgentID), systemdClaim())
			}
			if problem, ok := app.AsAuthError(err); !ok || problem.Code != app.AuthCodePermissionDenied || runner.disable != nil {
				t.Fatalf("stale %s was not denied inside the write: %v", action, err)
			}
			task, err := h.store.Tasks().FindTaskByPlan(t.Context(), testPlanID)
			if action == "submit" {
				if !errors.Is(err, persistence.ErrNotFound) {
					t.Fatalf("disabled submitter bound a plan: %v", err)
				}
			} else if err != nil || task.Status() != contract.TaskStatusCancelled || task.ClaimedByAgentID != nil {
				t.Fatalf("disabled Agent obtained a lease: %s, %v", task.Status(), err)
			}
		})
	}
}

func TestMissingTaskSubmitterIsDenied(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	caller := operator()
	caller.Principal.ID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	result, err := h.engine.SubmitTask(t.Context(), caller, testPlanID, h.planFingerprint(t, testPlanID), "missing-principal")
	if problem, ok := app.AsAuthError(err); !ok || problem.Code != app.AuthCodePermissionDenied || result.Value.ID != "" {
		t.Fatalf("expected denial for missing account, got %v", err)
	}
}
