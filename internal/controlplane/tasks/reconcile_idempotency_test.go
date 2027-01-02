package tasks_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

func TestUnknownReconciliationIdempotencyReplayAndConflict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	task := h.submitUnknown(t, testPlanID)
	snapshot := collectEvidence(t, h, newEvidenceService(t, h), task)
	owner := steppedUpOwner(h.clock.Now())
	resolution := app.ReconciliationResolution{
		Outcome: domain.TaskOutcomeSucceeded, Evidence: snapshot.ID,
		Note: "verified host receipt", IdempotencyKey: "reconcile-key-1",
	}
	first, err := h.engine.ReconcileUnknownIdempotent(ctx, owner, task.ID, resolution)
	if err != nil || first.Replayed || first.Value.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("first reconcile = %+v err=%v", first, err)
	}
	replay, err := h.engine.ReconcileUnknownIdempotent(ctx, owner, task.ID, resolution)
	if err != nil || !replay.Replayed || replay.Value.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("replay = %+v err=%v", replay, err)
	}
	records, err := h.store.Tasks().ListReconciliations(ctx, task.ID)
	if err != nil || len(records) != 1 {
		t.Fatalf("records after replay = %v err=%v, want 1", records, err)
	}
	conflict := resolution
	conflict.Note = "different note"
	_, err = h.engine.ReconcileUnknownIdempotent(ctx, owner, task.ID, conflict)
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeIdempotencyConflict {
		t.Fatalf("conflict error = %v, want idempotency_conflict", err)
	}
	history, err := h.engine.ListReconciliations(ctx, owner, task.ID)
	if err != nil || len(history) != 1 || history[0].IdempotencyKey != "reconcile-key-1" {
		t.Fatalf("history = %+v err=%v", history, err)
	}
}

func TestUnknownReconciliationIdempotencyConcurrentAndSubjects(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	task := h.submitUnknown(t, testPlanID)
	snapshot := collectEvidence(t, h, newEvidenceService(t, h), task)
	owner := steppedUpOwner(h.clock.Now())
	resolution := app.ReconciliationResolution{
		Outcome: domain.TaskOutcomeSucceeded, Evidence: snapshot.ID,
		Note: "concurrent receipt", IdempotencyKey: "reconcile-concurrent-1",
	}
	type outcome struct {
		replayed bool
		err      error
	}
	results := make(chan outcome, 2)
	var wg sync.WaitGroup
	for index := 0; index < 2; index++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := h.engine.ReconcileUnknownIdempotent(ctx, owner, task.ID, resolution)
			results <- outcome{replayed: result.Replayed, err: err}
		}()
	}
	wg.Wait()
	close(results)
	replays := 0
	for result := range results {
		if result.err != nil {
			t.Fatalf("concurrent reconcile error: %v", result.err)
		}
		if result.replayed {
			replays++
		}
	}
	if replays != 1 {
		t.Fatalf("concurrent replays = %d, want exactly one", replays)
	}
	records, err := h.store.Tasks().ListReconciliations(ctx, task.ID)
	if err != nil || len(records) != 1 {
		t.Fatalf("records after concurrent replay = %d err=%v", len(records), err)
	}
	// Agent and Service principals cannot read the human reconciliation history.
	for _, principal := range []domain.Principal{
		{Kind: contract.PrincipalKindAgent, ID: "33333333-3333-4333-8333-333333333333"},
		{Kind: contract.PrincipalKindService, ID: "service-worker"},
	} {
		actor := app.Actor{Principal: principal, Permissions: []domain.Permission{domain.PermissionTasksRead}, Scopes: []domain.ResourceScope{domain.InstanceScope()}}
		if _, err := h.engine.ListReconciliations(ctx, actor, task.ID); err == nil {
			t.Fatalf("principal %q read reconciliation history", principal.Kind)
		}
	}
}
