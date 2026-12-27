package tasks_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

type unknownCheckAudit struct {
	tasks.AuditTxRecorder
	fail bool
}

func (a *unknownCheckAudit) RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	saved, err := a.AuditTxRecorder.RecordTx(ctx, repos, event)
	if err == nil && a.fail && event.Action == domain.AuditActionTaskUnknownChecked {
		return domain.AuditEvent{}, errors.New("injected failure after recording an automatic check")
	}
	return saved, err
}

func TestAutomaticUnknownCheckRollbackAndContention(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	writer := &unknownCheckAudit{}
	h := newHarnessWith(t, func(cfg *tasks.Config) {
		writer.AuditTxRecorder = cfg.AuditTx
		cfg.AuditTx = writer
	})
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	task := h.submitUnknown(t, testPlanID)
	checkBudget := func(want int) {
		t.Helper()
		records, err := h.store.Tasks().ListReconciliations(ctx, task.ID)
		if err != nil || len(records) != want {
			t.Fatalf("got %d ledger rows, want %d: %v", len(records), want, err)
		}
		events := 0
		for _, event := range h.auditEvents(t, task.ID) {
			if event.Action == domain.AuditActionTaskUnknownChecked {
				events++
			}
		}
		if events != want {
			t.Fatalf("got %d automatic audit events, want %d", events, want)
		}
	}
	writer.fail = true
	if n, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err == nil || n != 0 {
		t.Fatalf("failed audit committed %d checks: %v", n, err)
	}
	checkBudget(0)
	writer.fail = false
	for range domain.MaxAutomaticUnknownChecks - 1 {
		if n, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err != nil || n != 1 {
			t.Fatalf("preparing final check: count %d, error %v", n, err)
		}
	}

	// Competing sweeps have a single remaining slot across all writers.
	type result struct {
		count int
		err   error
	}
	const workers = 4
	start := make(chan struct{})
	done := make(chan result, workers)
	for range workers {
		go func() {
			<-start
			n, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now())
			done <- result{n, err}
		}()
	}
	close(start)
	total := 0
	for range workers {
		got := <-done
		if got.err != nil {
			t.Errorf("concurrent sweep: %v", got.err)
		}
		total += got.count
	}
	if total != 1 {
		t.Fatalf("recorded %d final checks, want one", total)
	}
	checkBudget(domain.MaxAutomaticUnknownChecks)
}
