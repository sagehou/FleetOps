package tasks_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/resourcegraph"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

type driftAudit struct {
	tasks.AuditTxRecorder
	failAfter string
}

func (a *driftAudit) RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	saved, err := a.AuditTxRecorder.RecordTx(ctx, repos, event)
	if err == nil && event.Action == a.failAfter {
		return domain.AuditEvent{}, errors.New("injected failure after audit append")
	}
	return saved, err
}

func approveDriftPlan(t *testing.T, h *harness, plan domain.Plan) {
	t.Helper()
	_, err := h.engine.DecideApproval(context.Background(), planApprover(testNow), plan.ID, domain.DecisionRequest{
		Approve: true, ExpectedFingerprint: plan.Fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func checkDriftState(t *testing.T, h *harness, id domain.PlanID, invalid bool) {
	t.Helper()
	ctx := context.Background()
	plan, err := h.store.Plans().GetPlan(ctx, id)
	if err != nil || plan.ApprovalID == nil || plan.TaskID != nil {
		t.Fatalf("expected unbound plan with approval: %v", err)
	}
	approval, err := h.store.Plans().GetApproval(ctx, *plan.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	wantPlan, wantApproval := contract.PlanStatusApproved, contract.ApprovalStatusGranted
	if invalid {
		wantPlan, wantApproval = contract.PlanStatusInvalidated, contract.ApprovalStatusRevoked
	}
	if plan.Status != wantPlan || approval.Status != wantApproval {
		t.Fatalf("plan/approval = %s/%s, want %s/%s", plan.Status, approval.Status, wantPlan, wantApproval)
	}
	if _, err := h.store.Tasks().FindTaskByPlan(ctx, id); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("unexpected task lookup result: %v", err)
	}
}

func TestDryRunDriftRollbackAndRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	writer := &driftAudit{}
	h := newHarnessWith(t, func(cfg *tasks.Config) {
		writer.AuditTxRecorder = cfg.AuditTx
		cfg.AuditTx = writer
	})
	created, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("target-rollback"))
	if err != nil {
		t.Fatal(err)
	}
	plan := created.Value
	approveDriftPlan(t, h, plan)
	node, err := h.store.Nodes().GetNode(ctx, testNodeID)
	if err != nil {
		t.Fatal(err)
	}
	if err := node.ApplyTrigger("retired", testNow); err != nil {
		t.Fatal(err)
	}
	if err := h.store.Nodes().UpdateNodeStatus(ctx, node); err != nil {
		t.Fatal(err)
	}
	submit := func() error {
		_, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "target-retry")
		return err
	}
	before := len(auditEventsForPlan(t, h, plan.ID))
	writer.failAfter = domain.AuditActionPlanExecutionRefused
	if err := submit(); !isAuthCode(err, app.AuthCodeDependencyUnavailable) {
		t.Fatalf("failed denial audit: %v", err)
	}
	checkDriftState(t, h, plan.ID, false)
	if len(auditEventsForPlan(t, h, plan.ID)) != before {
		t.Fatal("partial audit survived rollback")
	}
	writer.failAfter = ""
	if err := submit(); !isAuthCode(err, app.AuthCodePreconditionFailed) {
		t.Fatalf("retry: %v", err)
	}
	checkDriftState(t, h, plan.ID, true)
	if !hasAuditReason(t, h, plan.ID, "plan_target_drift") {
		t.Fatal("missing target drift audit")
	}

	path := h.store.Path()
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             path,
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	h.store = store
	recorder, err := audit.New(audit.Config{Store: store, Clock: h.clock})
	if err != nil {
		t.Fatal(err)
	}
	h.engine, err = tasks.New(tasks.Config{Store: store, Tx: store, ReadTx: store, Clock: h.clock, AuditTx: recorder})
	if err != nil {
		t.Fatal(err)
	}
	if err := submit(); !isAuthCode(err, app.AuthCodePlanNotExecutable) {
		t.Fatalf("restart replay: %v", err)
	}
	checkDriftState(t, h, plan.ID, true)
}

func TestDryRunSupersessionRevokesGrantAtomically(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	writer := &driftAudit{}
	h := newHarnessWith(t, func(cfg *tasks.Config) {
		writer.AuditTxRecorder = cfg.AuditTx
		cfg.AuditTx = writer
	})
	first, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("original-plan"))
	if err != nil {
		t.Fatal(err)
	}
	approveDriftPlan(t, h, first.Value)
	next := packagePlanInput("replacement-plan", "1.2", "nginx")
	writer.failAfter = domain.AuditActionPlanSuperseded
	if _, err := h.engine.CreatePlan(ctx, planCreator(), next); err == nil {
		t.Fatal("supersession survived an audit failure")
	}
	checkDriftState(t, h, first.Value.ID, false)
	writer.failAfter = ""
	second, err := h.engine.CreatePlan(ctx, planCreator(), next)
	if err != nil || second.Replayed || second.Value.Fingerprint == first.Value.Fingerprint {
		t.Fatalf("replacement: %v", err)
	}
	checkDriftState(t, h, first.Value.ID, true)
	if !containsAction(auditActionsForPlan(t, h, first.Value.ID), domain.AuditActionApprovalRevoked) {
		t.Fatal("missing supersession approval revocation")
	}
}

type unavailableImpact struct{ tasks.ImpactAnalyzer }

func (unavailableImpact) VerifyImpactComplete(context.Context, app.Actor, app.ImpactRequest) (domain.ImpactSnapshot, error) {
	return domain.ImpactSnapshot{}, app.NewAuthError(app.AuthCodeDependencyUnavailable, "analysis unavailable")
}

func (unavailableImpact) VerifyImpactCompleteForTask(context.Context, app.Actor, app.ImpactRequest) (domain.ImpactSnapshot, error) {
	return domain.ImpactSnapshot{}, app.NewAuthError(app.AuthCodeDependencyUnavailable, "analysis unavailable")
}

func TestDryRunInconclusiveChecksPreserveApproval(t *testing.T) {
	t.Parallel()
	h := newHarnessWith(t, func(cfg *tasks.Config) {
		graph, err := resourcegraph.New(resourcegraph.Config{Store: cfg.Store, Clock: cfg.Clock})
		if err != nil {
			t.Fatal(err)
		}
		cfg.Impact = unavailableImpact{graph}
	})
	seedDryRunGraph(t, h)
	ctx := context.Background()
	created, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("impact-outage"))
	if err != nil {
		t.Fatal(err)
	}
	plan := created.Value
	approveDriftPlan(t, h, plan)
	narrow := planCreator()
	narrow.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}}
	if _, err := h.engine.SubmitTask(ctx, narrow, plan.ID, plan.Fingerprint, "narrow-submit"); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("narrow scope: %v", err)
	}
	if _, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, "sha256:wrong", "wrong-submit"); !isAuthCode(err, app.AuthCodePlanFingerprintMismatch) {
		t.Fatalf("wrong fingerprint: %v", err)
	}
	if _, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "outage-submit"); !isAuthCode(err, app.AuthCodeDependencyUnavailable) {
		t.Fatalf("unavailable analysis: %v", err)
	}
	checkDriftState(t, h, plan.ID, false)
}

// Both callers finish their checks before either acquires the SQLite writer.
type driftBarrier struct {
	tasks.TransactionRunner
	ready   chan struct{}
	release chan struct{}
}

func (b *driftBarrier) WriteTx(ctx context.Context, fn func(context.Context, persistence.Repositories) error) error {
	if b.ready != nil {
		select {
		case b.ready <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-b.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return b.TransactionRunner.WriteTx(ctx, fn)
}

func TestDryRunConcurrentOverrideAndDrift(t *testing.T) {
	for _, mode := range []string{"drift", "unchanged"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			barrier := &driftBarrier{}
			h := newHarnessWith(t, func(cfg *tasks.Config) {
				graph, err := resourcegraph.New(resourcegraph.Config{Store: cfg.Store, Clock: cfg.Clock})
				if err != nil {
					t.Fatal(err)
				}
				cfg.Impact = graph
				barrier.TransactionRunner = cfg.Tx
				cfg.Tx = barrier
			})
			seedDryRunGraph(t, h)
			plan := blockedCriticalPlan(t, h, mode)
			approveDriftPlan(t, h, plan)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, err := h.engine.GrantEmergencyOverride(ctx, steppedUpOwner(testNow), plan.ID, domain.EmergencyOverride{
				PlanID: plan.ID, PlanFingerprint: plan.Fingerprint,
				Reason:                 "owner reviewed the exact unverified dependency before the reboot",
				ClearedRelationshipIDs: domain.BlockingRelationshipIDs(plan.Impact),
			})
			if err != nil {
				t.Fatal(err)
			}
			if mode == "drift" {
				node, err := h.store.Nodes().GetNode(ctx, testNodeID)
				if err != nil {
					t.Fatal(err)
				}
				if err := node.ApplyTrigger("retired", testNow); err != nil {
					t.Fatal(err)
				}
				if err := h.store.Nodes().UpdateNodeStatus(ctx, node); err != nil {
					t.Fatal(err)
				}
			}

			barrier.ready = make(chan struct{}, 2)
			barrier.release = make(chan struct{})
			type result struct {
				task app.IdempotentResult[domain.Task]
				err  error
			}
			done := make(chan result, 2)
			for range 2 {
				go func() {
					task, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "concurrent-override")
					done <- result{task, err}
				}()
			}
			for range 2 {
				select {
				case <-barrier.ready:
				case early := <-done:
					t.Fatalf("submission returned before write: %v", early.err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			close(barrier.release)
			first, second := <-done, <-done
			counts := make(map[string]int)
			for _, action := range auditActionsForPlan(t, h, plan.ID) {
				counts[action]++
			}
			if mode == "drift" {
				for _, response := range []result{first, second} {
					if !isAuthCode(response.err, app.AuthCodePreconditionFailed) {
						t.Fatalf("drift not refused: %v", response.err)
					}
				}
				checkDriftState(t, h, plan.ID, true)
				if counts[domain.AuditActionApprovalRevoked] != 1 || counts[domain.AuditActionPlanInvalidated] != 1 ||
					counts[domain.AuditActionPlanExecutionRefused] != 2 || counts[domain.AuditActionPlanOverrideUsed] != 0 {
					t.Fatalf("unexpected drift audit counts: %v", counts)
				}
				return
			}
			if first.err != nil || second.err != nil || first.task.Value.ID == "" ||
				first.task.Value.ID != second.task.Value.ID || first.task.Replayed == second.task.Replayed {
				t.Fatalf("expected one task and one replay: %v / %v", first.err, second.err)
			}
			if counts[domain.AuditActionPlanOverrideUsed] != 1 || counts[domain.AuditActionTaskCreated] != 1 {
				t.Fatalf("unexpected binding audit counts: %v", counts)
			}
		})
	}
}
