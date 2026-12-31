package tasks

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// sweepFixture builds a Service over a real migrated database.
//
// These tests exercise expireBatch's resilience, which is separable from storage: the batch takes
// the candidate list and the per-row transition as arguments, so a per-row failure can be injected
// deterministically instead of by corrupting a row into a shape the schema would reject.
func sweepFixture(t *testing.T) *Service {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	service, err := New(Config{
		Store:   store,
		AuditTx: auditService,
		Tx:      store,
		ReadTx:  store,
		Clock:   fixedClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)},
	})
	if err != nil {
		t.Fatalf("build service: %v", err)
	}
	return service
}

// TestExpireBatchContinuesPastAFailingRow is the regression guard for a bug that could stop the
// whole engine.
//
// The sweep used to return on the first per-row error, and both callers returned on any error, so a
// single row that could not transition stopped every other lease *and* the entire TTL pass. One
// stuck task froze all expiry, permanently. The contract this test pins is that failures are
// collected, the remaining rows are still processed, and the caller is told at the end.
func TestExpireBatchContinuesPastAFailingRow(t *testing.T) {
	t.Parallel()
	service := sweepFixture(t)
	now := service.Now()

	rows := []domain.Task{
		sweepTask("11111111-1111-4111-8111-111111111111"),
		sweepTask("22222222-2222-4222-8222-222222222222"), // fails
		sweepTask("33333333-3333-4333-8333-333333333333"),
		sweepTask("44444444-4444-4444-8444-444444444444"), // already moved by another writer
		sweepTask("55555555-5555-4555-8555-555555555555"),
	}
	var applied []domain.TaskID
	swept, err := service.expireBatch(context.Background(), now, "lease",
		func(task domain.Task) (domain.Task, *domain.AgentIdentityID, error) {
			switch task.ID {
			case rows[1].ID:
				return domain.Task{}, nil, errors.New("this row cannot transition")
			case rows[3].ID:
				return domain.Task{}, nil, persistence.ErrConflict
			default:
				applied = append(applied, task.ID)
				return task, nil, nil
			}
		},
		func(context.Context, domain.Timestamp) ([]domain.Task, error) { return rows, nil },
	)

	// Every healthy row was still swept, including the one after the failure.
	if len(swept) != 3 {
		t.Fatalf("swept = %d, want 3", len(swept))
	}
	if len(applied) != 3 {
		t.Fatalf("applied = %d rows, want 3: a failing row must not stop the pass", len(applied))
	}
	if applied[0] != rows[0].ID || applied[1] != rows[2].ID || applied[2] != rows[4].ID {
		t.Fatalf("applied = %v, want the healthy rows in order", applied)
	}
	// The failure is still reported, so the caller does not lose the signal.
	if err == nil {
		t.Fatalf("a per-row failure must be reported to the caller")
	}
	if errors.Is(err, persistence.ErrConflict) {
		t.Fatalf("a concurrent skip must not be reported as a failure: %v", err)
	}
}

// TestExpireBatchTreatsAlreadyMovedRowsAsSkipped proves a concurrent winner is not an error.
//
// Another writer moving the row between the read and the update is normal contention, not a fault:
// the next pass reads the new state. Counting it as a failure would turn routine concurrency into
// alarming log lines.
func TestExpireBatchTreatsAlreadyMovedRowsAsSkipped(t *testing.T) {
	t.Parallel()
	service := sweepFixture(t)
	swept, err := service.expireBatch(context.Background(), service.Now(), "ttl",
		func(domain.Task) (domain.Task, *domain.AgentIdentityID, error) {
			return domain.Task{}, nil, persistence.ErrConflict
		},
		func(context.Context, domain.Timestamp) ([]domain.Task, error) {
			return []domain.Task{sweepTask("66666666-6666-4666-8666-666666666666")}, nil
		},
	)
	if err != nil {
		t.Fatalf("a row moved by another writer must not be reported as a failure: %v", err)
	}
	if len(swept) != 0 {
		t.Fatalf("swept = %d, want 0", len(swept))
	}
}

// TestLeaseExpiryTransitionMatchesTheDeclaredTable pins the per-state edges.
//
// Every trigger returned here must be a transition the frozen machine actually declares, so a state
// that gains or loses an edge fails this test instead of failing at 3am inside a sweep.
func TestLeaseExpiryTransitionMatchesTheDeclaredTable(t *testing.T) {
	t.Parallel()
	for _, status := range []domain.TaskStatus{
		contract.TaskStatusClaimed,
		contract.TaskStatusRunning,
		contract.TaskStatusCancelling,
	} {
		trigger, reason, ok := leaseExpiryTransition(status)
		if !ok {
			t.Fatalf("%q must have a declared lease-expiry transition", status)
		}
		if reason == "" {
			t.Fatalf("%q must record a stable reason", status)
		}
		if !contract.TaskLifecycleCanTransition(status, trigger) {
			t.Fatalf("%s + %q is not a declared transition", status, trigger)
		}
	}
	// A state that is not a lease-expiry candidate is refused rather than defaulted, so an unknown
	// status cannot silently apply some other edge.
	for _, status := range []domain.TaskStatus{
		contract.TaskStatusQueued,
		contract.TaskStatusApproved,
		contract.TaskStatusSucceeded,
		contract.TaskStatusUnknown,
	} {
		if _, _, ok := leaseExpiryTransition(status); ok {
			t.Fatalf("%q must not have a lease-expiry transition", status)
		}
	}
	// The running edge is `outcome_uncertain`, not `lease_expired`: the contract declares no
	// `running` + `lease_expired` transition, and applying it was the bug.
	if _, _, ok := leaseExpiryTransition(contract.TaskStatusRunning); !ok {
		t.Fatalf("running must expire")
	}
	trigger, _, _ := leaseExpiryTransition(contract.TaskStatusRunning)
	if trigger != "outcome_uncertain" {
		t.Fatalf("running expiry trigger = %q, want outcome_uncertain", trigger)
	}
}

// sweepTask builds a minimal task for the batch tests.
func sweepTask(id domain.TaskID) domain.Task {
	return domain.Task{ID: id, Type: domain.OperationSystemdRestart,
		CreatedAt: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
}

// fixedClock is a frozen clock.
type fixedClock struct{ now time.Time }

// Now implements domain.Clock.
func (c fixedClock) Now() domain.Timestamp { return c.now.UTC() }
