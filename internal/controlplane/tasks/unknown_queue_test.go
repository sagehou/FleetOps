package tasks_test

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
)

// TestAutomaticUnknownQueueSkipsExhausted proves the automatic unknown sweep filters tasks whose
// automatic check budget is spent before applying the batch limit, while manual unresolved
// decisions never consume that budget.
func TestAutomaticUnknownQueueSkipsExhausted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)

	const (
		exhaustedCount = tasks.SweepBatch + 2
		openTaskID     = "20000000-0000-4000-8000-000000000001"
		manualTaskID   = "20000000-0000-4000-8000-000000000002"
	)
	type fixture struct {
		id        string
		updatedAt time.Time
		automatic int
		manual    int
	}
	base := h.clock.Now().UTC()
	fixtures := make([]fixture, 0, exhaustedCount+2)
	// More than one full SweepBatch of old unknown tasks have spent their automatic budget.
	for i := 0; i < exhaustedCount; i++ {
		fixtures = append(fixtures, fixture{
			id:        fmt.Sprintf("10000000-0000-4000-8000-%012d", i+1),
			updatedAt: base.Add(-72*time.Hour + time.Duration(i)*time.Second),
			automatic: domain.MaxAutomaticUnknownChecks,
		})
	}
	// The two open tasks are newer than every exhausted row. Both share updated_at and are
	// inserted in descending id order, so the stable order must fall back to the id tie-break.
	// The lower-id task has two automatic checks plus one manual unresolved record; the
	// higher-id task has three manual unresolved records and no automatic checks.
	openAt := base.Add(-2 * time.Hour)
	fixtures = append(fixtures,
		fixture{
			id:        manualTaskID,
			updatedAt: openAt,
			manual:    domain.MaxAutomaticUnknownChecks,
		},
		fixture{
			id:        openTaskID,
			updatedAt: openAt,
			automatic: domain.MaxAutomaticUnknownChecks - 1,
			manual:    1,
		},
	)

	stamp := func(instant time.Time) string {
		return instant.UTC().Format("2006-01-02T15:04:05.000000000Z")
	}
	err := h.store.Database().WriteTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		nextReconciliationID := 1
		for _, item := range fixtures {
			at := stamp(item.updatedAt)
			if _, err := tx.ExecContext(ctx, `INSERT INTO tasks
				(id, type, risk, status, created_by_kind, created_by_id, unknown_reason,
				 created_at, updated_at)
				VALUES (?, 'systemd.unit.restart', 'high', 'unknown', 'user', ?, ?, ?, ?)`,
				item.id, testUserID, "unanswered_while_running", at, at); err != nil {
				return fmt.Errorf("insert task %s: %w", item.id, err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO task_attempts
				(task_id, attempt, agent_id, claimed_at, lease_expires_at)
				VALUES (?, 1, ?, ?, ?)`,
				item.id, testAgentID, stamp(item.updatedAt.Add(-time.Minute)), at); err != nil {
				return fmt.Errorf("insert attempt for %s: %w", item.id, err)
			}
			for sequence := 1; sequence <= item.automatic+item.manual; sequence++ {
				kind := "automatic"
				reason := "automatic_evidence_missing"
				evidence := ""
				actorKind := "service"
				actorID := "task_engine"
				actorRole := ""
				var stepUpMethod, stepUpAt any
				if sequence > item.automatic {
					kind = "manual"
					reason = "manual_unresolved_fixture"
					evidence = "snapshot-" + item.id
					actorKind = "user"
					actorID = testUserID
					actorRole = "owner"
					stepUpMethod = "totp"
					stepUpAt = at
				}
				reconciliationID := fmt.Sprintf("30000000-0000-4000-8000-%012d", nextReconciliationID)
				nextReconciliationID++
				if _, err := tx.ExecContext(ctx, `INSERT INTO task_reconciliations
					(id, task_id, sequence, kind, decision, from_status, to_status, attempt,
					 evidence_snapshot_id, correction, supersedes, reason, actor_kind, actor_id,
					 actor_role, step_up_method, step_up_at, created_at)
					VALUES (?, ?, ?, ?, 'unresolved', 'unknown', 'unknown', 1, ?, 0, '', ?, ?, ?, ?, ?, ?, ?)`,
					reconciliationID, item.id, sequence, kind, evidence, reason, actorKind,
					actorID, actorRole, stepUpMethod, stepUpAt, at); err != nil {
					return fmt.Errorf("insert reconciliation %d for %s: %w", sequence, item.id, err)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("insert unknown queue fixture: %v", err)
	}

	got, err := h.store.Tasks().UnknownTasks(ctx, tasks.SweepBatch)
	if err != nil {
		t.Fatalf("list unknown tasks: %v", err)
	}
	want := []string{openTaskID, manualTaskID}
	if len(got) != len(want) {
		t.Fatalf("unknown candidates = %d, want %d (exhausted rows must not fill the batch)", len(got), len(want))
	}
	for i, id := range want {
		if got[i].ID != id {
			t.Fatalf("candidate %d = %s, want %s", i, got[i].ID, id)
		}
	}
	limited, err := h.store.Tasks().UnknownTasks(ctx, 1)
	if err != nil {
		t.Fatalf("list limited unknown tasks: %v", err)
	}
	if len(limited) != 1 || limited[0].ID != openTaskID {
		t.Fatalf("limited unknown candidates = %d, want one task %s", len(limited), openTaskID)
	}

	checked, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now())
	if err != nil {
		t.Fatalf("sweep unknown outcomes: %v", err)
	}
	if checked != len(want) {
		t.Fatalf("automatic checks recorded = %d, want %d", checked, len(want))
	}
	remaining, err := h.store.Tasks().UnknownTasks(ctx, tasks.SweepBatch)
	if err != nil {
		t.Fatalf("list unknown tasks after sweep: %v", err)
	}
	if len(remaining) != 1 || remaining[0].ID != manualTaskID {
		t.Fatalf("unknown candidates after sweep = %d, want one task %s", len(remaining), manualTaskID)
	}
}
