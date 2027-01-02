package tasks

import (
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func admissibilitySnapshot(id string, taskID domain.TaskID, fingerprint string, status domain.TaskStatus,
	cutoff time.Time) domain.EvidenceSnapshot {
	return domain.EvidenceSnapshot{
		ID: id, TaskID: taskID, PlanFingerprint: fingerprint,
		Scope:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}},
		CutoffAt: cutoff,
		Items: []domain.EvidenceItem{{
			Kind: domain.EvidenceKindTaskRecord,
			Task: &domain.TaskEvidenceReference{
				TaskID: taskID, TaskType: domain.OperationSystemdRestart, Status: status,
				Attempt: 1, PlanFingerprint: fingerprint,
				CreatedAt: time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC),
			},
		}},
	}
}

func TestSnapshotAdmissibilitySeparatesFirstDecisionFromCorrectionWindow(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	task, err := domain.NewTask("task-1", domain.OperationSystemdRestart, contract.RiskLevelHigh,
		domain.Principal{Kind: contract.PrincipalKindUser, ID: "operator-1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	task.PlanFingerprint = "sha256:plan"
	task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}}
	unknown := admissibilitySnapshot("snapshot-unknown", task.ID, task.PlanFingerprint,
		contract.TaskStatusUnknown, now)
	if refusal := snapshotAdmissibility(unknown, *task, 1, false, nil, nil); refusal != "" {
		t.Fatalf("first decision with unknown snapshot = %q", refusal)
	}
	nonUnknown := admissibilitySnapshot("snapshot-running", task.ID, task.PlanFingerprint,
		contract.TaskStatusRunning, now)
	if refusal := snapshotAdmissibility(nonUnknown, *task, 1, false, nil, nil); refusal != "evidence_snapshot_status_mismatch" {
		t.Fatalf("first decision with running snapshot = %q", refusal)
	}
	previous := persistence.TaskReconciliation{ID: "reconciliation-1", EvidenceSnapshotID: unknown.ID}
	if refusal := snapshotAdmissibility(nonUnknown, *task, 1, true, &previous, nil); refusal != "evidence_snapshot_previous_missing" {
		t.Fatalf("correction without prior snapshot = %q", refusal)
	}
	if refusal := snapshotAdmissibility(unknown, *task, 1, true, &previous, &unknown); refusal != "" {
		t.Fatalf("correction re-citing previous snapshot = %q", refusal)
	}
	equalCutoff := admissibilitySnapshot("snapshot-equal", task.ID, task.PlanFingerprint,
		contract.TaskStatusUnknown, now)
	if refusal := snapshotAdmissibility(equalCutoff, *task, 1, true, &previous, &unknown); refusal != "evidence_snapshot_cutoff_not_extended" {
		t.Fatalf("correction with equal cutoff = %q", refusal)
	}
	newer := now.Add(time.Minute)
	newerMismatch := admissibilitySnapshot("snapshot-mismatch", task.ID, task.PlanFingerprint,
		contract.TaskStatusSucceeded, newer)
	if refusal := snapshotAdmissibility(newerMismatch, *task, 1, true, &previous, &unknown); refusal != "evidence_snapshot_status_mismatch" {
		t.Fatalf("correction with unrelated frozen status = %q", refusal)
	}
	newerUnknown := admissibilitySnapshot("snapshot-newer", task.ID, task.PlanFingerprint,
		contract.TaskStatusUnknown, newer)
	if refusal := snapshotAdmissibility(newerUnknown, *task, 1, true, &previous, &unknown); refusal != "" {
		t.Fatalf("correction with newer unknown window = %q", refusal)
	}
	newerMatching := admissibilitySnapshot("snapshot-matching", task.ID, task.PlanFingerprint,
		task.Status(), newer)
	if refusal := snapshotAdmissibility(newerMatching, *task, 1, true, &previous, &unknown); refusal != "" {
		t.Fatalf("correction with newer frozen task state = %q", refusal)
	}
}
