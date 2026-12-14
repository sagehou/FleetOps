package tasks

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Unknown-outcome reconciliation (Issue #43).
//
// `unknown` is the state the Contract defines for "the side effect may or may not have happened".
// It is not a failure, so nothing in this file treats it as one:
//
//   - reporting another result is still refused (`task_unknown_outcome`);
//   - the automatic pass only re-reads stored evidence, is bounded, and never transitions;
//   - a human decision must cite a frozen evidence snapshot (#44), state a reason, and re-verify
//     MFA. "Confirmed not applied" is the only path to `failed`, and it is an explicit decision
//     with an operator behind it.
//
// The four confirmed decisions map onto the contract's four declared `unknown` edges. A fifth
// decision (`unresolved`) records that a human looked and could not confirm, and keeps the task
// `unknown`; the controller never invents a retry edge, because one Plan ID is one execution and
// re-execution requires a new plan and approval.

// ReconcileUnknown resolves one unknown outcome from evidence.
func (s *Service) ReconcileUnknown(ctx context.Context, actor app.Actor, taskID domain.TaskID,
	resolution app.ReconciliationResolution) (domain.Task, error) {
	if err := requireOperate(actor); err != nil {
		return domain.Task{}, err
	}
	if !actor.Principal.IsHuman() {
		return domain.Task{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"only a human principal may reconcile an unknown outcome")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return domain.Task{}, validationError("task_id", "a task id is required")
	}
	now := s.Now()
	if err := requireFreshStepUp(actor, now); err != nil {
		return domain.Task{}, err
	}
	decision, err := domain.DecisionForOutcome(resolution.Outcome)
	if err != nil {
		return domain.Task{}, validationError("outcome",
			"the resolution must be one of succeeded, failed, partially_succeeded, cancelled or unknown (unresolved)")
	}
	targetStatus, err := decision.TargetStatus()
	if err != nil {
		return domain.Task{}, validationError("outcome", err.Error())
	}
	trigger, err := decision.Trigger()
	if err != nil {
		return domain.Task{}, validationError("outcome", err.Error())
	}
	evidenceID := strings.TrimSpace(resolution.Evidence)
	if evidenceID == "" || len(evidenceID) > domain.MaxReconciliationEvidence {
		return domain.Task{}, validationError("evidence",
			"a frozen evidence snapshot id of at most 128 characters is required")
	}
	reason := strings.TrimSpace(resolution.Note)
	if reason == "" || len(reason) > domain.MaxReconciliationReason {
		return domain.Task{}, validationError("note",
			"a reconciliation reason of 1-512 characters is required")
	}

	task, err := s.store.Tasks().GetTask(ctx, taskID)
	if err != nil {
		return domain.Task{}, mapStoreError(err)
	}
	if err := s.authorizeTask(ctx, actor, task); err != nil {
		return domain.Task{}, err
	}
	if !domain.IsKnownReconciliationRole(actor.Role, task.Risk) {
		s.recordReconciliationRefusal(ctx, actor, task, "role_not_permitted")
		return domain.Task{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"only an Admin may reconcile Low/Medium/High outcomes and only an Owner may reconcile a Critical one")
	}
	if task.Status() != contract.TaskStatusUnknown {
		s.recordReconciliationRefusal(ctx, actor, task, "task_not_unknown")
		return domain.Task{}, app.NewAuthError(app.AuthCodeStateTransitionRejected,
			"only a task in the unknown state can be reconciled")
	}

	// The evidence package is not a free-form note: it must be the frozen #44 snapshot of this
	// task. GetSnapshot re-verifies the frozen content digest before returning it, so a tampered
	// snapshot is refused rather than cited as proof.
	snapshot, err := s.store.Evidence().GetSnapshot(ctx, evidenceID)
	switch {
	case errors.Is(err, persistence.ErrNotFound):
		s.recordReconciliationRefusal(ctx, actor, task, "evidence_snapshot_missing")
		return domain.Task{}, validationError("evidence",
			"the cited evidence snapshot does not exist; collect a frozen snapshot before reconciling")
	case err != nil:
		return domain.Task{}, mapStoreError(err)
	}
	if snapshot.TaskID != task.ID {
		s.recordReconciliationRefusal(ctx, actor, task, "evidence_snapshot_task_mismatch")
		return domain.Task{}, validationError("evidence",
			"the cited evidence snapshot documents a different task")
	}
	if task.PlanFingerprint != "" && snapshot.PlanFingerprint != "" &&
		snapshot.PlanFingerprint != task.PlanFingerprint {
		s.recordReconciliationRefusal(ctx, actor, task, "evidence_snapshot_fingerprint_mismatch")
		return domain.Task{}, validationError("evidence",
			"the cited evidence snapshot documents a different plan fingerprint")
	}

	var stored domain.Task
	err = s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		current, err := repos.Tasks().GetTask(ctx, task.ID)
		if err != nil {
			return err
		}
		if current.Status() != contract.TaskStatusUnknown {
			return persistence.ErrConflict
		}
		sequence, err := repos.Tasks().NextReconciliationSequence(ctx, current.ID)
		if err != nil {
			return err
		}
		reconciliationID, err := s.newID()
		if err != nil {
			return fmt.Errorf("generate reconciliation id: %w", err)
		}
		stepUpMethod := actor.StepUpMethod
		stepUpAt := actor.StepUpAt
		record := persistence.TaskReconciliation{
			ID:                 reconciliationID,
			TaskID:             current.ID,
			Sequence:           sequence,
			Kind:               "manual",
			Decision:           decision,
			FromStatus:         contract.TaskStatusUnknown,
			ToStatus:           targetStatus,
			EvidenceSnapshotID: evidenceID,
			Reason:             reason,
			ActorKind:          actor.Principal.Kind,
			ActorID:            actor.Principal.ID,
			ActorRole:          actor.Role,
			StepUpMethod:       &stepUpMethod,
			StepUpAt:           &stepUpAt,
			CreatedAt:          now,
		}
		if err := repos.Tasks().CreateReconciliation(ctx, record); err != nil {
			return err
		}
		if trigger != "" {
			previous := current.Status()
			if err := current.ApplyTrigger(trigger, now); err != nil {
				return fmt.Errorf("apply reconciliation: %w", err)
			}
			// The agent's unknown result stays readable; only its outcome is replaced by the
			// confirmed one. Replacing the whole result would delete the step evidence the
			// reconciliation was based on.
			if current.Result != nil {
				result := *current.Result
				result.Outcome = resolution.Outcome
				current.Result = &result
			} else {
				current.Result = &domain.TaskResult{Outcome: resolution.Outcome}
			}
			if err := repos.Tasks().SetTaskState(ctx, current, previous); err != nil {
				return err
			}
		}
		outcome := contract.AuditOutcomeSuccess
		if decision == domain.ReconciliationUnresolved {
			outcome = contract.AuditOutcomeUnknown
		}
		detail := map[string]any{
			"reconciliation_id":    reconciliationID,
			"reconciliation_kind":  "manual",
			"decision":             string(decision),
			"from":                 string(contract.TaskStatusUnknown),
			"to":                   string(targetStatus),
			"evidence_snapshot_id": evidenceID,
			"step_up_method":       string(actor.StepUpMethod),
			"step_up_at":           formatTimestamp(actor.StepUpAt),
			"reason_length":        len(reason),
			"sequence":             sequence,
			"needs_manual":         false,
		}
		if trigger != "" {
			detail["trigger"] = trigger
		}
		if current.UnknownReason != "" {
			detail["unknown_reason"] = current.UnknownReason
		}
		if err := s.recordAuditOutcome(ctx, repos, actor, domain.AuditActionTaskReconciled,
			outcome, current, nil, detail); err != nil {
			return err
		}
		stored = current
		return nil
	})
	switch {
	case errors.Is(err, persistence.ErrConflict):
		return domain.Task{}, app.NewAuthError(app.AuthCodeStateTransitionRejected,
			"the task left the unknown state while the resolution was being recorded")
	case err != nil:
		return domain.Task{}, mapStoreError(err)
	}
	return stored, nil
}

// SweepUnknownOutcomes performs the bounded automatic read-only check of unknown outcomes.
//
// The check is deliberately weak, and says so: the Control Plane has no channel to read the host
// back after an Agent vanished, so an automatic pass can only re-read the evidence it already
// holds. It therefore never changes a task state; it records one `unresolved` ledger row per
// bounded attempt and, once the budget is spent, stops so an operator has to decide. That is the
// honest implementation of "automatic, bounded, read-only; keep Unknown when it cannot confirm":
// inventing a conclusion here is exactly how an unknown gets silently turned into failed.
func (s *Service) SweepUnknownOutcomes(ctx context.Context, now domain.Timestamp) (int, error) {
	tasks, err := s.store.Tasks().UnknownTasks(ctx, SweepBatch)
	if err != nil {
		return 0, fmt.Errorf("list unknown tasks: %w", err)
	}
	checked := 0
	problems := make([]error, 0, len(tasks))
	for _, task := range tasks {
		recorded, err := s.recordAutomaticUnknownCheck(ctx, task.ID, now)
		if err != nil {
			problems = append(problems, fmt.Errorf("check unknown task %s: %w", task.ID, err))
			continue
		}
		if recorded {
			checked++
		}
	}
	return checked, errors.Join(problems...)
}

// recordAutomaticUnknownCheck appends one bounded automatic check for a task, if the budget is
// open.
func (s *Service) recordAutomaticUnknownCheck(ctx context.Context, taskID domain.TaskID, now domain.Timestamp) (bool, error) {
	recorded := false
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		current, err := repos.Tasks().GetTask(ctx, taskID)
		if err != nil {
			return err
		}
		if current.Status() != contract.TaskStatusUnknown {
			return nil
		}
		checks, err := repos.Tasks().CountReconciliations(ctx, current.ID, "automatic")
		if err != nil {
			return err
		}
		if checks >= domain.MaxAutomaticUnknownChecks {
			return nil
		}
		sequence, err := repos.Tasks().NextReconciliationSequence(ctx, current.ID)
		if err != nil {
			return err
		}
		checkID, err := s.newID()
		if err != nil {
			return fmt.Errorf("generate reconciliation check id: %w", err)
		}
		record := persistence.TaskReconciliation{
			ID:         checkID,
			TaskID:     current.ID,
			Sequence:   sequence,
			Kind:       "automatic",
			Decision:   domain.ReconciliationUnresolved,
			FromStatus: contract.TaskStatusUnknown,
			ToStatus:   contract.TaskStatusUnknown,
			Reason:     "automatic_readonly_inconclusive",
			ActorKind:  contract.PrincipalKindService,
			ActorID:    "task_engine",
			CreatedAt:  now,
		}
		if err := repos.Tasks().CreateReconciliation(ctx, record); err != nil {
			return err
		}
		recorded = true
		return s.recordAuditOutcome(ctx, repos, systemActor(), domain.AuditActionTaskUnknownChecked,
			contract.AuditOutcomeUnknown, current, nil, map[string]any{
				"reconciliation_id":   checkID,
				"reconciliation_kind": "automatic",
				"decision":            string(domain.ReconciliationUnresolved),
				"check_index":         checks + 1,
				"max_checks":          domain.MaxAutomaticUnknownChecks,
				"needs_manual":        true,
				"unknown_reason":      current.UnknownReason,
			})
	})
	return recorded, err
}

// recordReconciliationRefusal appends a denied reconciliation attempt. It is best-effort for the
// same reason as every other refusal audit: the refusal is returned even when the audit write
// fails, because turning a refusal into a 500 would tell the caller less.
func (s *Service) recordReconciliationRefusal(ctx context.Context, actor app.Actor, task domain.Task, reason string) {
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return s.recordAuditOutcome(ctx, repos, actor, domain.AuditActionTaskReconciled,
			contract.AuditOutcomeDenied, task, nil, map[string]any{
				"decision":    "refused",
				"reason_code": reason,
			})
	})
	if err != nil {
		s.logger.Warn("reconciliation refusal audit failed", "reason", reason, "error", err.Error())
	}
}

// requireFreshStepUp enforces the "re-verify MFA every time" rule of a human reconciliation.
//
// It is the same window and the same server-side clock the approval decision uses, so a client
// cannot claim a fresh factor in the request body.
func requireFreshStepUp(actor app.Actor, now domain.Timestamp) error {
	if actor.StepUpMethod == "" || !domain.IsKnownStepUpMethod(actor.StepUpMethod) {
		return app.NewAuthError(app.AuthCodeStepUpRequired,
			"fresh MFA evidence is required for this decision")
	}
	if actor.StepUpAt.IsZero() || actor.StepUpAt.After(now) ||
		now.Sub(actor.StepUpAt) > domain.StepUpWindow {
		return app.NewAuthError(app.AuthCodeStepUpRequired,
			"the MFA evidence is outside the step-up window; re-verify the second factor")
	}
	return nil
}
