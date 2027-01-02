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
//
// A first decision is only possible while the task is `unknown`. After a confirmed decision the
// task row is terminal and immutable, so a later "actually, it was the other way" is appended as a
// correction: a new ledger row that names the row it supersedes, never an UPDATE and never a
// second state transition. The correction is audited and leaves the frozen task state alone.
func (s *Service) ReconcileUnknown(ctx context.Context, actor app.Actor, taskID domain.TaskID,
	resolution app.ReconciliationResolution) (domain.Task, error) {
	task, _, err := s.reconcileUnknown(ctx, actor, taskID, resolution)
	return task, err
}

// ReconcileUnknownIdempotent resolves an unknown outcome with a required Idempotency-Key.
func (s *Service) ReconcileUnknownIdempotent(ctx context.Context, actor app.Actor, taskID domain.TaskID,
	resolution app.ReconciliationResolution) (app.IdempotentResult[domain.Task], error) {
	key := strings.TrimSpace(resolution.IdempotencyKey)
	if len(key) < 8 || len(key) > 128 {
		return app.IdempotentResult[domain.Task]{},
			validationError("Idempotency-Key", "the idempotency key must be between 8 and 128 characters")
	}
	resolution.IdempotencyKey = key
	task, replayed, err := s.reconcileUnknown(ctx, actor, taskID, resolution)
	if err != nil {
		return app.IdempotentResult[domain.Task]{}, err
	}
	return app.IdempotentResult[domain.Task]{Value: task, Replayed: replayed}, nil
}

func (s *Service) reconcileUnknown(ctx context.Context, actor app.Actor, taskID domain.TaskID,
	resolution app.ReconciliationResolution) (domain.Task, bool, error) {
	replayed := false
	if err := requireOperate(actor); err != nil {
		return domain.Task{}, false, err
	}
	if !actor.Principal.IsHuman() {
		return domain.Task{}, false, app.NewAuthError(app.AuthCodePermissionDenied,
			"only a human principal may reconcile an unknown outcome")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return domain.Task{}, false, validationError("task_id", "a task id is required")
	}
	now := s.Now()
	if err := requireFreshStepUp(actor, now); err != nil {
		return domain.Task{}, false, err
	}
	decision, err := domain.DecisionForOutcome(resolution.Outcome)
	if err != nil {
		return domain.Task{}, false, validationError("outcome",
			"the resolution must be one of succeeded, failed, partially_succeeded, cancelled or unknown (unresolved)")
	}
	targetStatus, err := decision.TargetStatus()
	if err != nil {
		return domain.Task{}, false, validationError("outcome", err.Error())
	}
	trigger, err := decision.Trigger()
	if err != nil {
		return domain.Task{}, false, validationError("outcome", err.Error())
	}
	if resolution.IdempotencyKey != "" && (len(resolution.IdempotencyKey) < 8 || len(resolution.IdempotencyKey) > 128) {
		return domain.Task{}, false, validationError("Idempotency-Key", "the idempotency key must be between 8 and 128 characters")
	}
	evidenceID := strings.TrimSpace(resolution.Evidence)
	if evidenceID == "" || len(evidenceID) > domain.MaxReconciliationEvidence {
		return domain.Task{}, false, validationError("evidence",
			"a frozen evidence snapshot id of at most 128 characters is required")
	}
	reason := strings.TrimSpace(resolution.Note)
	if reason == "" || len(reason) > domain.MaxReconciliationReason {
		return domain.Task{}, false, validationError("note",
			"a reconciliation reason of 1-512 characters is required")
	}

	task, err := s.store.Tasks().GetTask(ctx, taskID)
	if err != nil {
		return domain.Task{}, false, mapStoreError(err)
	}
	if err := s.authorizeTask(ctx, actor, task); err != nil {
		return domain.Task{}, false, err
	}
	if !domain.IsKnownReconciliationRole(actor.Role, task.Risk) {
		s.recordReconciliationRefusal(ctx, actor, task, "role_not_permitted")
		return domain.Task{}, false, app.NewAuthError(app.AuthCodePermissionDenied,
			"only an Admin may reconcile Low/Medium/High outcomes and only an Owner may reconcile a Critical one")
	}

	records, err := s.store.Tasks().ListReconciliations(ctx, task.ID)
	if err != nil {
		return domain.Task{}, false, mapStoreError(err)
	}
	attempt := 0
	latest, attemptErr := s.store.Tasks().LatestAttempt(ctx, task.ID)
	switch {
	case attemptErr == nil:
		attempt = latest.Attempt
	case !errors.Is(attemptErr, persistence.ErrNotFound):
		return domain.Task{}, false, mapStoreError(attemptErr)
	}
	if resolution.IdempotencyKey != "" {
		if existing := reconciliationByIdempotencyKey(records, resolution.IdempotencyKey); existing != nil {
			if !sameReconciliationRequest(*existing, decision, evidenceID, reason, actor) {
				return domain.Task{}, false, app.NewAuthError(app.AuthCodeIdempotencyConflict,
					"the idempotency key was already used for a different reconciliation request")
			}
			return task, true, nil
		}
	}
	correction, previous, expectedAttempt, modeErr := reconciliationMode(task, records, attempt)
	if modeErr != nil {
		s.recordReconciliationRefusal(ctx, actor, task, "task_not_reconcilable")
		return domain.Task{}, false, modeErr
	}
	if correction && decision == domain.ReconciliationUnresolved {
		s.recordReconciliationRefusal(ctx, actor, task, "correction_requires_confirmed_decision")
		return domain.Task{}, false, validationError("outcome",
			"a correction must state a confirmed outcome; an unresolved result adds nothing to a decided task")
	}

	// The evidence package is not a free-form note: it must be the frozen #44 snapshot of this
	// task. GetSnapshot re-verifies the frozen content digest before returning it, so a tampered
	// snapshot is refused rather than cited as proof.
	snapshot, err := s.store.Evidence().GetSnapshot(ctx, evidenceID)
	switch {
	case errors.Is(err, persistence.ErrNotFound):
		s.recordReconciliationRefusal(ctx, actor, task, "evidence_snapshot_missing")
		return domain.Task{}, false, validationError("evidence",
			"the cited evidence snapshot does not exist; collect a frozen snapshot before reconciling")
	case err != nil:
		return domain.Task{}, false, mapStoreError(err)
	}
	var previousSnapshot *domain.EvidenceSnapshot
	if correction {
		prior, priorErr := s.store.Evidence().GetSnapshot(ctx, previous.EvidenceSnapshotID)
		switch {
		case errors.Is(priorErr, persistence.ErrNotFound):
			s.recordReconciliationRefusal(ctx, actor, task, "evidence_snapshot_previous_missing")
			return domain.Task{}, false, validationError("evidence", refusalDescription("evidence_snapshot_previous_missing"))
		case priorErr != nil:
			return domain.Task{}, false, fmt.Errorf("read prior evidence snapshot: %w", priorErr)
		}
		previousSnapshot = &prior
	}
	if refusal := snapshotAdmissibility(snapshot, task, expectedAttempt, correction, &previous, previousSnapshot); refusal != "" {
		s.recordReconciliationRefusal(ctx, actor, task, refusal)
		return domain.Task{}, false, validationError("evidence", refusalDescription(refusal))
	}

	var stored domain.Task
	err = s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		current, err := repos.Tasks().GetTask(ctx, task.ID)
		if err != nil {
			return err
		}
		previousStatus := current.Status()
		if resolution.IdempotencyKey != "" {
			currentRecords, err := repos.Tasks().ListReconciliations(ctx, current.ID)
			if err != nil {
				return err
			}
			if existing := reconciliationByIdempotencyKey(currentRecords, resolution.IdempotencyKey); existing != nil {
				if !sameReconciliationRequest(*existing, decision, evidenceID, reason, actor) {
					return app.NewAuthError(app.AuthCodeIdempotencyConflict,
						"the idempotency key was already used for a different reconciliation request")
				}
				stored = current
				replayed = true
				return nil
			}
		}
		if correction {
			if !current.IsTerminal() || current.Status() != task.Status() {
				return persistence.ErrConflict
			}
		} else if current.Status() != contract.TaskStatusUnknown {
			return persistence.ErrConflict
		}
		// The attempt cannot change between the check and the append: an unknown task is not
		// claimable, and a terminal one cannot start a new attempt. Re-read it so a row changed
		// beneath the decision is a conflict rather than evidence about the wrong run.
		latest, err := repos.Tasks().LatestAttempt(ctx, current.ID)
		if err != nil && !errors.Is(err, persistence.ErrNotFound) {
			return err
		}
		if (err == nil && latest.Attempt != expectedAttempt) ||
			(err != nil && expectedAttempt != 0) {
			return persistence.ErrConflict
		}
		if correction {
			currentManual, err := lastManualReconciliation(ctx, repos, current.ID)
			if err != nil {
				return err
			}
			if currentManual == nil || currentManual.ID != previous.ID ||
				currentManual.Sequence != previous.Sequence {
				return persistence.ErrConflict
			}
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
		fromStatus := contract.TaskStatusUnknown
		toStatus := targetStatus
		supersedes := ""
		if correction {
			fromStatus = previousStatus
			toStatus = previousStatus
			supersedes = previous.ID
		}
		record := persistence.TaskReconciliation{
			ID:                 reconciliationID,
			TaskID:             current.ID,
			Sequence:           sequence,
			Kind:               "manual",
			Decision:           decision,
			FromStatus:         fromStatus,
			ToStatus:           toStatus,
			Attempt:            expectedAttempt,
			EvidenceSnapshotID: evidenceID,
			Reason:             reason,
			ActorKind:          actor.Principal.Kind,
			ActorID:            actor.Principal.ID,
			ActorRole:          actor.Role,
			StepUpMethod:       &stepUpMethod,
			StepUpAt:           &stepUpAt,
			Correction:         correction,
			Supersedes:         supersedes,
			IdempotencyKey:     resolution.IdempotencyKey,
			CreatedAt:          now,
		}
		if err := repos.Tasks().CreateReconciliation(ctx, record); err != nil {
			return err
		}
		if !correction && trigger != "" {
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
			if err := repos.Tasks().SetTaskState(ctx, current, previousStatus); err != nil {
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
			"from":                 string(fromStatus),
			"to":                   string(toStatus),
			"attempt":              expectedAttempt,
			"correction":           correction,
			"applied_to_task":      !correction,
			"evidence_snapshot_id": evidenceID,
			"evidence_cutoff":      formatTimestamp(snapshot.CutoffAt),
			"step_up_method":       string(actor.StepUpMethod),
			"step_up_at":           formatTimestamp(actor.StepUpAt),
			"reason_length":        len(reason),
			"sequence":             sequence,
			"needs_manual":         false,
		}
		if correction {
			detail["supersedes"] = supersedes
		} else {
			detail["trigger"] = trigger
			if current.UnknownReason != "" {
				detail["unknown_reason"] = current.UnknownReason
			}
		}
		if err := s.recordAuditOutcome(ctx, repos, actor, domain.AuditActionTaskReconciled,
			outcome, current, detail); err != nil {
			return err
		}
		stored = current
		return nil
	})
	switch {
	case errors.Is(err, persistence.ErrConflict):
		return domain.Task{}, false, app.NewAuthError(app.AuthCodeStateTransitionRejected,
			"the task left the state the decision observed while it was being recorded")
	case err != nil:
		return domain.Task{}, false, mapStoreError(err)
	}
	return stored, replayed, nil
}

// ListReconciliations returns the append-only reconciliation history after human read authorization.
func (s *Service) ListReconciliations(ctx context.Context, actor app.Actor, taskID domain.TaskID) ([]domain.ReconciliationRecord, error) {
	if err := requireRead(actor); err != nil {
		return nil, err
	}
	if !actor.Principal.IsHuman() {
		return nil, app.NewAuthError(app.AuthCodePermissionDenied, "only a human principal may read reconciliation history")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, validationError("task_id", "a task id is required")
	}
	task, err := s.store.Tasks().GetTask(ctx, taskID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if err := s.authorizeTask(ctx, actor, task); err != nil {
		return nil, err
	}
	records, err := s.store.Tasks().ListReconciliations(ctx, taskID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	out := make([]domain.ReconciliationRecord, 0, len(records))
	for _, record := range records {
		out = append(out, domain.ReconciliationRecord{
			ID: record.ID, TaskID: record.TaskID, Sequence: record.Sequence, Kind: record.Kind,
			Decision: record.Decision, FromStatus: record.FromStatus, ToStatus: record.ToStatus,
			Attempt: record.Attempt, EvidenceSnapshotID: record.EvidenceSnapshotID, Reason: record.Reason,
			ActorKind: record.ActorKind, ActorID: record.ActorID, ActorRole: record.ActorRole,
			StepUpMethod: record.StepUpMethod, StepUpAt: record.StepUpAt, Correction: record.Correction,
			Supersedes: record.Supersedes, IdempotencyKey: record.IdempotencyKey, CreatedAt: record.CreatedAt,
		})
	}
	return out, nil
}

func reconciliationByIdempotencyKey(records []persistence.TaskReconciliation, key string) *persistence.TaskReconciliation {
	for index := range records {
		record := &records[index]
		if record.Kind == "manual" && record.IdempotencyKey == key {
			return record
		}
	}
	return nil
}

func sameReconciliationRequest(record persistence.TaskReconciliation, decision domain.ReconciliationDecision,
	evidenceID, reason string, actor app.Actor) bool {
	return record.Decision == decision && record.EvidenceSnapshotID == evidenceID &&
		record.Reason == reason && record.ActorKind == actor.Principal.Kind && record.ActorID == actor.Principal.ID
}

// reconciliationMode decides whether a call resolves an unknown task or appends a correction to an
// already decided one, and which attempt the evidence must document.
func reconciliationMode(task domain.Task, records []persistence.TaskReconciliation,
	latestAttempt int) (bool, persistence.TaskReconciliation, int, error) {
	previous := lastManualRecord(records)
	switch {
	case task.Status() == contract.TaskStatusUnknown:
		if latestAttempt <= 0 {
			return false, persistence.TaskReconciliation{}, 0, app.NewAuthError(
				app.AuthCodePreconditionFailed,
				"the task carries no attempt ledger entry; its evidence cannot be scoped to a run")
		}
		return false, persistence.TaskReconciliation{}, latestAttempt, nil
	case task.IsTerminal():
		if previous == nil || previous.Decision == domain.ReconciliationUnresolved {
			return false, persistence.TaskReconciliation{}, 0, app.NewAuthError(
				app.AuthCodeStateTransitionRejected,
				"the task is already decided; only a confirmed decision can be corrected")
		}
		if latestAttempt != previous.Attempt {
			return false, persistence.TaskReconciliation{}, 0, app.NewAuthError(
				app.AuthCodePreconditionFailed,
				"the task attempt changed after the decision being corrected")
		}
		return true, *previous, previous.Attempt, nil
	default:
		return false, persistence.TaskReconciliation{}, 0, app.NewAuthError(
			app.AuthCodeStateTransitionRejected,
			"only a task in the unknown state (or a decided task being corrected) can be reconciled")
	}
}

// lastManualRecord returns the newest confirmed manual reconciliation.
func lastManualRecord(records []persistence.TaskReconciliation) *persistence.TaskReconciliation {
	for index := len(records) - 1; index >= 0; index-- {
		record := records[index]
		if record.Kind == "manual" && record.Decision != domain.ReconciliationUnresolved {
			return &record
		}
	}
	return nil
}

func lastManualReconciliation(ctx context.Context, repos persistence.Repositories,
	taskID domain.TaskID) (*persistence.TaskReconciliation, error) {
	records, err := repos.Tasks().ListReconciliations(ctx, taskID)
	if err != nil {
		return nil, err
	}
	return lastManualRecord(records), nil
}

// snapshotAdmissibility returns the stable refusal code for a snapshot that cannot support this
// decision, or "" when it is admissible.
func snapshotAdmissibility(snapshot domain.EvidenceSnapshot, task domain.Task,
	expectedAttempt int, correction bool, previous *persistence.TaskReconciliation,
	previousSnapshot *domain.EvidenceSnapshot) string {
	if snapshot.TaskID != task.ID {
		return "evidence_snapshot_task_mismatch"
	}
	if snapshot.PlanFingerprint != task.PlanFingerprint {
		return "evidence_snapshot_fingerprint_mismatch"
	}
	if !snapshotScopeMatchesTask(snapshot.Scope, task.Targets) {
		return "evidence_snapshot_scope_mismatch"
	}
	frozenAttempt, ok := snapshotTaskAttempt(snapshot)
	if !ok || frozenAttempt != expectedAttempt {
		return "evidence_snapshot_attempt_mismatch"
	}
	frozenStatus, hasStatus := snapshotTaskStatus(snapshot)
	if !hasStatus {
		return "evidence_snapshot_status_mismatch"
	}
	if correction {
		if previous == nil || previousSnapshot == nil {
			return "evidence_snapshot_previous_missing"
		}
		// Re-citing the previous decision's snapshot reaffirms the same evidence window; it
		// stays valid.
		if snapshot.ID == previous.EvidenceSnapshotID {
			return ""
		}
		// A correction may cite a newer frozen window after the previous snapshot's cutoff,
		// preserving the old snapshot and prior decision as append-only history. The new
		// window must document the same task attempt and either the still-unknown state or
		// the frozen terminal state being corrected; it never rewrites the task row.
		if !snapshot.CutoffAt.After(previousSnapshot.CutoffAt) {
			return "evidence_snapshot_cutoff_not_extended"
		}
		if frozenStatus != contract.TaskStatusUnknown && frozenStatus != task.Status() {
			return "evidence_snapshot_status_mismatch"
		}
		return ""
	}
	// A first decision only exists while the task is `unknown` and unfinished. A frozen snapshot
	// describes the state at its cutoff: only an `unknown` task record can document the run being
	// reconciled. Later evidence windows are handled exclusively by the correction branch above
	// and never rewrite the frozen task state.
	if frozenStatus != contract.TaskStatusUnknown {
		return "evidence_snapshot_status_mismatch"
	}
	return ""
}

func refusalDescription(code string) string {
	switch code {
	case "evidence_snapshot_task_mismatch":
		return "the cited evidence snapshot documents a different task"
	case "evidence_snapshot_fingerprint_mismatch":
		return "the cited evidence snapshot documents a different plan fingerprint"
	case "evidence_snapshot_scope_mismatch":
		return "the cited evidence snapshot does not cover exactly the task's targets"
	case "evidence_snapshot_attempt_mismatch":
		return "the cited evidence snapshot documents a different task attempt"
	case "evidence_snapshot_status_mismatch":
		return "the cited evidence snapshot froze a task state that is neither unknown nor the terminal state being corrected"
	case "evidence_snapshot_previous_missing":
		return "the prior confirmation is missing its evidence snapshot; the correction cannot be verified"
	case "evidence_snapshot_cutoff_not_extended":
		return "a correction must cite the previous decision's snapshot or a newer frozen evidence window after the previous cutoff"
	default:
		return "the cited evidence snapshot is not admissible for this decision"
	}
}

func snapshotTaskAttempt(snapshot domain.EvidenceSnapshot) (int, bool) {
	item := snapshotTaskItem(snapshot)
	if item == nil {
		return 0, false
	}
	return item.Task.Attempt, true
}

func snapshotTaskStatus(snapshot domain.EvidenceSnapshot) (domain.TaskStatus, bool) {
	item := snapshotTaskItem(snapshot)
	if item == nil {
		return "", false
	}
	return item.Task.Status, true
}

func snapshotTaskItem(snapshot domain.EvidenceSnapshot) *domain.EvidenceItem {
	for index := range snapshot.Items {
		item := snapshot.Items[index]
		if item.Kind == domain.EvidenceKindTaskRecord && item.Task != nil {
			return &item
		}
	}
	return nil
}

// snapshotScopeMatchesTask requires the snapshot's node coverage to be exactly the task's node
// targets, mirroring the evidence service's all-or-nothing scope rule.
func snapshotScopeMatchesTask(scope []domain.ResourceScope, targets []domain.ResourceScope) bool {
	want := make(map[domain.NodeID]struct{}, len(targets))
	for _, target := range targets {
		if target.Type == contract.ScopeTypeNode && target.ID != "" {
			want[target.ID] = struct{}{}
		}
	}
	got := make(map[domain.NodeID]struct{}, len(scope))
	for _, entry := range scope {
		if entry.Type == contract.ScopeTypeNode && entry.ID != "" {
			got[entry.ID] = struct{}{}
		}
	}
	if len(want) != len(got) {
		return false
	}
	for id := range want {
		if _, ok := got[id]; !ok {
			return false
		}
	}
	return true
}

// SweepUnknownOutcomes performs the bounded automatic read-only check of unknown outcomes.
//
// The local pass re-reads frozen evidence under its own 3-check budget and records an
// `unresolved` ledger row; it never changes a task state. A separate persisted remote sweep then
// queues bounded read-only observation requests for active same-node Agents under its own budget
// and backoff. Neither pass can resolve a task; a human decision remains required.
func (s *Service) SweepUnknownOutcomes(ctx context.Context, now domain.Timestamp) (int, error) {
	if err := s.store.Tasks().ExpireUnknownObservations(ctx, now); err != nil {
		return 0, fmt.Errorf("expire unknown observations: %w", err)
	}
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
	if err := s.sweepUnknownObservations(ctx, now); err != nil {
		problems = append(problems, err)
	}
	return checked, errors.Join(problems...)
}

// sweepUnknownObservations runs independently of the local automatic-check budget so the
// persisted remote observation budget and backoff are actually reachable after local checks stop.
func (s *Service) sweepUnknownObservations(ctx context.Context, now domain.Timestamp) error {
	tasks, err := s.store.Tasks().UnknownObservationTasks(ctx, now, SweepBatch)
	if err != nil {
		return fmt.Errorf("list observation tasks: %w", err)
	}
	problems := make([]error, 0, len(tasks))
	for _, task := range tasks {
		if err := s.scheduleObservationForTask(ctx, task.ID, now); err != nil {
			problems = append(problems, fmt.Errorf("schedule observation for task %s: %w", task.ID, err))
		}
	}
	return errors.Join(problems...)
}

func (s *Service) scheduleObservationForTask(ctx context.Context, taskID domain.TaskID, now domain.Timestamp) error {
	return s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		current, err := repos.Tasks().GetTask(ctx, taskID)
		if err != nil {
			return err
		}
		if current.Status() != contract.TaskStatusUnknown {
			return nil
		}
		attempt := 0
		latest, attemptErr := repos.Tasks().LatestAttempt(ctx, current.ID)
		switch {
		case attemptErr == nil:
			attempt = latest.Attempt
		case !errors.Is(attemptErr, persistence.ErrNotFound):
			return attemptErr
		}
		observation, err := s.scheduleObservationTx(ctx, repos, current, attempt, now)
		if err != nil || observation == nil {
			return err
		}
		return s.recordAuditOutcome(ctx, repos, systemActor(), domain.AuditActionTaskUnknownChecked,
			contract.AuditOutcomeUnknown, current, map[string]any{
				"observation_id":        observation.ID,
				"observation_remote":    true,
				"observation_state":     observation.Status,
				"observation_validator": observation.Validator,
				"observation_node_id":   observation.NodeID,
				"observation_agent_id":  observation.AgentID,
				"observation_targets":   len(observation.TargetResourceIDs),
				"needs_manual":          true,
			})
	})
}

// recordAutomaticUnknownCheck appends one bounded automatic check for a task, if the budget is
// open.
//
// The check is read-only in the sense that matters: it re-reads the newest frozen evidence
// snapshot (through the same digest and scope rules the evidence service applies) and never
// changes the task. Whatever it finds — nothing, an unreadable row, a snapshot from another
// attempt, or an intact package that is still inconclusive — is recorded as an explicit
// `unresolved` result. A human still has to decide; the automatic pass cannot turn "I cannot
// confirm" into "failed".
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
		attempt := 0
		latest, attemptErr := repos.Tasks().LatestAttempt(ctx, current.ID)
		if attemptErr == nil {
			attempt = latest.Attempt
		} else if !errors.Is(attemptErr, persistence.ErrNotFound) {
			return attemptErr
		}

		// The newest frozen snapshot is the only evidence an automatic pass may consult. A
		// snapshot is all-or-nothing: its digest, its exact scope, its plan fingerprint and its
		// task attempt all have to agree, or it is not evidence of this unknown run.
		evidenceState := "missing"
		evidenceReason := ""
		evidenceSnapshotID := ""
		var evidenceCutoff, evidenceCollectedAt domain.Timestamp
		evidenceItems := 0
		evidenceTaskStatus := ""
		evidenceAttempt := 0
		snapshot, snapshotErr := repos.Evidence().GetSnapshotForTask(ctx, current.ID)
		switch {
		case errors.Is(snapshotErr, persistence.ErrNotFound):
			evidenceReason = "automatic_evidence_missing"
		case snapshotErr != nil:
			evidenceState = "unreadable"
			evidenceReason = "automatic_evidence_unreadable"
		default:
			evidenceState = "intact"
			evidenceSnapshotID = snapshot.ID
			evidenceCutoff = snapshot.CutoffAt
			evidenceCollectedAt = snapshot.CollectedAt
			evidenceItems = len(snapshot.Items)
			if item := snapshotTaskItem(snapshot); item != nil {
				evidenceTaskStatus = string(item.Task.Status)
				evidenceAttempt = item.Task.Attempt
			}
			if refusal := snapshotAdmissibility(snapshot, current, attempt, false, nil, nil); refusal != "" {
				evidenceState = "inadmissible"
				evidenceReason = refusal
			} else {
				evidenceReason = "automatic_evidence_inconclusive"
			}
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
			ID:                 checkID,
			TaskID:             current.ID,
			Sequence:           sequence,
			Kind:               "automatic",
			Decision:           domain.ReconciliationUnresolved,
			FromStatus:         contract.TaskStatusUnknown,
			ToStatus:           contract.TaskStatusUnknown,
			Attempt:            attempt,
			EvidenceSnapshotID: evidenceSnapshotID,
			Reason:             evidenceReason,
			ActorKind:          contract.PrincipalKindService,
			ActorID:            "task_engine",
			CreatedAt:          now,
		}
		if err := repos.Tasks().CreateReconciliation(ctx, record); err != nil {
			return err
		}
		recorded = true
		detail := map[string]any{
			"reconciliation_id":    checkID,
			"reconciliation_kind":  "automatic",
			"decision":             string(domain.ReconciliationUnresolved),
			"check_index":          checks + 1,
			"max_checks":           domain.MaxAutomaticUnknownChecks,
			"attempt":              attempt,
			"evidence_state":       evidenceState,
			"evidence_snapshot_id": evidenceSnapshotID,
			"evidence_item_count":  evidenceItems,
			"evidence_attempt":     evidenceAttempt,
			"needs_manual":         true,
			"unknown_reason":       current.UnknownReason,
		}
		if evidenceReason != "" {
			detail["evidence_reason"] = evidenceReason
		}
		if !evidenceCutoff.IsZero() {
			detail["evidence_cutoff"] = formatTimestamp(evidenceCutoff)
		}
		if !evidenceCollectedAt.IsZero() {
			detail["evidence_collected_at"] = formatTimestamp(evidenceCollectedAt)
		}
		if evidenceTaskStatus != "" {
			detail["evidence_task_status"] = evidenceTaskStatus
		}
		return s.recordAuditOutcome(ctx, repos, systemActor(), domain.AuditActionTaskUnknownChecked,
			contract.AuditOutcomeUnknown, current, detail)
	})
	return recorded, err
}

// recordReconciliationRefusal appends a denied reconciliation attempt. It is best-effort for the
// same reason as every other refusal audit: the refusal is returned even when the audit write
// fails, because turning a refusal into a 500 would tell the caller less.
func (s *Service) recordReconciliationRefusal(ctx context.Context, actor app.Actor, task domain.Task, reason string) {
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return s.recordAuditOutcome(ctx, repos, actor, domain.AuditActionTaskReconciled,
			contract.AuditOutcomeDenied, task, map[string]any{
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
	if !domain.IsFreshMFAAt(actor.StepUpAt, now) {
		return app.NewAuthError(app.AuthCodeStepUpRequired,
			"the MFA evidence is outside the step-up window; re-verify the second factor")
	}
	return nil
}
