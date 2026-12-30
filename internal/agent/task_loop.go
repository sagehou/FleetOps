package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/health"
	"github.com/sagehou/FleetOps/internal/agent/scheduler"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Task polling (Issue #20).
//
// The loop claims one task at a time and hands it to an Executor. The Control Plane is the source
// of truth for what may run: the Agent's job is to claim, execute the *fixed typed operations* the
// task names, report progress, and report a structured result that the Control Plane can accept
// idempotently.
//
// Three rules are enforced here rather than trusted to an adapter:
//
//   - A claim is bounded. The Agent never claims two tasks at once, because a duplicate claim is
//     exactly how the same operation runs twice.
//   - A lost lease stops the work. When a report is refused as a stale attempt the loop stops
//     rather than retrying, so an Agent that lost its lease cannot keep applying side effects the
//     Control Plane believes are cancelled.
//   - An uncertain outcome is reported as `unknown`. A crash, a timeout, or a transport failure
//     after the side effect may have happened is *not* a failure, and pretending it is would make
//     a "failed" task look safe to retry.
//
// The Executor is the seam #21 (Docker/systemd lifecycle), #26 (package updates) and the
// privileged helper (#52) implement. This package never shells out: an operation is a typed name
// the Executor must recognise, and an unknown name is reported as a failure instead of being
// guessed.

// TaskExecutor executes one claimed task.
//
// Implementations must:
//
//   - when progress is supplied, report before the first host change and check ctx again
//     before dispatching the operation;
//   - honour ctx cancellation at a safe checkpoint and return a result whose outcome is
//     `cancelled` when the stop happened before the operation completed;
//   - return `unknown` when the outcome cannot be determined (a timeout after the side effect,
//     a lost connection to the privileged helper, a process killed mid-call);
//   - never invent a success. A step that did not run is not a completed step.
type TaskExecutor interface {
	// Execute runs the task's steps in dependency order and returns the structured outcome.
	//
	// Progress is reported through the callback as the execution advances; a nil callback means
	// the caller does not want progress. The returned TaskResult is what the Control Plane
	// records, so it must describe the steps that actually ran.
	Execute(ctx context.Context, task generated.Task, progress ProgressReporter) (generated.TaskResult, []generated.TaskStep)
}

// executorStopGrace is how long the loop waits for an executor to honour cancellation.
//
// An executor is expected to stop at a safe checkpoint, which can take as long as the current step
// takes to notice. The grace period bounds the wait so a lease loss cannot block the loop forever;
// an executor that ignores it is abandoned with an error rather than silently continuing.
const executorStopGrace = 30 * time.Second

// ProgressReporter reports execution progress for one claimed task.
//
// It carries no log lines: the frozen TaskProgressReport is `additionalProperties: false` and has no
// log field, so an executor's output cannot be sent over this surface. Task log ingestion belongs to
// #19 (bounded log query and streaming) once the contract carries a field for it.
type ProgressReporter func(percent float64, currentStep string, steps []generated.TaskStep)

// TaskLoopOptions configure the polling loop.
type TaskLoopOptions struct {
	// Client is the signed Agent transport. A nil client disables the loop.
	Client telemetry.TaskClient
	// Executor runs claimed work. A nil executor makes the loop claim nothing: an Agent that
	// cannot execute must not take a lease, or the work would be stranded until the lease
	// expired.
	Executor TaskExecutor
	// AgentID is the enrolled identity. Empty means the Agent is not enrolled.
	AgentID string
	// Capabilities are the capability kinds the Agent advertises when it claims.
	Capabilities []generated.AgentCapabilityKind
	// PollWaitSeconds is the long-poll hint sent with each claim (0..60).
	PollWaitSeconds int64
	// ExecutorStopGrace bounds how long a lease loss or a cancellation request waits for the
	// executor to stop. Zero uses executorStopGrace. It exists as an option so a test can assert
	// the abandonment path without sleeping for the production grace period.
	ExecutorStopGrace time.Duration
	// Attempts is the local durable attempt ledger. It is required: the Control Plane hands a
	// running task back to the same Agent after a restart, and only the local record can say
	// whether this process already began the side effect.
	Attempts state.TaskAttemptStore
	// ConfigRevision is recorded with each local attempt for diagnostics. It is not a security
	// boundary; the Control Plane authorizes every claim independently.
	ConfigRevision int64
	// Logger receives structured lines. It never receives task parameters or operation output.
	Logger *slog.Logger
	// Now supplies the reported_at instant. A nil function uses the system clock.
	Now func() time.Time
}

var errTaskLoopBusy = errors.New("task loop still has an active poll or executor")

// TaskLoop is the Agent-side task worker.
//
// It is intentionally not concurrent: one loop, one task at a time. Concurrency across tasks is a
// Control Plane concern (a second Agent, or a future multi-slot grant) and adding it here would
// make "duplicate delivery does not execute twice" depend on local locking instead of a lease.
type TaskLoop struct {
	options TaskLoopOptions

	// Runtime loops read a fresh policy for each claim. Standalone callers
	// retain the fixed capabilities and revision from TaskLoopOptions.
	claimConfig func() ([]generated.AgentCapabilityKind, int64)

	// poll guards the whole cycle, including result delivery. An executor can
	// outlive the cycle when its stop grace expires.
	poll         sync.Mutex
	executorDone <-chan struct{}
}

// NewTaskLoop validates the options.
func NewTaskLoop(options TaskLoopOptions) (*TaskLoop, error) {
	if options.ExecutorStopGrace <= 0 {
		options.ExecutorStopGrace = executorStopGrace
	}
	if options.PollWaitSeconds < 0 || options.PollWaitSeconds > 60 {
		return nil, errors.New("task poll wait must be between 0 and 60 seconds")
	}
	if options.Attempts == nil {
		return nil, errors.New("task attempt store is required")
	}
	if options.Logger == nil {
		options.Logger = slog.New(slog.DiscardHandler)
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &TaskLoop{options: options}, nil
}

// Enabled reports whether the loop has work to do.
//
// Both a transport and an executor are required. Claiming without an executor would hold a lease
// on work this Agent cannot perform, which is worse than not polling at all.
func (l *TaskLoop) Enabled() bool {
	return l != nil && l.options.Client != nil && l.options.Executor != nil &&
		l.options.Attempts != nil && l.options.AgentID != ""
}

// runTimeout reserves a separate execution window after a bounded claim.
func (l *TaskLoop) runTimeout() time.Duration {
	if l == nil {
		return scheduler.DefaultTimeout
	}
	return time.Duration(l.options.PollWaitSeconds)*time.Second + telemetry.DefaultRequestTimeout + scheduler.DefaultTimeout
}

// RunOnce performs one claim-and-execute cycle.
//
// It returns nil for "no work available": an empty queue is the normal steady state and must not
// drive the scheduler's backoff. A transport failure is returned so the loop backs off.
func (l *TaskLoop) RunOnce(ctx context.Context) error {
	if !l.Enabled() {
		return nil
	}
	if !l.poll.TryLock() {
		return errTaskLoopBusy
	}
	defer l.poll.Unlock()
	if l.executorDone != nil {
		select {
		case <-l.executorDone:
			l.executorDone = nil
		default:
			return errTaskLoopBusy
		}
	}
	capabilities, revision := l.options.Capabilities, l.options.ConfigRevision
	if l.claimConfig != nil {
		capabilities, revision = l.claimConfig()
	}
	claimBudget := time.Duration(l.options.PollWaitSeconds)*time.Second + telemetry.DefaultRequestTimeout
	claimCtx, cancel := context.WithTimeout(ctx, claimBudget)
	response, err := l.options.Client.ClaimTask(claimCtx, telemetry.TaskClaimRequest{
		AgentID:      l.options.AgentID,
		WaitSeconds:  l.options.PollWaitSeconds,
		Capabilities: capabilities,
	})
	cancel()
	if err != nil {
		return fmt.Errorf("claim task: %w", err)
	}
	if len(response.Tasks) == 0 {
		return nil
	}
	task := response.Tasks[0]
	executionCtx, finish := context.WithTimeout(ctx, scheduler.DefaultTimeout)
	defer finish()
	return l.execute(executionCtx, task, revision)
}

// execute claims the task's execution and reports its result.
//
// The attempt number comes from the local ledger, not from the task payload: the frozen Task schema
// carries no attempt field. The ledger also decides whether execution may start at all. A task
// handed back after a restart with a locally started attempt is reported as `unknown` instead of
// being run a second time.
func (l *TaskLoop) execute(ctx context.Context, task generated.Task, revision int64) error {
	now := l.options.Now().UTC()
	fingerprint := ""
	if task.PlanFingerprint != nil {
		fingerprint = *task.PlanFingerprint
	}
	lease := time.Time{}
	if task.LeaseExpiresAt != nil {
		lease = *task.LeaseExpiresAt
	}
	attempt, err := l.options.Attempts.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:          string(task.ID),
		PlanFingerprint: fingerprint,
		LeaseExpiresAt:  lease,
		ConfigRevision:  revision,
		Now:             now,
	})
	if err != nil {
		return fmt.Errorf("record claimed task attempt: %w", err)
	}
	logger := l.options.Logger.With(
		slog.String("task_id", string(task.ID)),
		slog.String("task_type", task.Type),
		slog.Int64("attempt", attempt.Attempt),
	)
	logger.Info("task claimed")
	if attempt.PlanFingerprint != fingerprint {
		// The task content changed under a lease this Agent already recorded. The plan
		// fingerprint is the approval binding; executing a different one would apply work the
		// approval never covered. Refuse without calling the executor and report a definite
		// failure (no side effect has happened for this attempt).
		logger.Error("task plan fingerprint differs from the locally recorded lease",
			slog.String("recorded_fingerprint", attempt.PlanFingerprint),
			slog.String("task_fingerprint", fingerprint))
		return l.reportWithoutExecution(ctx, task, attempt.Attempt, attempt.Attempt,
			string(domain.TaskOutcomeFailed), "plan_fingerprint_mismatch", logger)
	}

	if attempt.Superseded() && task.Status == generated.TaskStatusClaimed {
		// The Control Plane reissued the task while the previous attempt had already started.
		// Do not run the new attempt: report the attempt that actually began as unknown, and let
		// the Control Plane reconcile the task. The local row stays at the new attempt so a
		// retry cannot execute it.
		logger.Warn("task was reissued after this Agent started the previous attempt; reporting that attempt as unknown",
			slog.Int64("previous_attempt", attempt.PreviousAttempt))
		return l.reportWithoutExecution(ctx, task, attempt.PreviousAttempt, attempt.Attempt,
			string(domain.TaskOutcomeUnknown), "previous_attempt_unknown", logger)
	}

	switch task.Status {
	case generated.TaskStatusClaimed:
	case generated.TaskStatusRunning:
		// The Control Plane says the work started. Never execute it again just because this
		// process has no memory of it: the side effect may already have landed.
		return l.reportWithoutExecution(ctx, task, attempt.Attempt, attempt.Attempt,
			string(domain.TaskOutcomeUnknown), "restart_outcome_unknown", logger)
	case generated.TaskStatusCancelling:
		if attempt.Started() || attempt.Superseded() {
			// The attempt (or the one it superseded) began, so a cancellation cannot honestly be
			// confirmed as clean.
			return l.reportWithoutExecution(ctx, task, attempt.Attempt, attempt.Attempt,
				string(domain.TaskOutcomeUnknown), "stop_unconfirmed", logger)
		}
		return l.reportWithoutExecution(ctx, task, attempt.Attempt, attempt.Attempt,
			string(domain.TaskOutcomeCancelled), "", logger)
	default:
		logger.Info("task is no longer live; not executing",
			slog.String("status", string(task.Status)))
		return nil
	}
	if attempt.Started() || attempt.Reported() {
		// The local ledger says this attempt began or was already reported. The Control Plane
		// still considers it live, so the only honest result is `unknown`; executing again is
		// exactly the duplicate side effect the ledger exists to prevent.
		return l.reportWithoutExecution(ctx, task, attempt.Attempt, attempt.Attempt,
			string(domain.TaskOutcomeUnknown), "restart_outcome_unknown", logger)
	}
	if err := l.options.Attempts.MarkStarted(ctx, string(task.ID), attempt.Attempt, now); err != nil {
		// Without the durable marker this Agent could crash and execute again after a restart.
		// Do not run the side effect: letting the lease expire is safer.
		return fmt.Errorf("record task attempt start: %w", err)
	}

	// The executor runs under a context this loop can cancel. When the Control Plane reports that
	// the lease is gone, another Agent may already own the task; letting this one finish would apply
	// the same side effect twice, which is the failure the whole lease mechanism exists to prevent.
	// When the Control Plane reports `cancelling`, the stop is cooperative: the executor is asked to
	// return at a safe checkpoint and its result is still reported.
	execCtx, cancelExec := context.WithCancel(ctx)
	defer cancelExec()
	unsafeLease := make(chan struct{}, 1)
	noteUnsafeLease := func() {
		select {
		case unsafeLease <- struct{}{}:
		default:
		}
		cancelExec()
	}
	stopRequested := make(chan time.Time, 1)
	noteStopRequested := func() {
		select {
		case stopRequested <- time.Now().Add(l.options.ExecutorStopGrace):
		default:
		}
		cancelExec()
	}
	progress := l.progressReporter(task, attempt.Attempt, logger, noteUnsafeLease, noteStopRequested)

	done := make(chan taskExecution, 1)
	exited := make(chan struct{})
	l.executorDone = exited
	go func() {
		result, steps := l.runExecutor(execCtx, task, progress)
		completed := time.Now()
		close(exited)
		// Buffered so a late outcome can be discarded after a stop timeout.
		done <- taskExecution{result: result, steps: steps, completed: completed}
	}()

	// Wait for the executor to observe a lost lease or unconfirmed start.
	// Preserve the durable marker until a subsequent claim can be reconciled.
	dropUnconfirmedResult := func(alreadyDone bool) error {
		if !alreadyDone {
			select {
			case <-done:
				logger.Warn("task lease lost or start unconfirmed; execution stopped at a safe checkpoint and its result was dropped")
			case <-time.After(l.options.ExecutorStopGrace):
				// The executor ignored cancellation. Abandoning it is the only safe option left:
				// the loop must not report on a lease it no longer holds, and it must not block
				// forever.
				logger.Error("task lease lost and the executor did not stop within the grace period; abandoning it",
					slog.Duration("grace", l.options.ExecutorStopGrace))
			}
			return nil
		}
		logger.Warn("task lease lost or start unconfirmed; execution stopped at a safe checkpoint and its result was dropped")
		return nil
	}

	var finished taskExecution
	var stopDeadline time.Time
	select {
	case <-unsafeLease:
		return dropUnconfirmedResult(false)
	case stopDeadline = <-stopRequested:
		select {
		case finished = <-done:
		case <-time.After(time.Until(stopDeadline)):
			finished = takeReadyExecution(done)
		}
	case finished = <-done:
		// Check for a stop even when the executor and the signal are both ready.
		select {
		case stopDeadline = <-stopRequested:
		default:
		}
	}
	// A later progress response can invalidate the lease while we wait for
	// cancellation. Never send a result after observing that loss, even if
	// both signals and the executor result were ready at the same time.
	select {
	case <-unsafeLease:
		if finished.completed.IsZero() {
			logger.Warn("lease lost while waiting for cancellation; dropping the report")
			return nil
		}
		return dropUnconfirmedResult(true)
	default:
	}
	stoppedForCancellation := !stopDeadline.IsZero()
	if stoppedForCancellation && !finished.stoppedBefore(stopDeadline) {
		logger.Error("executor stop unconfirmed within the grace period", slog.Duration("grace", l.options.ExecutorStopGrace))
		finished = taskExecution{result: generated.TaskResult{
			Outcome:     string(domain.TaskOutcomeUnknown),
			ExitSummary: map[string]any{"reason_code": "stop_unconfirmed"},
		}}
	}
	result, steps := finished.result, finished.steps
	if result.Outcome == "" {
		// An executor that returns nothing has not proven the work happened. Reporting success
		// would be the false green this whole Issue exists to prevent.
		result = generated.TaskResult{Outcome: string(domain.TaskOutcomeUnknown)}
		if stoppedForCancellation {
			result.ExitSummary = map[string]any{"reason_code": "stop_unconfirmed"}
		}
	}
	return l.reportResult(ctx, task, attempt.Attempt, attempt.Attempt, result, steps, logger)
}

type taskExecution struct {
	result    generated.TaskResult
	steps     []generated.TaskStep
	completed time.Time
}

// The timer may win the select even when an on-time result is already
// buffered. Drain only what is ready, without extending the grace period.
func takeReadyExecution(done <-chan taskExecution) taskExecution {
	select {
	case result := <-done:
		return result
	default:
		return taskExecution{}
	}
}

// Compare monotonic times taken at the stop request and executor return. A
// delayed receiver may see both the timer and a late result ready at once.
func (e taskExecution) stoppedBefore(deadline time.Time) bool {
	return !e.completed.IsZero() && e.completed.Before(deadline)
}

// reportWithoutExecution reports an outcome for an attempt the loop refuses to run.
//
// reportAttempt is the attempt the Control Plane must attribute the result to. localAttempt is
// the local row the accepted result is recorded against; they differ only when a new lease
// superseded an attempt that had already started.
func (l *TaskLoop) reportWithoutExecution(ctx context.Context, task generated.Task, reportAttempt, localAttempt int64, outcome, reason string, logger *slog.Logger) error {
	result := generated.TaskResult{Outcome: outcome}
	if reason != "" {
		result.ExitSummary = map[string]any{"reason_code": reason}
	}
	logger.Info("reporting a task result without re-executing the attempt", slog.String("outcome", outcome))
	return l.reportResult(ctx, task, reportAttempt, localAttempt, result, nil, logger)
}

// reportResult submits the result and records it locally once the Control Plane accepted it.
func (l *TaskLoop) reportResult(ctx context.Context, task generated.Task, reportAttempt, localAttempt int64, result generated.TaskResult, steps []generated.TaskStep, logger *slog.Logger) error {
	result.CompletedSteps = nonNilStrings(result.CompletedSteps)
	result.FailedSteps = nonNilStrings(result.FailedSteps)
	report := generated.TaskResultReport{
		TaskID:       task.ID,
		AgentID:      generated.AgentIdentityID(l.options.AgentID),
		Attempt:      reportAttempt,
		ReportedAt:   l.options.Now().UTC(),
		Result:       result,
		StepOutcomes: steps,
	}
	if _, err := l.options.Client.ReportTaskResult(ctx, string(task.ID), report); err != nil {
		if errors.Is(err, telemetry.ErrTaskLeaseLost) {
			// The Control Plane no longer holds this attempt's lease. Retrying would apply a
			// report to whatever attempt owns the task now, so the loop stops instead.
			logger.Warn("task lease lost before the result was accepted; dropping the report",
				slog.String("outcome", result.Outcome))
			return nil
		}
		if errors.Is(err, telemetry.ErrTaskUnknownOutcome) {
			// The task is already unknown and only reconciliation (#43) may resolve it.
			logger.Warn("task outcome is already unknown; the result needs reconciliation")
			return nil
		}
		return fmt.Errorf("report task result: %w", err)
	}
	logger.Info("task result accepted", slog.String("outcome", result.Outcome))
	l.finishAttempt(ctx, string(task.ID), localAttempt, result.Outcome, logger)
	return nil
}

// finishAttempt records the accepted outcome in the local ledger.
func (l *TaskLoop) finishAttempt(ctx context.Context, taskID string, attempt int64, outcome string, logger *slog.Logger) {
	if isTerminalOutcome(outcome) {
		if err := l.options.Attempts.ForgetAttempt(ctx, taskID); err != nil {
			// A leftover terminal row is harmless: BeginAttempt never executes a row that says
			// the attempt started. It only costs a row.
			logger.Warn("terminal task attempt could not be forgotten", slog.String("error", err.Error()))
		}
		return
	}
	if err := l.options.Attempts.MarkReported(ctx, taskID, attempt, outcome); err != nil {
		// The next claim of this task is reported as unknown rather than executed again.
		logger.Warn("task attempt outcome could not be recorded locally", slog.String("error", err.Error()))
	}
}

// isTerminalOutcome reports whether the reported outcome ends the task.
//
// `unknown` is deliberately not terminal here: the task is still live in the Control Plane until
// reconciliation (#43) resolves it, so the local attempt row is kept.
func isTerminalOutcome(outcome string) bool {
	switch domain.TaskOutcome(outcome) {
	case domain.TaskOutcomeSucceeded, domain.TaskOutcomeFailed,
		domain.TaskOutcomePartiallySucceeded, domain.TaskOutcomeCancelled:
		return true
	default:
		return false
	}
}

// progressReporter builds the throttled progress callback.
//
// Progress is reported on every step transition but not on every percent change: a chatty executor
// would otherwise fill the request budget with values a human cannot read. The last reported
// percent is tracked so a regression is never sent.
//
// The response is not discarded. It is how the Control Plane tells a working Agent that the task
// moved to `cancelling`; the Agent has no second heartbeat that carries that decision.
func (l *TaskLoop) progressReporter(task generated.Task, attempt int64, logger *slog.Logger, onUnsafeLease, onCancellation func()) ProgressReporter {
	last := 0.0
	var confirmedUntil time.Time
	return func(percent float64, currentStep string, steps []generated.TaskStep) {
		if percent < last {
			percent = last
		}
		last = percent
		sent := l.options.Now()
		report := generated.TaskProgressReport{
			TaskID:          task.ID,
			AgentID:         generated.AgentIdentityID(l.options.AgentID),
			Attempt:         &attempt,
			ReportedAt:      sent.UTC(),
			ProgressPercent: percent,
			StepStatuses:    steps,
		}
		if currentStep != "" {
			report.CurrentStepID = &currentStep
		}
		updated, err := l.options.Client.ReportTaskProgress(context.Background(), string(task.ID), report)
		if err != nil {
			// A refusal or malformed acknowledgement is not a lost packet.
			// Only a classified transient failure can use the previous grant.
			if confirmedUntil.IsZero() || !l.options.Now().Before(confirmedUntil) ||
				!errors.Is(err, telemetry.ErrRetryable) || errors.Is(err, telemetry.ErrPermanent) ||
				errors.Is(err, telemetry.ErrPayloadTooLarge) ||
				errors.Is(err, telemetry.ErrTaskLeaseLost) || errors.Is(err, telemetry.ErrTaskUnknownOutcome) {
				logger.Warn("task progress did not confirm safe execution; stopping at checkpoint")
				onUnsafeLease()
				return
			}
			// Only after the running transition can an ordinary delivery loss
			// leave a task headed for reconciliation instead of requeueing.
			logger.Debug("task progress report failed", slog.String("error", err.Error()))
			return
		}
		if updated.ID != task.ID {
			logger.Warn("progress response did not identify the claimed task")
			onUnsafeLease()
			return
		}
		switch updated.Status {
		case generated.TaskStatusRunning:
			// A progress write can succeed past the renewal ceiling. Both
			// timestamps are from the server. Anchor their difference at send
			// time so transport delay consumes the budget, even with clock skew.
			if updated.ClaimedByAgentID == nil || string(*updated.ClaimedByAgentID) != l.options.AgentID ||
				updated.UpdatedAt.IsZero() || updated.LeaseExpiresAt == nil || !updated.LeaseExpiresAt.After(updated.UpdatedAt) {
				logger.Warn("running task did not confirm a live lease for this Agent")
				onUnsafeLease()
				return
			}
			confirmedUntil = sent.Add(updated.LeaseExpiresAt.Sub(updated.UpdatedAt))
			if !l.options.Now().Before(confirmedUntil) {
				logger.Warn("progress confirmation arrived after the lease budget elapsed")
				onUnsafeLease()
				return
			}
		case generated.TaskStatusCancelling:
			logger.Info("the Control Plane requested cancellation; stopping at the next safe checkpoint")
			onCancellation()
		default:
			// Recording progress and transitioning out of claimed are separate
			// writes. HTTP success alone does not establish the second write.
			logger.Warn("progress response did not confirm a running task")
			onUnsafeLease()
		}
	}
}

// runExecutor executes the task, recovering a panic into an unknown outcome.
//
// A panic in an operation adapter is a real possibility (a nil map in a Docker client, a
// malformed systemd response). Letting it escape would crash the Agent and lose the task outcome;
// converting it to `unknown` keeps the side effect classified honestly and lets reconciliation
// decide what happened.
func (l *TaskLoop) runExecutor(ctx context.Context, task generated.Task, progress ProgressReporter) (result generated.TaskResult, steps []generated.TaskStep) {
	defer func() {
		if recovered := recover(); recovered != nil {
			l.options.Logger.Error("task executor panicked; recording an unknown outcome",
				slog.String("task_id", string(task.ID)))
			result = generated.TaskResult{Outcome: string(domain.TaskOutcomeUnknown)}
			steps = nil
		}
	}()
	if ctx == nil {
		ctx = context.Background()
	}
	return l.options.Executor.Execute(ctx, task, progress)
}

// buildTaskLoop constructs the polling loop from the runtime options and the stored identity.
//
// The Agent identity comes from durable local state, not from a flag: an Agent that has not
// enrolled must not poll, and an Agent that has must use exactly the identity it enrolled with.
// A missing transport or identity leaves the loop nil. Without an executor the loop can
// be constructed, but Enabled keeps it out of the scheduler.
func buildTaskLoop(ctx context.Context, options Options, db *state.DB, active func() config.Revision, tracker *health.Tracker) (*TaskLoop, HelperStatus, error) {
	if options.TaskClient == nil {
		options.Logger.Debug("task polling disabled: no control-plane task transport configured")
		return nil, helperStatusNotReady(options, "task polling is disabled: no control-plane task transport is configured"), nil
	}
	identity, err := state.NewIdentityStore(db).Load(ctx)
	if err != nil {
		if errors.Is(err, state.ErrNoIdentity) {
			options.Logger.Debug("task polling disabled: the Agent is not enrolled")
			return nil, helperStatusNotReady(options, "the Agent is not enrolled, so no helper handshake has run"), nil
		}
		return nil, helperStatusNotReady(options, "the Agent identity could not be read"), fmt.Errorf("read Agent identity for task polling: %w", err)
	}
	dockerLifecycle, systemdLifecycle, systemdDropin, helperStatus, err := resolveLifecycleAdapters(ctx, options, identity)
	if err != nil {
		return nil, helperStatus, err
	}
	executor := options.TaskExecutor
	if executor == nil {
		var packageExecutor, operationExecutor TaskExecutor
		if options.PackageUpgrades {
			if options.Host.Packages == nil {
				return nil, helperStatus, errors.New("package upgrades are enabled but no package adapter is configured")
			}
			upgradeHost, ok := options.Host.Packages.(PackageUpgradeHost)
			if !ok {
				return nil, helperStatus, errors.New("package upgrades are enabled but the package adapter cannot apply upgrades")
			}
			networkProbe := options.PackageUpgradeNetworkProbe
			if networkProbe == nil {
				networkProbe = controlPlaneNetworkProbe(options.ServerURL, 5*time.Second)
			}
			var readiness func() health.Report
			if tracker != nil {
				readiness = tracker.Readiness
			}
			built, buildErr := NewPackageExecutor(PackageExecutorOptions{
				NodeID:           identity.NodeID,
				Packages:         upgradeHost,
				Systemd:          options.Host.Systemd,
				SystemdScope:     options.SystemdScope,
				Docker:           options.Host.Docker,
				Health:           readiness,
				NetworkProbe:     networkProbe,
				BatchSize:        options.PackageUpgradeBatchSize,
				StepTimeout:      options.PackageUpgradeStepTimeout,
				HealthTimeout:    options.PackageUpgradeHealthTimeout,
				MinDiskFreeBytes: options.PackageUpgradeMinDiskFreeBytes,
				Now:              options.Now,
				Logger:           options.Logger,
			})
			if buildErr != nil {
				return nil, helperStatus, fmt.Errorf("build package executor: %w", buildErr)
			}
			packageExecutor = built
		}
		if dockerLifecycle != nil || systemdLifecycle != nil {
			built, buildErr := NewOperationExecutor(OperationExecutorOptions{
				NodeID:           identity.NodeID,
				Docker:           options.Host.Docker,
				DockerLifecycle:  dockerLifecycle,
				Systemd:          options.Host.Systemd,
				SystemdLifecycle: systemdLifecycle,
				SystemdDropin:    systemdDropin,
				SystemdScope:     options.SystemdScope,
				DeniedContainers: options.DeniedOperationContainers,
				DeniedUnits:      options.DeniedOperationUnits,
				StepTimeout:      options.OperationStepTimeout,
				Now:              options.Now,
				Logger:           options.Logger,
			})
			if buildErr != nil {
				return nil, helperStatus, fmt.Errorf("build operation executor: %w", buildErr)
			}
			operationExecutor = built
		}
		switch {
		case packageExecutor != nil && operationExecutor != nil:
			executor = NewRoutingExecutor(packageExecutor, operationExecutor)
		case packageExecutor != nil:
			executor = packageExecutor
		case operationExecutor != nil:
			executor = operationExecutor
		}
	}
	wait := options.TaskPollWaitSeconds
	if wait <= 0 {
		wait = 25
	}
	loop, err := NewTaskLoop(TaskLoopOptions{
		Client:          options.TaskClient,
		Executor:        executor,
		AgentID:         identity.AgentIdentityID,
		PollWaitSeconds: wait,
		Attempts:        state.NewTaskStore(db),
		Logger:          options.Logger,
		Now:             options.Now,
	})
	if err != nil {
		return nil, helperStatus, fmt.Errorf("build task loop: %w", err)
	}
	loop.claimConfig = func() ([]generated.AgentCapabilityKind, int64) {
		policy := active()
		return locallyAvailableCapabilities(policy.EnabledCapabilities, options, dockerLifecycle, systemdLifecycle, systemdDropin), policy.Revision
	}
	return loop, helperStatus, nil
}

// helperStatusNotReady is the decision for an Agent that never reached the helper handshake.
//
// The status still says whether a helper is configured and why it was not contacted, so a reader
// never has to guess whether "not connected" means "no helper" or "the Agent is not ready yet".
func helperStatusNotReady(options Options, reason string) HelperStatus {
	if options.PrivilegedHelper == nil {
		return HelperStatus{State: HelperStateNotConfigured, Error: "no restricted privileged helper is configured"}
	}
	mode := options.PrivilegedHelper.Mode
	if mode == "" {
		mode = PrivilegedHelperModeRequired
	}
	return HelperStatus{
		Configured: true,
		State:      HelperStateNotReady,
		Mode:       mode,
		Socket:     options.PrivilegedHelper.SocketPath,
		Error:      reason,
	}
}

// locallyAvailableCapabilities removes operation capabilities this Agent cannot execute.
//
// The Control Plane's enabled set describes what the owner granted, not what this process
// configured. Advertising a capability without its adapter would make the Agent claim work it can
// only fail, so the claim list is narrowed to the locally wired adapters while every other
// capability is untouched.
func locallyAvailableCapabilities(capabilities []generated.AgentCapabilityKind, options Options,
	dockerLifecycle adapters.ContainerLifecycle, systemdLifecycle adapters.UnitLifecycle,
	systemdDropin adapters.UnitDropin) []generated.AgentCapabilityKind {
	docker := dockerLifecycle != nil && options.Host.Docker != nil
	// The systemd capability covers the full management vocabulary, including the protected
	// drop-in operation. An Agent that cannot apply a drop-in must not claim a task type it would
	// then refuse; that would strand the task until its lease expired.
	systemd := systemdLifecycle != nil && options.Host.Systemd != nil && systemdDropin != nil
	packageUpgrade := options.PackageUpgrades && options.Host.Packages != nil
	filtered := make([]generated.AgentCapabilityKind, 0, len(capabilities))
	for _, capability := range capabilities {
		if capability == generated.AgentCapabilityKindDockerLifecycle && !docker {
			continue
		}
		if capability == generated.AgentCapabilityKindSystemdLifecycle && !systemd {
			continue
		}
		if capability == generated.AgentCapabilityKindPackageUpgrade && !packageUpgrade {
			continue
		}
		filtered = append(filtered, capability)
	}
	return filtered
}

// nonNilStrings renders a nil slice as an empty one, because the contract requires both fields.
func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
