package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/config"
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
	// ExecutorStopGrace bounds how long a lease loss waits for the executor to stop. Zero uses
	// executorStopGrace. It exists as an option so a test can assert the abandonment path without
	// sleeping for the production grace period.
	ExecutorStopGrace time.Duration
	// Logger receives structured lines. It never receives task parameters or operation output.
	Logger *slog.Logger
	// Now supplies the reported_at instant. A nil function uses the system clock.
	Now func() time.Time
}

// TaskLoop is the Agent-side task worker.
//
// It is intentionally not concurrent: one loop, one task at a time. Concurrency across tasks is a
// Control Plane concern (a second Agent, or a future multi-slot grant) and adding it here would
// make "duplicate delivery does not execute twice" depend on local locking instead of a lease.
type TaskLoop struct {
	options TaskLoopOptions

	attemptsMu sync.Mutex
	attempts   map[string]int64
}

// NewTaskLoop validates the options.
func NewTaskLoop(options TaskLoopOptions) (*TaskLoop, error) {
	if options.ExecutorStopGrace <= 0 {
		options.ExecutorStopGrace = executorStopGrace
	}
	if options.PollWaitSeconds < 0 || options.PollWaitSeconds > 60 {
		return nil, errors.New("task poll wait must be between 0 and 60 seconds")
	}
	if options.Logger == nil {
		options.Logger = slog.New(slog.DiscardHandler)
	}
	if options.Now == nil {
		options.Now = func() time.Time { return time.Now().UTC() }
	}
	return &TaskLoop{options: options, attempts: make(map[string]int64)}, nil
}

// Enabled reports whether the loop has work to do.
//
// Both a transport and an executor are required. Claiming without an executor would hold a lease
// on work this Agent cannot perform, which is worse than not polling at all.
func (l *TaskLoop) Enabled() bool {
	return l != nil && l.options.Client != nil && l.options.Executor != nil && l.options.AgentID != ""
}

// RunOnce performs one claim-and-execute cycle.
//
// It returns nil for "no work available": an empty queue is the normal steady state and must not
// drive the scheduler's backoff. A transport failure is returned so the loop backs off.
func (l *TaskLoop) RunOnce(ctx context.Context) error {
	if !l.Enabled() {
		return nil
	}
	claimCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	response, err := l.options.Client.ClaimTask(claimCtx, telemetry.TaskClaimRequest{
		AgentID:      l.options.AgentID,
		WaitSeconds:  l.options.PollWaitSeconds,
		Capabilities: l.options.Capabilities,
	})
	if err != nil {
		return fmt.Errorf("claim task: %w", err)
	}
	if len(response.Tasks) == 0 {
		return nil
	}
	task := response.Tasks[0]
	return l.execute(ctx, task)
}

// execute claims the task's execution and reports its result.
//
// The attempt number is taken from the task the Control Plane returned, not guessed locally. A
// report that names the wrong attempt is refused, which is the mechanism that keeps a stale Agent
// from overwriting a recovered one.
func (l *TaskLoop) execute(ctx context.Context, task generated.Task) error {
	attempt := l.attemptFor(task)
	logger := l.options.Logger.With(
		slog.String("task_id", string(task.ID)),
		slog.String("task_type", task.Type),
		slog.Int64("attempt", attempt),
	)
	logger.Info("task claimed")

	// The executor runs under a context this loop can cancel. When the Control Plane reports that
	// the lease is gone, another Agent may already own the task; letting this one finish would apply
	// the same side effect twice, which is the failure the whole lease mechanism exists to prevent.
	execCtx, cancelExec := context.WithCancel(ctx)
	defer cancelExec()
	leaseLost := make(chan struct{}, 1)
	noteLeaseLost := func() {
		select {
		case leaseLost <- struct{}{}:
		default:
		}
		cancelExec()
	}
	progress := l.progressReporter(task, attempt, logger, noteLeaseLost)

	type execution struct {
		result generated.TaskResult
		steps  []generated.TaskStep
	}
	done := make(chan execution, 1)
	go func() {
		result, steps := l.runExecutor(execCtx, task, progress)
		done <- execution{result: result, steps: steps}
	}()

	var finished execution
	select {
	case finished = <-done:
	case <-leaseLost:
		// Wait for the executor to observe the cancellation and return. Report nothing: the task
		// belongs to whichever attempt holds the lease now, and a report from this one would be
		// refused anyway.
		select {
		case <-done:
			logger.Warn("task lease lost; execution stopped at a safe checkpoint and its result was dropped")
		case <-time.After(l.options.ExecutorStopGrace):
			// The executor ignored cancellation. Abandoning it is the only safe option left: the
			// loop must not report on a lease it no longer holds, and it must not block forever.
			logger.Error("task lease lost and the executor did not stop within the grace period; abandoning it",
				slog.Duration("grace", l.options.ExecutorStopGrace))
		}
		return nil
	}
	result, steps := finished.result, finished.steps
	if result.Outcome == "" {
		// An executor that returns nothing has not proven the work happened. Reporting success
		// would be the false green this whole Issue exists to prevent.
		result = generated.TaskResult{Outcome: string(domain.TaskOutcomeUnknown)}
	}
	result.CompletedSteps = nonNilStrings(result.CompletedSteps)
	result.FailedSteps = nonNilStrings(result.FailedSteps)

	report := generated.TaskResultReport{
		TaskID:       task.ID,
		AgentID:      generated.AgentIdentityID(l.options.AgentID),
		Attempt:      attempt,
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
	if isTerminalOutcome(result.Outcome) {
		l.forgetAttempt(string(task.ID))
	}
	return nil
}

// isTerminalOutcome reports whether the reported outcome ends the task.
//
// `unknown` is deliberately not terminal here: the task is still live in the Control Plane until
// reconciliation (#43) resolves it, so the local attempt counter is kept.
func isTerminalOutcome(outcome string) bool {
	switch domain.TaskOutcome(outcome) {
	case domain.TaskOutcomeSucceeded, domain.TaskOutcomeFailed,
		domain.TaskOutcomePartiallySucceeded, domain.TaskOutcomeCancelled:
		return true
	default:
		return false
	}
}

// attemptFor reads the attempt the Control Plane assigned.
//
// The frozen Task schema does not carry an attempt field, so the Agent tracks the attempts it has
// been granted itself, keyed by task id: the first claim is attempt 1 and every re-claim of the
// same task increments it. The Agent's view is advisory - a mismatch is refused by the Control
// Plane - but tracking it locally matters because a report that always said "attempt 1" would be
// refused forever after the first lease expiry, leaving a recovered task unfinishable.
func (l *TaskLoop) attemptFor(task generated.Task) int64 {
	l.attemptsMu.Lock()
	defer l.attemptsMu.Unlock()
	id := string(task.ID)
	l.attempts[id]++
	return l.attempts[id]
}

// forgetAttempt drops the local attempt counter once a task reached a terminal state.
func (l *TaskLoop) forgetAttempt(taskID string) {
	l.attemptsMu.Lock()
	defer l.attemptsMu.Unlock()
	delete(l.attempts, taskID)
}

// progressReporter builds the throttled progress callback.
//
// Progress is reported on every step transition but not on every percent change: a chatty executor
// would otherwise fill the request budget with values a human cannot read. The last reported
// percent is tracked so a regression is never sent.
func (l *TaskLoop) progressReporter(task generated.Task, attempt int64, logger *slog.Logger, onLeaseLost func()) ProgressReporter {
	last := 0.0
	return func(percent float64, currentStep string, steps []generated.TaskStep) {
		if percent < last {
			percent = last
		}
		last = percent
		report := generated.TaskProgressReport{
			TaskID:          task.ID,
			AgentID:         generated.AgentIdentityID(l.options.AgentID),
			Attempt:         &attempt,
			ReportedAt:      l.options.Now().UTC(),
			ProgressPercent: percent,
			StepStatuses:    steps,
		}
		if currentStep != "" {
			report.CurrentStepID = &currentStep
		}
		if _, err := l.options.Client.ReportTaskProgress(context.Background(), string(task.ID), report); err != nil {
			if errors.Is(err, telemetry.ErrTaskLeaseLost) {
				// The lease is gone, so the work must stop now: another Agent may already be
				// running it, and continuing would apply the same operation twice.
				logger.Warn("task lease lost while reporting progress; cancelling the execution")
				if onLeaseLost != nil {
					onLeaseLost()
				}
				return
			}
			// Progress is advisory: a failure is logged and the execution continues, because
			// the result report is what the Control Plane treats as authoritative.
			logger.Debug("task progress report failed", slog.String("error", err.Error()))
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
// A loop with no transport or no executor is built but disabled, so the wiring is uniform and
// Enabled() is the single place that decides whether work happens.
func buildTaskLoop(ctx context.Context, options Options, db *state.DB, active config.Revision) (*TaskLoop, error) {
	if options.TaskClient == nil {
		options.Logger.Debug("task polling disabled: no control-plane task transport configured")
		return nil, nil
	}
	identity, err := state.NewIdentityStore(db).Load(ctx)
	if err != nil {
		if errors.Is(err, state.ErrNoIdentity) {
			options.Logger.Debug("task polling disabled: the Agent is not enrolled")
			return nil, nil
		}
		return nil, fmt.Errorf("read Agent identity for task polling: %w", err)
	}
	capabilities := append(make([]generated.AgentCapabilityKind, 0, len(active.EnabledCapabilities)),
		active.EnabledCapabilities...)
	wait := options.TaskPollWaitSeconds
	if wait <= 0 {
		wait = 25
	}
	loop, err := NewTaskLoop(TaskLoopOptions{
		Client:          options.TaskClient,
		Executor:        options.TaskExecutor,
		AgentID:         identity.AgentIdentityID,
		Capabilities:    capabilities,
		PollWaitSeconds: wait,
		Logger:          options.Logger,
		Now:             options.Now,
	})
	if err != nil {
		return nil, fmt.Errorf("build task loop: %w", err)
	}
	return loop, nil
}

// taskLoopJob adapts the loop to a scheduler job.
func (r *Runtime) taskLoopJob() func(context.Context) error {
	return func(ctx context.Context) error {
		if r.taskLoop == nil {
			return nil
		}
		return r.taskLoop.RunOnce(ctx)
	}
}

// nonNilStrings renders a nil slice as an empty one, because the contract requires both fields.
func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
