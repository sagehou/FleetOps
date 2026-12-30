// Package tasks implements the durable Task Engine application service.
//
// Issue #20 owns the state machine *behaviour*: which transitions are legal, who may drive them,
// what a claim must validate before an Agent is allowed to execute work, how a lost lease is
// recovered and how a late or duplicate report is refused without rewriting history. The state
// vocabulary itself is owned by #3 (`internal/domain/contract`) and the schema by #4; this package
// never redefines either.
//
// # Why the database is the queue
//
// There is no in-memory work list anywhere in this package. A task is acknowledged only after it
// is committed, a claim is an UPDATE that takes a lease, and an expired lease is discovered by
// reading stored rows. That is what makes "the Control Plane restarted and nothing was lost" true
// rather than a property of a process that happened to stay up.
//
// # Why every state change names its precondition
//
// Every write is a compare-and-set on the state the caller observed. A concurrent cancellation,
// lease expiry or Agent report therefore produces a conflict the caller can retry or report,
// instead of a silent overwrite that leaves the audit trail describing a sequence of states that
// never existed.
//
// # Idempotency
//
// Two different keys are involved and they are not interchangeable:
//
//   - the creation key (`Idempotency-Key` on submission) makes submit retry-safe: the same key
//     returns the original task instead of creating a second one;
//   - the attempt number makes reporting retry-safe: a repeated result for the same attempt is
//     acknowledged without rewriting the outcome, and a report for a superseded attempt is
//     refused as stale.
//
// # Audit
//
// Every accepted transition and every cancellation decision is appended through the Issue #33
// chain in the same transaction as the state change it describes. A task change that cannot be
// audited does not commit, which is the rule from docs/SECURITY-INVARIANTS.md.
//
// A refusal is audited when it is an authorization decision about the caller: an Agent whose own
// grant no longer covers its node is refused with 403, and the HTTP adapter chains that as
// `authz.denied`. A refusal that is only queue dynamics — the candidate list is global, so every
// Agent sees tasks targeted at other nodes — is counted and logged instead of chained. Chaining
// those would write an audit event per candidate per poll, which turns a routine poll into chain
// noise and buries the denials that matter.
package tasks

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Errors the adapter maps onto stable problem codes.
var (
	// ErrForbidden reports a caller without the required permission or resource scope.
	ErrForbidden = errors.New("task operation is not authorized")
	// ErrInvalid reports a malformed or internally inconsistent request.
	ErrInvalid = errors.New("invalid task request")
	// ErrNotFound reports a missing task.
	ErrNotFound = errors.New("task not found")
	// ErrConflict reports a request that conflicts with the stored state.
	ErrConflict = errors.New("task state conflicts with the request")
	// ErrNotCancellable reports a cancellation of a terminal or unknown task.
	ErrNotCancellable = errors.New("the task is not cancellable")
	// ErrLeaseLost reports a report from an attempt that no longer holds the lease.
	ErrLeaseLost = errors.New("the task lease is no longer held by this attempt")
	// ErrAwaitingReconciliation reports a result report against an unknown outcome.
	ErrAwaitingReconciliation = errors.New("the task outcome is unknown and must be reconciled")
	// ErrIdempotencyConflict reports the same creation key reused with different content.
	ErrIdempotencyConflict = errors.New("the task idempotency key was reused with a different request")
	// ErrPlanNotExecutable reports a plan that is not approved, expired, or already executed.
	ErrPlanNotExecutable = errors.New("the plan is not executable")
)

// Documented limits. They bound every unbounded input an Agent or an operator can send.
const (
	// DefaultLease is the lease an Agent gets when it asks for a claim without a hint.
	DefaultLease = 60 * time.Second
	// MinLease and MaxLease bound the requested hint. A shorter lease than MinLease would expire
	// between two progress reports; a longer one would keep dead work invisible for too long.
	MinLease = 15 * time.Second
	MaxLease = 10 * time.Minute

	// MaxClaimCandidates bounds how many rows one claim scan considers. A candidate the Agent
	// cannot run is skipped, so the bound also bounds the refusal diagnostics.
	MaxClaimCandidates = 32
	// MaxTaskSteps mirrors the contract's maxItems for the task step array.
	MaxTaskSteps = 100
	// MaxTargets mirrors the contract's maxItems for the task target array.
	MaxTargets = 500

	// SweepBatch bounds how many rows one expiry pass touches.
	SweepBatch = 100

	// DefaultTaskTTL is how long a submitted task stays claimable when its plan declares no
	// shorter window. It is a hard ceiling rather than a suggestion: a task that nobody claims
	// must stop being claimable, or an accepted-but-abandoned operation would sit in the queue
	// forever and could be picked up long after the situation it was planned for changed.
	DefaultTaskTTL = 2 * time.Hour
	// MaxAttemptDuration caps how long one attempt may hold a task, renewals included.
	//
	// A progress report renews the lease because it is the only liveness signal a long step
	// produces, but without a ceiling an Agent that reports progress forever would hold the task
	// indefinitely and the sweep would never recover it. The cap is measured from the claim, so it
	// bounds the attempt rather than each renewal.
	MaxAttemptDuration = 30 * time.Minute

	// MinTaskTTL and MaxTaskTTL bound the configured value. A shorter TTL than MinTaskTTL would
	// expire work between submission and the first poll; a longer one would let an abandoned task
	// outlive the approval that authorized it.
	MinTaskTTL = 1 * time.Minute
	MaxTaskTTL = 24 * time.Hour
)

// AuditTxRecorder appends one audit event inside the caller's write transaction.
type AuditTxRecorder interface {
	RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error)
}

// TransactionRunner runs one mutation and its audit record in one write transaction.
type TransactionRunner interface {
	WriteTx(ctx context.Context, fn func(ctx context.Context, repos persistence.Repositories) error) error
}

// ReadRunner runs a multi-statement read in one consistent snapshot.
type ReadRunner interface {
	ReadTx(ctx context.Context, fn func(ctx context.Context, repos persistence.Repositories) error) error
}

// ImpactAnalyzer is the narrow Issue #41 port the plan service uses.
//
// It is deliberately two methods, not the whole Resource Graph surface: plan creation captures a
// read-only snapshot, and submission re-runs the same analysis as an execution precondition. A
// nil analyzer is valid for embedders and focused tests; in that case a plan records the explicit
// empty snapshot rather than guessing impact. The Control Plane wires the real graph service.
type ImpactAnalyzer interface {
	AnalyzeImpact(ctx context.Context, actor app.Actor, request app.ImpactRequest) (app.ImpactAnalysis, error)
	VerifyImpactComplete(ctx context.Context, actor app.Actor, request app.ImpactRequest) (domain.ImpactSnapshot, error)
}

// Config configures the Task Engine.
type Config struct {
	// Store is the persistence surface. It is required.
	Store persistence.Store
	// AuditTx is the transaction-scoped audit writer. It is required: a task change that cannot
	// be chained is not committed.
	AuditTx AuditTxRecorder
	// Tx runs a mutation and its audit record atomically. Required.
	Tx TransactionRunner
	// ReadTx gives a consistent multi-statement read. Required.
	ReadTx ReadRunner
	// Clock supplies timestamps. Zero uses UTC system time.
	Clock domain.Clock
	// NewID overrides identifier generation in tests.
	NewID func() (string, error)
	// LeaseDuration is the default claim lease. Zero uses DefaultLease.
	LeaseDuration time.Duration
	// MaxAttemptDuration caps how long one attempt may hold a task, renewals included. Zero uses
	// MaxAttemptDuration.
	MaxAttemptDuration time.Duration
	// TaskTTL is the maximum lifetime of a submitted task. Zero uses DefaultTaskTTL. The task's
	// deadline is the earlier of this and the plan's approval expiry, so a task can never outlive
	// the approval that authorized it.
	TaskTTL time.Duration
	// Impact captures and revalidates the #41 impact snapshot. Nil records the explicit empty
	// snapshot; the Control Plane always wires the Resource Graph service.
	Impact ImpactAnalyzer
	// Logger receives operational lines. It never receives task parameters, log text or secrets.
	Logger *slog.Logger
	// Events receives post-commit task changes for the MCP subscription channel. Nil is valid:
	// polling remains the authoritative observation path.
	Events EventSink
	// Transitions receives committed state changes after the task row and its audit record
	// commit. Nil is valid. An implementation must not change the task and must return promptly;
	// the engine bounds the call and never lets its failure affect the task result.
	Transitions domain.TaskTransitionObserver
}

// Service implements app.TaskService and app.PlanService.
//
// Both interfaces are implemented here because the two workflows share one invariant: a task can
// only exist as the execution of an approved, fingerprinted plan, and only that same service may
// bind them. Splitting them across packages is how an adapter ends up able to submit without a
// plan.
type Service struct {
	store       persistence.Store
	auditTx     AuditTxRecorder
	tx          TransactionRunner
	readTx      ReadRunner
	clock       domain.Clock
	newID       func() (string, error)
	lease       time.Duration
	maxAttempt  time.Duration
	taskTTL     time.Duration
	impact      ImpactAnalyzer
	logger      *slog.Logger
	events      EventSink
	transitions domain.TaskTransitionObserver
	cursors     taskCursors
}

var (
	_ app.TaskService = (*Service)(nil)
	_ app.PlanService = (*Service)(nil)
)

// New validates the configuration.
func New(config Config) (*Service, error) {
	switch {
	case config.Store == nil:
		return nil, errors.New("tasks: store is required")
	case config.AuditTx == nil:
		return nil, errors.New("tasks: an audit writer is required: a task change without its audit record must not commit")
	case config.Tx == nil:
		return nil, errors.New("tasks: a transaction runner is required")
	case config.ReadTx == nil:
		return nil, errors.New("tasks: a read transaction runner is required")
	}
	if config.Clock == nil {
		config.Clock = domain.SystemClock{}
	}
	if config.NewID == nil {
		config.NewID = idgen.UUID
	}
	lease := config.LeaseDuration
	if lease <= 0 {
		lease = DefaultLease
	}
	if lease < MinLease || lease > MaxLease {
		return nil, fmt.Errorf("tasks: lease duration %s is outside the documented range %s..%s", lease, MinLease, MaxLease)
	}
	maxAttempt := config.MaxAttemptDuration
	if maxAttempt <= 0 {
		maxAttempt = MaxAttemptDuration
	}
	if maxAttempt < 2*MinLease || maxAttempt > MaxTaskTTL {
		return nil, fmt.Errorf("tasks: maximum attempt duration %s is outside the documented range %s..%s",
			maxAttempt, 2*MinLease, MaxTaskTTL)
	}
	taskTTL := config.TaskTTL
	if taskTTL <= 0 {
		taskTTL = DefaultTaskTTL
	}
	if taskTTL < MinTaskTTL || taskTTL > MaxTaskTTL {
		return nil, fmt.Errorf("tasks: task TTL %s is outside the documented range %s..%s", taskTTL, MinTaskTTL, MaxTaskTTL)
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Service{
		store:       config.Store,
		auditTx:     config.AuditTx,
		tx:          config.Tx,
		readTx:      config.ReadTx,
		clock:       config.Clock,
		newID:       config.NewID,
		lease:       lease,
		maxAttempt:  maxAttempt,
		taskTTL:     taskTTL,
		impact:      config.Impact,
		logger:      logger,
		events:      config.Events,
		transitions: config.Transitions,
	}, nil
}

// Now reports the service clock.
func (s *Service) Now() domain.Timestamp { return s.clock.Now().UTC() }

// LeaseDuration reports the configured default lease.
func (s *Service) LeaseDuration() time.Duration { return s.lease }

// TaskAttempts returns the lease history of one task.
func (s *Service) TaskAttempts(ctx context.Context, actor app.Actor, id domain.TaskID) ([]app.TaskAttempt, error) {
	task, err := s.GetTask(ctx, actor, id)
	if err != nil {
		return nil, err
	}
	stored, err := s.store.Tasks().ListTaskAttempts(ctx, task.ID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	out := make([]app.TaskAttempt, 0, len(stored))
	for _, attempt := range stored {
		out = append(out, app.TaskAttempt{
			Attempt:        attempt.Attempt,
			AgentID:        attempt.AgentID,
			ClaimedAt:      attempt.ClaimedAt,
			LeaseExpiresAt: attempt.LeaseExpiresAt,
			FinishedAt:     attempt.FinishedAt,
		})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

// ListTasks returns one scope-filtered cursor page.
func (s *Service) ListTasks(ctx context.Context, actor app.Actor, filter app.TaskFilter, page app.PageRequest) (app.ListResult[domain.Task], error) {
	if err := requireRead(actor); err != nil {
		return app.ListResult[domain.Task]{}, err
	}
	for _, status := range filter.Statuses {
		if !contract.TaskLifecycleIsKnown(status) {
			return app.ListResult[domain.Task]{}, validationError("status", "the status filter contains an undeclared value")
		}
	}
	scope := actor.NodeScope()
	limit := clampPageLimit(page.Limit)
	descending := strings.EqualFold(page.Order, "desc")
	if page.Order != "" && !descending && !strings.EqualFold(page.Order, "asc") {
		return app.ListResult[domain.Task]{}, validationError("order", "invalid task sort order")
	}
	binding, err := taskCursorBinding(actor, filter, descending)
	if err != nil {
		return app.ListResult[domain.Task]{}, err
	}
	key, err := s.cursors.resolve(page.Cursor, binding, s.Now())
	if err != nil {
		return app.ListResult[domain.Task]{}, err
	}
	query := persistence.TaskFilter{
		Statuses:        filter.Statuses,
		NodeID:          filter.NodeID,
		From:            filter.From,
		To:              filter.To,
		Scoped:          true,
		Unrestricted:    scope.Unrestricted,
		AllowedNodeIDs:  scope.NodeIDs,
		AllowedGroupIDs: scope.GroupIDs,
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		now := s.Now()
		query.AgentID = &actor.Principal.ID
		query.LeaseActiveAt = &now
	}
	stored, err := s.store.Tasks().ListTasks(ctx, query, persistence.Page{
		Cursor: key, Limit: limit, Descending: descending,
	})
	if errors.Is(err, persistence.ErrEmptyPage) {
		return app.ListResult[domain.Task]{}, invalidTaskCursor()
	}
	if err != nil {
		return app.ListResult[domain.Task]{}, mapStoreError(err)
	}
	next, err := s.cursors.issue(stored.NextCursor, binding, s.Now())
	if err != nil {
		return app.ListResult[domain.Task]{}, err
	}
	return app.ListResult[domain.Task]{
		Items: stored.Items,
		Page: app.Page{
			NextCursor: next,
			HasMore:    stored.HasMore,
			Limit:      limit,
		},
	}, nil
}

// GetTask returns one task after per-object authorization.
func (s *Service) GetTask(ctx context.Context, actor app.Actor, id domain.TaskID) (domain.Task, error) {
	if err := requireRead(actor); err != nil {
		return domain.Task{}, err
	}
	task, err := s.store.Tasks().GetTask(ctx, id)
	if err != nil {
		return domain.Task{}, mapStoreError(err)
	}
	if err := s.authorizeTask(ctx, actor, task); err != nil {
		return domain.Task{}, err
	}
	return task, nil
}

// authorizeTask checks that every target of a task is inside the caller's scope.
//
// A task that targets several nodes is readable only when all of them are authorized: returning
// the task for a partially covered target set would leak the existence of the nodes the caller
// may not see.
func (s *Service) authorizeTask(ctx context.Context, actor app.Actor, task domain.Task) error {
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		// Ownership is necessary in addition to scope. An expired lease may still
		// have an owner recorded until the next sweep.
		if task.ClaimedByAgentID == nil || *task.ClaimedByAgentID != actor.Principal.ID ||
			task.LeaseExpiresAt == nil || !task.LeaseExpiresAt.After(s.Now()) ||
			(task.Status() != contract.TaskStatusClaimed && task.Status() != contract.TaskStatusRunning &&
				task.Status() != contract.TaskStatusCancelling) {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the task is not leased to this Agent")
		}
	}
	if actor.HasInstanceScope() {
		return nil
	}
	scope := actor.NodeScope()
	if scope.Empty() {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the task is outside the caller's resource scope")
	}
	covered := 0
	for _, target := range task.Targets {
		switch target.Type {
		case contract.ScopeTypeInstance:
			// An instance-scoped target is wider than any narrow grant, so the narrow caller
			// cannot see it.
			return app.NewAuthError(app.AuthCodePermissionDenied, "the task targets the whole instance")
		case contract.ScopeTypeNode:
			if !scope.AllowsNode(target.ID, nil) && !s.nodeGroupCovered(ctx, scope, target.ID) {
				return app.NewAuthError(app.AuthCodePermissionDenied, "the task is outside the caller's resource scope")
			}
			covered++
		case contract.ScopeTypeNodeGroup:
			if !grantCoversGroup(scope, target.ID) {
				return app.NewAuthError(app.AuthCodePermissionDenied, "the task is outside the caller's resource scope")
			}
			covered++
		case contract.ScopeTypeResource:
			nodeID, groupID, ok := s.resourceNode(ctx, target.ID)
			if !ok || !scope.AllowsNode(nodeID, groupID) {
				return app.NewAuthError(app.AuthCodePermissionDenied, "the task targets a resource outside the caller's resource scope")
			}
			covered++
		default:
			return app.NewAuthError(app.AuthCodePermissionDenied, "the task targets a resource the caller cannot see")
		}
	}
	if covered == 0 {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the task has no target the caller can see")
	}
	return nil
}

// nodeGroupCovered resolves a node's group when a group-scoped grant could cover it.
func (s *Service) nodeGroupCovered(ctx context.Context, scope domain.NodeScopeGrant, nodeID domain.NodeID) bool {
	if len(scope.GroupIDs) == 0 {
		return false
	}
	node, err := s.store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		return false
	}
	return scope.AllowsNode(nodeID, node.NodeGroupID)
}

// grantCoversGroup reports whether the grant names this group.
func grantCoversGroup(scope domain.NodeScopeGrant, groupID domain.NodeGroupID) bool {
	if scope.Unrestricted {
		return true
	}
	for _, allowed := range scope.GroupIDs {
		if allowed == groupID {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Submission (PlanService)
// ---------------------------------------------------------------------------

// SubmitTask binds an approved plan to its single execution task.
//
// The prompt's invariant is "one Plan ID creates at most one execution task", so the duplicate
// check runs before anything is written and the binding is written in the same transaction as the
// task. A duplicate submission returns the original task with replayed=true; a mismatched
// fingerprint is a distinct failure (`plan_fingerprint_mismatch`), because it means the caller is
// holding a different plan than the one the Control Plane approved.
func (s *Service) SubmitTask(ctx context.Context, actor app.Actor, planID domain.PlanID, expectedFingerprint string, idempotencyKey string) (app.IdempotentResult[domain.Task], error) {
	if err := requireOperate(actor); err != nil {
		return app.IdempotentResult[domain.Task]{}, err
	}
	if strings.TrimSpace(planID) == "" {
		return app.IdempotentResult[domain.Task]{}, validationError("plan_id", "a plan id is required")
	}
	if idempotencyKey != "" && (len(idempotencyKey) < 8 || len(idempotencyKey) > 128) {
		return app.IdempotentResult[domain.Task]{}, validationError("Idempotency-Key", "the idempotency key must be between 8 and 128 characters")
	}
	now := s.Now()
	plan, err := s.store.Tasks().GetStoredPlan(ctx, planID)
	if err != nil {
		return app.IdempotentResult[domain.Task]{}, mapStoreError(err)
	}
	// A replay returns task data, so it needs the same current scope as a new binding.
	if !s.actorHasScopesFor(ctx, actor, plan.Targets) {
		return app.IdempotentResult[domain.Task]{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the plan targets a node outside the caller's resource scope")
	}
	if expectedFingerprint != "" && expectedFingerprint != plan.Fingerprint {
		return app.IdempotentResult[domain.Task]{}, app.NewAuthError(app.AuthCodePlanFingerprintMismatch,
			"the submitted fingerprint does not match the stored plan")
	}
	// A duplicate submission is answered before the executable checks: the plan is already
	// bound, so it is no longer `approved`, and reporting "not executable" for a replay would be
	// indistinguishable from a real refusal.
	if plan.TaskID != nil {
		existing, existingErr := s.store.Tasks().GetTask(ctx, *plan.TaskID)
		if existingErr != nil {
			return app.IdempotentResult[domain.Task]{}, mapStoreError(existingErr)
		}
		return app.IdempotentResult[domain.Task]{Value: existing, Replayed: true}, nil
	}
	if existing, existingErr := s.store.Tasks().FindTaskByPlan(ctx, planID); existingErr == nil {
		return app.IdempotentResult[domain.Task]{Value: existing, Replayed: true}, nil
	} else if !errors.Is(existingErr, persistence.ErrNotFound) {
		return app.IdempotentResult[domain.Task]{}, mapStoreError(existingErr)
	}
	if plan.SupersededBy != nil && *plan.SupersededBy != "" {
		domainPlan, hydrateErr := planFromStorage(plan)
		if hydrateErr != nil {
			return app.IdempotentResult[domain.Task]{}, mapStoreError(hydrateErr)
		}
		return app.IdempotentResult[domain.Task]{}, s.refusePlanExecution(ctx, actor, domainPlan,
			"plan_superseded", app.AuthCodePlanNotExecutable, map[string]any{
				"superseded_by": *plan.SupersededBy,
			})
	}
	if err := executable(plan, now); err != nil {
		return app.IdempotentResult[domain.Task]{}, err
	}
	if err := s.validatePackageUpgradeSubmission(ctx, plan, now); err != nil {
		return app.IdempotentResult[domain.Task]{}, err
	}
	if idempotencyKey != "" {
		existing, keyErr := s.store.Tasks().FindTaskByIdempotencyKey(ctx, actor.Principal.Kind, actor.Principal.ID, idempotencyKey)
		switch {
		case keyErr == nil:
			if existing.PlanID != nil && *existing.PlanID == planID {
				return app.IdempotentResult[domain.Task]{Value: existing, Replayed: true}, nil
			}
			return app.IdempotentResult[domain.Task]{}, app.NewAuthError(app.AuthCodeIdempotencyConflict,
				"the idempotency key was already used for a different plan")
		case !errors.Is(keyErr, persistence.ErrNotFound):
			return app.IdempotentResult[domain.Task]{}, mapStoreError(keyErr)
		}
	}
	// The executable checks above answer "is the lifecycle open?". They are necessary but not
	// sufficient: the plan was approved against a target set, a graph snapshot and a fingerprint,
	// and all three can drift before this instant. The precheck re-derives them and refuses with a
	// stable reason instead of binding work nobody approved.
	if err := s.revalidatePlanForExecution(ctx, actor, plan, now); err != nil {
		return app.IdempotentResult[domain.Task]{}, err
	}

	taskID, idErr := s.newID()
	if idErr != nil {
		return app.IdempotentResult[domain.Task]{}, fmt.Errorf("generate task id: %w", idErr)
	}
	task, buildErr := s.buildTask(ctx, taskID, plan, actor, now, idempotencyKey)
	if buildErr != nil {
		return app.IdempotentResult[domain.Task]{}, buildErr
	}
	err = s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := requireActivePrincipal(ctx, repos, actor.Principal); err != nil {
			return err
		}
		if createErr := repos.Tasks().CreateTask(ctx, *task); createErr != nil {
			return createErr
		}
		if plan.TaskType == corepackages.TaskTypePackageUpgrade {
			nodeID, _, nodeErr := packagePlanTargets(plan.Targets)
			if nodeErr != nil {
				return nodeErr
			}
			if lockErr := repos.Tasks().AcquirePackageUpgradeLock(ctx, nodeID, planID, task.ID, now); lockErr != nil {
				return lockErr
			}
		}
		// A Critical plan that was blocked by uncertain relationships needed an Owner override.
		// The plan to task binding above is the one and only use: recording the consumption in
		// the same transaction makes "one-time" a committed fact rather than a promise.
		if plan.Risk == contract.RiskLevelCritical && plan.ApprovalID != nil &&
			len(plan.Impact.BlockingRelationships()) > 0 {
			storedApproval, approvalErr := repos.Plans().GetApproval(ctx, *plan.ApprovalID)
			if approvalErr != nil {
				return approvalErr
			}
			if consumeErr := s.recordOverrideConsumption(ctx, repos, actor, *task, storedApproval); consumeErr != nil {
				return consumeErr
			}
		}
		return s.recordAudit(ctx, repos, actor, domain.AuditActionTaskCreated, *task, nil, map[string]any{
			"plan_id":              planID,
			"plan_fingerprint":     plan.Fingerprint,
			"impact_source":        string(plan.ImpactProvenance.Source),
			"impact_graph_version": plan.ImpactProvenance.GraphVersion,
			"task_type":            task.Type,
			"risk":                 string(task.Risk),
			"step_count":           len(task.Steps),
			"requires_approval":    plan.RequiresApproval,
			"status":               string(task.Status()),
		})
	})
	if err != nil {
		// A concurrent submission of the same plan wins the unique index; the original is
		// returned instead of surfacing a raw conflict, which is exactly what "duplicate
		// submission returns the original task" promises.
		if errors.Is(err, persistence.ErrConflict) {
			if existing, existingErr := s.store.Tasks().FindTaskByPlan(ctx, planID); existingErr == nil {
				return app.IdempotentResult[domain.Task]{Value: existing, Replayed: true}, nil
			}
			// The plan binding is a compare-and-set on `approved` inside the same transaction as
			// the task insert. A conflict with no other task means the plan moved between the
			// precheck and the write (for example, it was revoked or expired concurrently).
			return app.IdempotentResult[domain.Task]{}, app.NewAuthError(app.AuthCodePlanNotExecutable,
				"the plan is no longer approved, unexpired and unbound")
		}
		return app.IdempotentResult[domain.Task]{}, mapStoreError(err)
	}
	stored, err := s.store.Tasks().GetTask(ctx, task.ID)
	if err != nil {
		return app.IdempotentResult[domain.Task]{}, mapStoreError(err)
	}
	s.publish(stored)
	return app.IdempotentResult[domain.Task]{Value: stored}, nil
}

// executable reports whether a plan may be bound to an execution now.
func executable(plan persistence.StoredPlan, now domain.Timestamp) error {
	if plan.SupersededBy != nil && *plan.SupersededBy != "" {
		return app.NewAuthError(app.AuthCodePlanNotExecutable,
			"the plan was superseded by a newer version")
	}
	if plan.DryRunOnly {
		return app.NewAuthError(app.AuthCodePlanNotExecutable, "a dry-run-only plan cannot be executed")
	}
	if plan.Status != contract.PlanStatusApproved {
		return app.NewAuthError(app.AuthCodePlanNotExecutable,
			"the plan must be approved before it can execute; current state is "+string(plan.Status))
	}
	if !now.Before(plan.ExpiresAt) {
		return app.NewAuthError(app.AuthCodeApprovalExpired, "the plan approval window has closed")
	}
	return nil
}

// buildTask materialises the task from the immutable plan.
//
// The plan is the only source of targets, steps and risk. A caller-supplied value is never merged
// in: doing so would let an adapter widen a target set that was approved for something else.
func (s *Service) buildTask(ctx context.Context, id string, plan persistence.StoredPlan, actor app.Actor, now domain.Timestamp, idempotencyKey string) (*domain.Task, error) {
	task, err := domain.NewTask(id, plan.TaskType, plan.Risk, actor.Principal, now)
	if err != nil {
		return nil, err
	}
	task.PlanID = &plan.ID
	task.PlanFingerprint = plan.Fingerprint
	if plan.ApprovalID != nil {
		task.ApprovalID = plan.ApprovalID
	}
	task.IdempotencyKey = idempotencyKey
	task.Targets = append([]domain.ResourceScope(nil), plan.Targets...)
	if len(task.Targets) == 0 || len(task.Targets) > MaxTargets {
		return nil, validationError("targets", "the task must target between 1 and 500 resources")
	}
	if len(plan.Steps) == 0 || len(plan.Steps) > MaxTaskSteps {
		return nil, validationError("steps", "the task must contain between 1 and 100 steps")
	}
	steps := make([]domain.TaskStep, 0, len(plan.Steps))
	for _, step := range plan.Steps {
		hydrated, stepErr := domain.HydrateTaskStep(step.StepID, contract.TaskStepLifecycleInitial, step.Operation)
		if stepErr != nil {
			return nil, stepErr
		}
		hydrated.DependsOn = append([]string(nil), step.DependsOn...)
		hydrated.FailurePolicy = step.FailurePolicy
		// The parameter binding travels with the step: the hash ties it to the approval, and the
		// declared names let the claim validate the step's parameter schema before it is leased.
		hydrated.ParametersHash = step.ParametersHash
		hydrated.Parameters = append([]string(nil), step.Parameters...)
		steps = append(steps, *hydrated)
	}
	if plan.TaskType == domain.OperationSystemdDropinApply {
		if len(steps) != 1 {
			return nil, validationError("steps", "a drop-in plan must contain exactly one step")
		}
		revision, revisionErr := s.store.SystemdAdmin().DropinRevisionForPlan(ctx, plan.ID)
		if revisionErr != nil {
			return nil, mapStoreError(revisionErr)
		}
		if revision.ContentDigest == "" || revision.Content == "" {
			return nil, errors.New("the drop-in revision is incomplete")
		}
		dropin := map[string]any{
			"name":     revision.DropinName,
			"content":  revision.Content,
			"revision": revision.ContentDigest,
		}
		if revision.BeforeDigest != "" {
			dropin["before"] = revision.BeforeDigest
		}
		steps[0].Checkpoint = map[string]any{"systemd_dropin": dropin}
	}
	task.Steps = steps
	if err := task.ValidateIntegrity(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	// The plan was already approved before it could be submitted, so the task walks the declared
	// path to `approved` rather than being written there directly: `queued` ->
	// `awaiting_approval` -> `approved` for a plan that required a decision, or `queued` ->
	// `approved` (`approval_not_required`) for one that did not. Applying the triggers keeps the
	// task on the contract's state machine even at creation, so a reader cannot tell a task that
	// skipped a state from one that never had to enter it.
	if err := approveNewTask(task, plan.RequiresApproval, now); err != nil {
		return nil, err
	}
	// Every task gets a deadline. Without one the expiry sweep skips the row (it only reads rows
	// with a non-NULL `expires_at`), so a submitted-but-never-claimed task would stay claimable
	// forever and could be executed long after the situation it was planned for changed.
	//
	// The deadline is the earlier of the configured TTL and the plan's approval expiry: executing
	// after the approval window closed would be executing on a lapsed authorization, so the task
	// must not outlive it even when the TTL is longer.
	deadline := now.Add(s.taskTTL)
	if plan.ExpiresAt.Before(deadline) {
		deadline = plan.ExpiresAt
	}
	task.ExpiresAt = &deadline
	task.UpdatedAt = now
	return task, nil
}

// approveNewTask drives a freshly created task to `approved` through declared triggers.
func approveNewTask(task *domain.Task, requiresApproval bool, now domain.Timestamp) error {
	if !requiresApproval {
		return task.ApplyTrigger("approval_not_required", now)
	}
	if err := task.ApplyTrigger("approval_required", now); err != nil {
		return fmt.Errorf("require approval: %w", err)
	}
	if err := task.ApplyTrigger("approval_granted", now); err != nil {
		return fmt.Errorf("grant approval: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Cancellation
// ---------------------------------------------------------------------------

// CancelTask requests a cancellation.
//
// The three outcomes are the ones the contract describes, and each has its own trigger:
//
//   - queued/awaiting_approval/approved: nothing has been executed, so cancellation is immediate
//     (`cancelled_before_start`);
//   - claimed: an Agent holds the lease but has not started, so the stop is cooperative
//     (`cancel_requested` -> `cancelling`) and becomes `cancelled` only when the Agent confirms;
//   - running: cooperative stop at the next safe checkpoint (`cancel_requested` -> `cancelling`);
//   - cancelling: a second request is acknowledged idempotently instead of failing, because a
//     retried cancellation must be safe;
//   - terminal or unknown: `409 task_not_cancellable`.
func (s *Service) CancelTask(ctx context.Context, actor app.Actor, id domain.TaskID, reason app.CancellationReason) (app.TaskCancellation, error) {
	if err := requireOperate(actor); err != nil {
		return app.TaskCancellation{}, err
	}
	code := strings.TrimSpace(reason.Code)
	note := strings.TrimSpace(reason.Note)
	if code == "" || len(code) > 64 {
		return app.TaskCancellation{}, validationError("reason_code", "a stable reason code of at most 64 characters is required")
	}
	if len(note) > 512 {
		return app.TaskCancellation{}, validationError("reason_note", "the reason note must be at most 512 characters")
	}
	now := s.Now()
	var result app.TaskCancellation
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		task, err := repos.Tasks().GetTask(ctx, id)
		if err != nil {
			return err
		}
		if err := s.authorizeTask(ctx, actor, task); err != nil {
			return err
		}
		sequence, err := repos.Tasks().NextCancellationSequence(ctx, task.ID)
		if err != nil {
			return err
		}
		record := persistence.TaskCancelRecord{
			TaskID:      task.ID,
			Sequence:    sequence,
			RequestedAt: now,
			ActorKind:   actor.Principal.Kind,
			ActorID:     actor.Principal.ID,
			ReasonCode:  code,
			ReasonNote:  note,
			Outcome:     persistence.TaskCancellationAccepted,
		}
		trigger, ok := cancellationTrigger(task.Status())
		if !ok {
			record.Outcome = persistence.TaskCancellationRefused
			record.RefusalCode = "task_not_cancellable"
			if err := repos.Tasks().RecordCancellation(ctx, record); err != nil {
				return err
			}
			return errNotCancellable(task)
		}
		previous := task.Status()
		if trigger != "" {
			if err := task.ApplyTrigger(trigger, now); err != nil {
				return fmt.Errorf("apply cancellation: %w", err)
			}
			requested := now
			if task.CancellationRequested == nil {
				task.CancellationRequested = &requested
			}
			if err := repos.Tasks().SetTaskState(ctx, task, previous); err != nil {
				return err
			}
			if err := s.recordAudit(ctx, repos, actor, domain.AuditActionTaskTransitioned, task,
				&trigger, map[string]any{
					"from":        string(previous),
					"to":          string(task.Status()),
					"reason_code": code,
				}); err != nil {
				return err
			}
		}
		if err := repos.Tasks().RecordCancellation(ctx, record); err != nil {
			return err
		}
		stored, err := repos.Tasks().GetTask(ctx, task.ID)
		if err != nil {
			return err
		}
		result.Task = stored
		result.StopRequestedAt = stored.CancellationRequested
		result.AlreadyInEffect = trigger == ""
		return nil
	})
	if err != nil {
		return app.TaskCancellation{}, mapStoreError(err)
	}
	s.publish(result.Task)
	s.observe(ctx, result.Task)
	return result, nil
}

// cancellationTrigger returns the trigger a cancellation applies from a state.
//
// An empty trigger with ok=true means the cancellation is already in effect (`cancelling`): the
// request is recorded and acknowledged without a second transition, so a retried cancellation is
// idempotent rather than a conflict.
func cancellationTrigger(status domain.TaskStatus) (string, bool) {
	switch status {
	case contract.TaskStatusQueued, contract.TaskStatusAwaitingApproval, contract.TaskStatusApproved:
		return "cancelled_before_start", true
	case contract.TaskStatusClaimed, contract.TaskStatusRunning:
		return "cancel_requested", true
	case contract.TaskStatusCancelling:
		return "", true
	default:
		return "", false
	}
}

// errNotCancellable renders the stable refusal.
func errNotCancellable(task domain.Task) error {
	if task.Status() == contract.TaskStatusUnknown {
		return app.NewAuthError(app.AuthCodeTaskUnknownOutcome,
			"the task outcome is unknown; reconcile it instead of cancelling")
	}
	return app.NewAuthError(app.AuthCodeTaskNotCancellable,
		"the task is already terminal and cannot be cancelled")
}

// ---------------------------------------------------------------------------
// Claims (Agent surface)
// ---------------------------------------------------------------------------

// ClaimTask is the Agent long poll.
//
// The claim is one transaction: the service selects candidates, validates each against the
// Agent's identity, node, scope, parameter schema, capabilities and task integrity, takes the
// lease on the first acceptable one and appends the audit record. A candidate that fails
// validation is skipped and counted under its stable reason, so an empty result carries a
// diagnosis instead of silence.
//
// The caller-level authorization checks run before the scan and fail the poll instead of being
// counted: a non-Agent principal, an Agent claiming for another identity, an inactive identity and
// a revoked node grant are all decisions about the caller, and each is returned as a refusal the
// adapter audits.
func (s *Service) ClaimTask(ctx context.Context, actor app.Actor, input app.ClaimInput) (app.TaskClaim, error) {
	agentID, err := s.authorizeAgentCaller(ctx, actor, input.AgentID)
	if err != nil {
		return app.TaskClaim{}, err
	}
	now := s.Now()
	// A claim that is replayed before the lease expires returns the task the Agent already holds.
	// Without this an Agent that retried its poll after a network blip could take a second lease on
	// work it is already running, and the attempt number would ratchet without a new attempt
	// actually starting.
	if held, heldErr := s.store.Tasks().TaskForAgent(ctx, agentID, now); heldErr == nil {
		return s.claimResult(ctx, held, now)
	} else if !errors.Is(heldErr, persistence.ErrNotFound) {
		return app.TaskClaim{}, mapStoreError(heldErr)
	}

	claimContext, err := s.claimContext(ctx, actor, agentID, now)
	if err != nil {
		return app.TaskClaim{}, err
	}
	// An Agent whose own grant no longer covers its node cannot execute anything this poll could
	// return, so this is a caller-level authorization decision rather than a per-candidate skip.
	// It is surfaced as 403 so the adapter chains it as `authz.denied`: a narrowed grant must be
	// visible in the audit trail, not silently reported as "no work available".
	if !claimContext.CoversNode() {
		return app.TaskClaim{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent grant no longer covers the node this Agent runs on")
	}
	candidates, err := s.store.Tasks().ClaimCandidates(ctx, now, MaxClaimCandidates)
	if err != nil {
		return app.TaskClaim{}, mapStoreError(err)
	}
	refusals := make(map[string]int, 4)
	for _, candidate := range candidates {
		if refusal := candidate.Claimable(*claimContext); refusal != nil {
			var claimErr *domain.ClaimError
			if errors.As(refusal, &claimErr) {
				refusals[string(claimErr.Reason)]++
			} else {
				refusals["unknown"]++
			}
			continue
		}
		granted, grantErr := s.grantClaim(ctx, actor, candidate, claimContext, now)
		if grantErr != nil {
			if errors.Is(grantErr, persistence.ErrConflict) {
				// Another Agent won this candidate; the next one is tried. The refusal is counted
				// so a saturated queue is distinguishable from an empty one.
				refusals[string(domain.ClaimRejectedLeased)]++
				continue
			}
			return app.TaskClaim{}, mapStoreError(grantErr)
		}
		return s.claimResult(ctx, granted, now)
	}
	if len(candidates) > 0 {
		s.logger.Info("task claim found no acceptable candidate",
			slog.Int("candidates", len(candidates)),
			slog.Any("refusals", refusalSummary(refusals)))
	}
	return app.TaskClaim{ServerTime: now, Refusals: refusals}, nil
}

// claimResult wraps a granted task with the attempt and lease the Agent needs.
func (s *Service) claimResult(ctx context.Context, task domain.Task, now domain.Timestamp) (app.TaskClaim, error) {
	if err := s.attachPlanBinding(ctx, &task); err != nil {
		return app.TaskClaim{}, err
	}
	result := app.TaskClaim{Task: &task, ServerTime: now}
	if attempt, err := s.store.Tasks().LatestAttempt(ctx, task.ID); err == nil {
		result.Attempt = attempt.Attempt
		result.LeaseExpiry = attempt.LeaseExpiresAt
	}
	return result, nil
}

// attachPlanBinding publishes the frozen plan binding beside the task (Issue #52).
//
// The claim is the only place an Agent receives a task, and plan content is immutable, so the
// binding is derived from the stored plan rather than duplicated into the task row: the values a
// creation-time copy would hold are the same ones this reads back. The binding lets a privileged
// executor prove the content it runs is the content the Control Plane froze, without receiving the
// impact snapshot itself; a plan that cannot be read or bound therefore refuses the claim instead
// of handing out work nobody can verify.
func (s *Service) attachPlanBinding(ctx context.Context, task *domain.Task) error {
	if task.PlanID == nil || *task.PlanID == "" {
		return nil
	}
	stored, err := s.store.Plans().GetPlan(ctx, *task.PlanID)
	if err != nil {
		return mapStoreError(err)
	}
	plan, err := planFromStorage(stored)
	if err != nil {
		return mapStoreError(err)
	}
	binding, err := domain.PlanBindingDigest(&plan)
	if err != nil {
		return fmt.Errorf("derive the plan binding: %w", err)
	}
	captured := plan.Impact.CapturedAt
	task.PlanBindingDigest = binding
	task.ImpactDigest = domain.ImpactSnapshotDigest(plan.Impact)
	task.ImpactGraphVersion = plan.ImpactProvenance.GraphVersion
	task.ImpactCapturedAt = &captured
	return nil
}

// Recheck the authenticated identity under the same write lock as the insert
// or lease. Either the disable sees the new work or this writer sees the disable.
func requireActivePrincipal(ctx context.Context, repos persistence.Repositories, principal domain.Principal) error {
	var active bool
	var err error
	switch principal.Kind {
	case contract.PrincipalKindService:
		return nil
	case contract.PrincipalKindUser:
		var user persistence.UserAccount
		user, err = repos.Users().GetUser(ctx, principal.ID)
		active = user.Status == persistence.UserStatusActive
	case contract.PrincipalKindAgent:
		var agent domain.AgentIdentity
		agent, err = repos.Agents().GetAgentIdentity(ctx, principal.ID)
		active = agent.IsActive()
	}
	if err != nil && !errors.Is(err, persistence.ErrNotFound) {
		return err
	}
	if err != nil || !active {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the principal is not active")
	}
	return nil
}

// grantClaim takes the lease and records the transition.
func (s *Service) grantClaim(ctx context.Context, actor app.Actor, task domain.Task, claimContext *domain.ClaimContext, now domain.Timestamp) (domain.Task, error) {
	leaseExpires := now.Add(s.lease)
	var granted domain.Task
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := requireActivePrincipal(ctx, repos, actor.Principal); err != nil {
			return err
		}
		grant, err := repos.Tasks().GrantClaim(ctx, persistence.TaskClaimRequest{
			AgentID:        claimContext.AgentID,
			Now:            now,
			LeaseExpiresAt: leaseExpires,
		}, task.ID)
		if err != nil {
			return err
		}
		current, err := repos.Tasks().GetTask(ctx, task.ID)
		if err != nil {
			return err
		}
		if err := s.recordAudit(ctx, repos, actor, domain.AuditActionTaskTransitioned, current,
			stringPtr("agent_claimed"), map[string]any{
				"from":             string(contract.TaskStatusApproved),
				"to":               string(contract.TaskStatusClaimed),
				"attempt":          grant.Attempt,
				"lease_expires_at": formatTimestamp(grant.LeaseExpiresAt),
				"node_id":          claimContext.NodeID,
			}); err != nil {
			return err
		}
		current.LeaseExpiresAt = &grant.LeaseExpiresAt
		current.ClaimedByAgentID = &grant.AgentID
		current.UpdatedAt = now
		granted = current
		return nil
	})
	if err != nil {
		return domain.Task{}, err
	}
	s.publish(granted)
	return granted, nil
}

// claimContext resolves the authenticated Agent's claim inputs.
//
// Nothing is taken from the request: the Agent's node, capabilities and scopes come from
// authentication, so an Agent that names a different node in its payload cannot claim work
// targeted at it.
func (s *Service) claimContext(ctx context.Context, actor app.Actor, agentID domain.AgentIdentityID, now domain.Timestamp) (*domain.ClaimContext, error) {
	agent, err := s.store.Agents().GetAgentIdentity(ctx, agentID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if !agent.IsActive() {
		return nil, app.NewAuthError(app.AuthCodePermissionDenied, "the Agent identity is not active")
	}
	capabilities := make([]domain.AgentCapabilityKind, 0, len(agent.Capabilities))
	for _, capability := range agent.Capabilities {
		capabilities = append(capabilities, capability.Kind)
	}
	claim := &domain.ClaimContext{
		AgentID:       agent.ID,
		NodeID:        agent.NodeID,
		Capabilities:  capabilities,
		Scopes:        actor.Scopes,
		CoversAnyNode: actor.HasInstanceScope(),
		Now:           now,
	}
	node, nodeErr := s.store.Nodes().GetNode(ctx, agent.NodeID)
	if nodeErr == nil {
		claim.NodeGroupID = node.NodeGroupID
	}
	return claim, nil
}

// authorizeAgentCaller validates the authenticated principal behind a claim.
//
// The request body names an Agent id, which is convenience for logging and for the contract's
// required field. It is never trusted: the authenticated principal must be that same Agent, so a
// signed Agent cannot claim work on behalf of another one.
func (s *Service) authorizeAgentCaller(ctx context.Context, actor app.Actor, requested domain.AgentIdentityID) (domain.AgentIdentityID, error) {
	if actor.Principal.Kind != contract.PrincipalKindAgent {
		return "", app.NewAuthError(app.AuthCodePermissionDenied, "only an Agent identity may claim tasks")
	}
	if requested != "" && requested != actor.Principal.ID {
		return "", app.NewAuthError(app.AuthCodePermissionDenied, "an Agent may only claim work for itself")
	}
	agent, err := s.store.Agents().GetAgentIdentity(ctx, actor.Principal.ID)
	if err != nil {
		return "", mapStoreError(err)
	}
	if !agent.IsActive() {
		return "", app.NewAuthError(app.AuthCodePermissionDenied, "the Agent identity is not active")
	}
	return agent.ID, nil
}

// authorization reports whether the authenticated Agent may report on a leased task.
func (s *Service) authorizeLeaseHolder(actor app.Actor, agentID domain.AgentIdentityID) error {
	if actor.Principal.Kind != contract.PrincipalKindAgent {
		return app.NewAuthError(app.AuthCodePermissionDenied, "only the leasing Agent may report on a task")
	}
	if agentID != "" && agentID != actor.Principal.ID {
		return app.NewAuthError(app.AuthCodePermissionDenied, "an Agent may only report on its own lease")
	}
	return nil
}

// ReportTaskProgress persists a progress report.
//
// Progress is advisory for display but it is still durable state: polling must stay authoritative
// when a push notification is dropped, so the value lives on the task and not in a stream.
func (s *Service) ReportTaskProgress(ctx context.Context, actor app.Actor, report app.TaskProgress) (domain.Task, error) {
	if err := s.authorizeLeaseHolder(actor, report.AgentID); err != nil {
		return domain.Task{}, err
	}
	if report.TaskID == "" {
		return domain.Task{}, validationError("task_id", "a task id is required")
	}
	if report.Progress < 0 || report.Progress > 100 {
		return domain.Task{}, validationError("progress_percent", "progress must be between 0 and 100")
	}
	if len(report.Steps) > MaxTaskSteps {
		return domain.Task{}, validationError("step_statuses", "a progress report may carry at most 100 steps")
	}
	attempt := report.Attempt
	if attempt <= 0 {
		attempt = s.currentAttempt(ctx, report.TaskID)
	}
	now := s.Now()
	task, err := s.store.Tasks().RecordProgress(ctx, persistence.TaskProgressUpdate{
		TaskID:        report.TaskID,
		AgentID:       actor.Principal.ID,
		Attempt:       attempt,
		Progress:      report.Progress,
		CurrentStepID: report.CurrentStepID,
		Steps:         report.Steps,
		ReportedAt:    report.ReportedAt,
		UpdatedAt:     now,
		LeaseRenewal:  s.renewalFor(ctx, report.TaskID, attempt, now),
	})
	if err != nil {
		return domain.Task{}, mapStoreError(err)
	}
	// A claimed task that reports progress has, by definition, started. The transition is a
	// separate write because it is a state change and must be audited as one; a report that
	// arrives while the task is already running is simply stored.
	if task.Status() == contract.TaskStatusClaimed {
		if started, startErr := s.StartExecution(ctx, actor, task.ID, attempt); startErr == nil {
			task = started
		}
	}
	s.publish(task)
	return task, nil
}

// renewalFor computes the lease deadline a progress report extends to, or nil.
//
// Two bounds apply and the tighter one wins:
//
//   - the lease itself, from this report's instant, so a working Agent is never judged dead;
//   - the attempt ceiling, measured from when the attempt was claimed, so reporting progress
//     forever cannot hold the task forever.
//
// When the ceiling is already behind us the renewal is nil and the lease simply lapses: the sweep
// then recovers the task, which is the honest outcome for an attempt that has run past its budget.
func (s *Service) renewalFor(ctx context.Context, taskID domain.TaskID, attempt int, now domain.Timestamp) *domain.Timestamp {
	attemptRecord, err := s.store.Tasks().LatestAttempt(ctx, taskID)
	if err != nil {
		// Without the attempt record the ceiling cannot be computed, so the conservative choice is
		// not to extend the lease at all.
		return nil
	}
	if attempt > 0 && attemptRecord.Attempt != attempt {
		return nil
	}
	if attemptRecord.Attempt == 0 {
		return nil
	}
	ceiling := attemptRecord.ClaimedAt.Add(s.maxAttempt)
	if !now.Before(ceiling) {
		return nil
	}
	deadline := now.Add(s.lease)
	if deadline.After(ceiling) {
		deadline = ceiling
	}
	return &deadline
}

// StartExecution moves a claimed task to running.
//
// The Agent normally reports `execution_started` implicitly through its first progress report, but
// the transition is also reachable directly so an Agent that starts a long first step can say so
// before it has any progress to report.
func (s *Service) StartExecution(ctx context.Context, actor app.Actor, id domain.TaskID, attempt int) (domain.Task, error) {
	if err := s.authorizeLeaseHolder(actor, ""); err != nil {
		return domain.Task{}, err
	}
	now := s.Now()
	var result domain.Task
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		task, err := repos.Tasks().GetTask(ctx, id)
		if err != nil {
			return err
		}
		if task.ClaimedByAgentID == nil || *task.ClaimedByAgentID != actor.Principal.ID {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the task is not leased to this Agent")
		}
		if task.Status() != contract.TaskStatusClaimed {
			// Already running or beyond: starting is idempotent.
			result = task
			return nil
		}
		if err := verifyAttempt(repos, task.ID, attempt); err != nil {
			return err
		}
		if err := task.ApplyTrigger("execution_started", now); err != nil {
			return fmt.Errorf("start execution: %w", err)
		}
		if err := repos.Tasks().SetTaskState(ctx, task, contract.TaskStatusClaimed); err != nil {
			return err
		}
		if err := s.recordAudit(ctx, repos, actor, domain.AuditActionTaskTransitioned, task,
			stringPtr("execution_started"), map[string]any{
				"from":    string(contract.TaskStatusClaimed),
				"to":      string(contract.TaskStatusRunning),
				"attempt": attempt,
			}); err != nil {
			return err
		}
		result = task
		return nil
	})
	if err != nil {
		return domain.Task{}, mapStoreError(err)
	}
	s.publish(result)
	s.observe(ctx, result)
	return result, nil
}

// verifyAttempt refuses a report whose attempt is not the newest one.
func verifyAttempt(repos persistence.Repositories, taskID domain.TaskID, attempt int) error {
	if attempt <= 0 {
		return nil
	}
	latest, err := repos.Tasks().LatestAttempt(context.Background(), taskID)
	if err != nil {
		return err
	}
	if latest.Attempt != attempt {
		return domain.NewClaimError(domain.ClaimRejectedStaleAttempt, taskID)
	}
	return nil
}

// ReportTaskResult records an idempotent result.
//
// The rules, in order:
//
//   - a terminal task returns its stored state and never changes: a late or duplicate report can
//     never overwrite `succeeded`, `failed`, `cancelled` or `expired`;
//   - `unknown` is not a failure and is not resolvable here; a further report fails with
//     `task_unknown_outcome`; only an evidence-backed reconciliation resolves it (#43);
//   - a report from a superseded attempt is refused as `attempt_stale`;
//   - anything else is applied through the state machine, never by writing the status directly.
func (s *Service) ReportTaskResult(ctx context.Context, actor app.Actor, report app.TaskResultReport) (domain.Task, error) {
	if err := s.authorizeLeaseHolder(actor, report.AgentID); err != nil {
		return domain.Task{}, err
	}
	if report.TaskID == "" {
		return domain.Task{}, validationError("task_id", "a task id is required")
	}
	if report.Attempt <= 0 {
		return domain.Task{}, validationError("attempt", "a result report must name its attempt")
	}
	if len(report.Steps) > MaxTaskSteps {
		return domain.Task{}, validationError("step_outcomes", "a result report may carry at most 100 steps")
	}
	if _, err := domain.TaskStatusForResult(report.Result.Outcome); err != nil {
		return domain.Task{}, validationError("result.outcome", "the outcome is not a declared task outcome")
	}
	now := s.Now()
	var (
		stored      domain.Task
		startedTask *domain.Task
	)
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		task, err := repos.Tasks().GetTask(ctx, report.TaskID)
		if err != nil {
			return err
		}
		if task.ClaimedByAgentID == nil || *task.ClaimedByAgentID != actor.Principal.ID {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the task is not leased to this Agent")
		}
		if task.IsTerminal() {
			// A duplicate report for the terminal state is acknowledged, not applied.
			stored = task
			return nil
		}
		// The package result rules only understand a package task. A controlled-operation task
		// reports its own `operation` name, so applying the package validator to every task
		// rejects a legitimate restart result.
		if task.Type == corepackages.TaskTypePackageUpgrade {
			if err := validatePackageUpgradeResult(task, report.Result); err != nil {
				return err
			}
		}
		if task.Status() == contract.TaskStatusUnknown {
			return app.NewAuthError(app.AuthCodeTaskUnknownOutcome,
				"the task outcome is unknown; reconcile it instead of reporting another result")
		}
		latest, err := repos.Tasks().LatestAttempt(ctx, task.ID)
		if err != nil {
			return err
		}
		// A previous attempt's `unknown` is accepted while the task is still `claimed`.
		//
		// The Agent marks its local attempt started before the first progress report, so a crash
		// can leave the Control Plane believing the old attempt never ran. The lease then expires,
		// the task returns to approved, and a new attempt is granted. The old attempt's unknown is
		// the only honest evidence about the side effect; closing the task as unknown is safer
		// than letting the new attempt run over it. A newer attempt that already started
		// (running or cancelling) is never overwritten by a stale report.
		previousAttemptUnknown := report.Result.Outcome == domain.TaskOutcomeUnknown &&
			report.Attempt > 0 && report.Attempt < latest.Attempt &&
			task.Status() == contract.TaskStatusClaimed
		if previousAttemptUnknown {
			// Only the Agent that actually owned the old attempt may speak for it. A replacement
			// identity that now holds the lease must not close an attempt it never ran.
			attempts, err := repos.Tasks().ListTaskAttempts(ctx, task.ID)
			if err != nil {
				return err
			}
			owned := false
			for _, attempt := range attempts {
				if attempt.Attempt == report.Attempt && attempt.AgentID == actor.Principal.ID {
					owned = true
					break
				}
			}
			previousAttemptUnknown = owned
		}
		if !previousAttemptUnknown && latest.Attempt != report.Attempt {
			return domain.NewClaimError(domain.ClaimRejectedStaleAttempt, task.ID)
		}
		// A result implies the work ran, so a task that is still `claimed` first walks the
		// declared `execution_started` edge. Writing the outcome from `claimed` would be an
		// undeclared transition, and skipping the start state would hide that the work began.
		//
		// The start is persisted before the outcome is applied, because each write names the
		// state it observed: applying the outcome against a row that is still `claimed` would
		// fail the compare-and-set.
		if task.Status() == contract.TaskStatusClaimed {
			claimed := task
			if err := claimed.ApplyTrigger("execution_started", now); err != nil {
				return fmt.Errorf("start execution before result: %w", err)
			}
			if err := repos.Tasks().SetTaskState(ctx, claimed, contract.TaskStatusClaimed); err != nil {
				return err
			}
			if err := s.recordAudit(ctx, repos, actor, domain.AuditActionTaskTransitioned, claimed,
				stringPtr("execution_started"), map[string]any{
					"from":    string(contract.TaskStatusClaimed),
					"to":      string(contract.TaskStatusRunning),
					"attempt": report.Attempt,
				}); err != nil {
				return err
			}
			task = claimed
			started := claimed
			startedTask = &started
		}
		trigger, err := domain.TriggerForOutcome(report.Result.Outcome, task.Status())
		if err != nil {
			return err
		}
		if err := applyStepOutcomes(&task, report.Steps, now); err != nil {
			return err
		}
		previous := task.Status()
		if err := task.ApplyTrigger(trigger, now); err != nil {
			return fmt.Errorf("apply result: %w", err)
		}
		task.Result = &report.Result
		if task.Status() == contract.TaskStatusUnknown {
			task.UnknownReason = unknownReason(report.Result)
		}
		finished := now
		task.FinishedAt = nil
		if task.IsTerminal() {
			task.FinishedAt = &finished
		}
		// The transition and the result columns are one row change, so a crash cannot leave a
		// task `succeeded` with no recorded result. `previous` is the state the row holds right
		// now, which is `running` after the implicit start above.
		if err := repos.Tasks().SetTaskState(ctx, task, previous); err != nil {
			return err
		}
		completedIDs, failedIDs := stepIDsByStatus(task.Steps)
		detail := map[string]any{
			"from":            string(previous),
			"to":              string(task.Status()),
			"attempt":         report.Attempt,
			"outcome":         string(report.Result.Outcome),
			"finished_at":     formatTimestamp(finished),
			"completed":       len(completedIDs),
			"failed_steps":    len(failedIDs),
			"completed_steps": completedIDs,
			"failed_step_ids": failedIDs,
			"step_count":      len(task.Steps),
		}
		if packageDetail := packageAuditSummary(task.Result); packageDetail != nil {
			detail["package_upgrade"] = packageDetail
		}
		if err := s.recordAudit(ctx, repos, actor, domain.AuditActionTaskTransitioned, task,
			&trigger, detail); err != nil {
			return err
		}
		if task.Type == domain.OperationSystemdDropinApply {
			if err := s.recordDropinOutcome(ctx, repos, actor, task, trigger); err != nil {
				return err
			}
		}
		completed, err := repos.Tasks().GetTask(ctx, task.ID)
		if err != nil {
			return err
		}
		stored = completed
		return nil
	})
	if err != nil {
		return domain.Task{}, mapStoreError(err)
	}
	if startedTask != nil {
		s.observe(ctx, *startedTask)
	}
	s.publish(stored)
	s.observe(ctx, stored)
	return stored, nil
}

// recordDropinOutcome closes the drop-in revision row and appends the dedicated audit event.
//
// It runs in the same transaction as the task transition, so a task cannot be marked succeeded
// while its revision still says `planned`, and an audit record cannot describe a different
// before/after pair than the one the Agent reported.
func (s *Service) recordDropinOutcome(ctx context.Context, repos persistence.Repositories,
	actor app.Actor, task domain.Task, trigger string) error {
	if task.PlanID == nil {
		return errors.New("a drop-in task must carry its plan id")
	}
	revision, err := repos.SystemdAdmin().DropinRevisionForPlan(ctx, *task.PlanID)
	if err != nil {
		return mapStoreError(err)
	}
	reason, taskOutcome := "", ""
	if task.Result != nil {
		taskOutcome = string(task.Result.Outcome)
		if value, ok := task.Result.ExitSummary["reason_code"].(string); ok {
			reason = value
		}
	}
	status := "failed"
	action := domain.AuditActionSystemdDropinFailed
	outcome := contract.AuditOutcomeFailure
	switch {
	case task.Status() == contract.TaskStatusSucceeded:
		status = "applied"
		action = domain.AuditActionSystemdDropinApplied
		outcome = contract.AuditOutcomeSuccess
	case reason == "dropin_rolled_back":
		status = "rolled_back"
		action = domain.AuditActionSystemdDropinRolledBack
	case task.Status() == contract.TaskStatusUnknown:
		outcome = contract.AuditOutcomeUnknown
	}
	if err := repos.SystemdAdmin().SetDropinRevisionResult(ctx, revision.ID, task.ID, status, s.Now()); err != nil {
		return mapStoreError(err)
	}
	before := revision.BeforeDigest
	after := revision.ContentDigest
	path := revision.UnitName + ".d/" + revision.DropinName
	if len(task.Steps) > 0 && task.Steps[0].ResultSummary != nil {
		summary := task.Steps[0].ResultSummary
		if value, ok := summary["before_sha256"].(string); ok && value != "" {
			before = value
		}
		if value, ok := summary["after_sha256"].(string); ok && value != "" {
			after = value
		}
		if value, ok := summary["dropin_path"].(string); ok && value != "" {
			path = value
		}
	}
	eventID, err := s.newID()
	if err != nil {
		return fmt.Errorf("generate drop-in audit id: %w", err)
	}
	now := s.Now()
	auditActor := domain.AuditActor{
		Principal: actor.Principal, PrincipalKind: actor.Principal.Kind,
		OwningUserID: actor.OwningUserID,
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		agentID := actor.Principal.ID
		auditActor.AgentID = &agentID
	}
	taskID := task.ID
	planID := *task.PlanID
	event := domain.AuditEvent{
		ID: eventID, OccurredAt: now, RecordedAt: now,
		Action: action, Outcome: outcome, Actor: auditActor,
		Target: append([]domain.ResourceScope(nil), task.Targets...),
		TaskID: &taskID, PlanID: &planID, RequestID: actor.RequestID,
		Transport: transportOrInternal(actor.Transport), Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile:      contract.RedactionProfileStandard,
			RulesApplied: []contract.RedactionRule{}, RedactedFields: []string{}, RedactedFieldCount: 0,
		},
		Detail: map[string]any{
			"task_id":       task.ID,
			"plan_id":       planID,
			"revision_id":   revision.ID,
			"unit":          revision.UnitName,
			"dropin_name":   revision.DropinName,
			"dropin_path":   path,
			"before_sha256": before,
			"after_sha256":  after,
			"status":        status,
			"reason_code":   reason,
			"task_outcome":  taskOutcome,
			"trigger":       trigger,
		},
	}
	_, err = s.auditTx.RecordTx(ctx, repos, event)
	return err
}

// stepIDsByStatus returns the succeeded and failed step identifiers of a stored task.
//
// The identifiers come from the task's own validated steps, never from the Agent's free-form
// result arrays, so an undeclared string cannot enter the audit chain.
func stepIDsByStatus(steps []domain.TaskStep) ([]string, []string) {
	completed := make([]string, 0, len(steps))
	failed := make([]string, 0, len(steps))
	for _, step := range steps {
		switch step.Status() {
		case contract.StepStatusSucceeded:
			completed = append(completed, step.StepID)
		case contract.StepStatusFailed, contract.StepStatusUnknown, contract.StepStatusBlocked:
			failed = append(failed, step.StepID)
		default:
			// Pending, running and skipped steps are counted by the task outcome, not listed as
			// completed or failed.
		}
	}
	return completed, failed
}

// applyStepOutcomes merges reported step states onto the task's steps.
//
// A step id the plan does not contain is ignored rather than added: an Agent cannot introduce a
// step the approved plan never declared, because the result would then describe work nobody
// approved. A terminal step is never reopened, which the domain enforces.
func applyStepOutcomes(task *domain.Task, outcomes []domain.TaskStep, now domain.Timestamp) error {
	if len(outcomes) == 0 {
		return nil
	}
	index := make(map[string]int, len(task.Steps))
	for position := range task.Steps {
		index[task.Steps[position].StepID] = position
	}
	for _, outcome := range outcomes {
		position, exists := index[outcome.StepID]
		if !exists {
			continue
		}
		current := &task.Steps[position]
		if current.Status() == outcome.Status() && outcome.Status() != "" {
			continue
		}
		if outcome.StartedAt != nil && current.StartedAt == nil {
			started := *outcome.StartedAt
			current.StartedAt = &started
		}
		if outcome.Status() != "" && current.Status() != outcome.Status() {
			if err := reconcileStepStatus(current, outcome.Status(), now); err != nil {
				return err
			}
		}
		current.Progress = outcome.Progress
		if len(outcome.Checkpoint) > 0 {
			current.Checkpoint = outcome.Checkpoint
		}
		if len(outcome.ResultSummary) > 0 {
			current.ResultSummary = outcome.ResultSummary
		}
	}
	return nil
}

// reconcileStepStatus drives one step to a reported status through the declared triggers.
func reconcileStepStatus(step *domain.TaskStep, target domain.TaskStepStatus, now domain.Timestamp) error {
	if contract.TaskStepLifecycleIsTerminal(step.Status()) {
		// A finished step is immutable: a late outcome cannot reopen it.
		return nil
	}
	// A result report can be the first thing the Control Plane hears about a step. The Agent
	// reports progress best-effort, and a dropped progress report must not leave the stored step
	// in `pending` while the result says it completed: the declared `running` state is applied
	// first, then the reported terminal state. Blocked and skipped steps did not start, so they
	// keep their direct pending edge.
	if step.Status() == contract.StepStatusPending &&
		(target == contract.StepStatusSucceeded || target == contract.StepStatusFailed ||
			target == contract.StepStatusUnknown) {
		if err := step.ApplyTrigger("step_started", now); err != nil {
			return err
		}
	}
	trigger, ok := stepTrigger(step.Status(), target)
	if !ok {
		return fmt.Errorf("%w: step %s cannot move from %q to %q", ErrInvalid, step.StepID, step.Status(), target)
	}
	return step.ApplyTrigger(trigger, now)
}

// stepTrigger maps a (from, to) pair onto the declared step trigger.
func stepTrigger(from, to domain.TaskStepStatus) (string, bool) {
	switch to {
	case contract.StepStatusRunning:
		return "step_started", true
	case contract.StepStatusSucceeded:
		if from == contract.StepStatusPending {
			return "step_started", true
		}
		if from == contract.StepStatusUnknown {
			return "reconciled_present", true
		}
		return "step_completed", true
	case contract.StepStatusFailed:
		if from == contract.StepStatusUnknown {
			return "reconciled_absent", true
		}
		return "step_failed", true
	case contract.StepStatusSkipped:
		return "dependency_failed", true
	case contract.StepStatusBlocked:
		return "preflight_failed", true
	case contract.StepStatusUnknown:
		return "step_outcome_uncertain", true
	default:
		return "", false
	}
}

// unknownReason renders the stable machine reason an unknown outcome must record.
func unknownReason(result domain.TaskResult) string {
	if code := result.ExitSummary["reason_code"]; code != nil {
		if text, ok := code.(string); ok && text != "" && len(text) <= 64 {
			return text
		}
	}
	if result.Outcome == domain.TaskOutcomeUnknown {
		return "outcome_uncertain"
	}
	return ""
}

// ---------------------------------------------------------------------------
// Leases, TTL and recovery
// ---------------------------------------------------------------------------

// ExpireLeases returns every task whose lease lapsed.
//
// The path depends on where the task was, because "the Agent went silent" means something
// different before and during execution:
//
//   - `claimed` -> `approved`: an Agent held the lease but never started, so nothing can have
//     happened and the work is safe to offer again;
//   - `running` -> `unknown` (`outcome_uncertain`): the Agent was executing when it went silent.
//     The side effect may or may not have landed, so the task must NOT return to the queue - that
//     is how the same operation is applied twice - and it must not be reported as failed either,
//     because a missing answer is not evidence of failure. Only reconciliation (#43) may resolve
//     it;
//   - `cancelling` -> `cancelled`: the stop was already requested and the Agent that would have
//     confirmed it is gone, so keeping it pending would hide it forever.
//
// Every one of those edges is declared in the frozen TaskLifecycle; this function never invents
// one. A state without a declared expiry edge is reported as a per-task failure instead of
// aborting the sweep.
//
// A failure on one task never stops the pass: rows are independent, and one unexpirable row must
// not prevent every other lease and every due TTL from being processed. The errors are collected
// and returned together so the caller still sees that something went wrong.
func (s *Service) ExpireLeases(ctx context.Context, now domain.Timestamp) ([]domain.Task, error) {
	return s.expireBatch(ctx, now, "lease", func(task domain.Task) (domain.Task, *domain.AgentIdentityID, error) {
		return s.expireLease(ctx, task, now)
	}, func(ctx context.Context, now domain.Timestamp) ([]domain.Task, error) {
		return s.store.Tasks().ExpiredLeases(ctx, now, SweepBatch)
	})
}

// expireLease applies one lease expiry through the edge its state declares.
func (s *Service) expireLease(ctx context.Context, task domain.Task, now domain.Timestamp) (domain.Task, *domain.AgentIdentityID, error) {
	var (
		result  domain.Task
		agentID *domain.AgentIdentityID
	)
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		current, err := repos.Tasks().GetTask(ctx, task.ID)
		if err != nil {
			return err
		}
		if current.LeaseExpiresAt == nil || current.LeaseExpiresAt.After(now) {
			return persistence.ErrConflict
		}
		trigger, reason, ok := leaseExpiryTransition(current.Status())
		if !ok {
			return fmt.Errorf("%w: no declared lease-expiry edge from %q",
				persistence.ErrInvalidRecord, current.Status())
		}
		previous := current.Status()
		if err := current.ApplyTrigger(trigger, now); err != nil {
			return fmt.Errorf("expire lease from %s: %w", previous, err)
		}
		// The row no longer names an Agent, but the transition observer still needs the node
		// the work ran on to route its check-in. The provenance is returned separately so the
		// observed value never disagrees with what was persisted.
		agentID = current.ClaimedByAgentID
		current.LeaseExpiresAt = nil
		current.ClaimedByAgentID = nil
		if current.Status() == contract.TaskStatusUnknown {
			// The schema requires an unknown outcome to say why, and the finish columns stay NULL:
			// an uncertain task is not finished, it is unresolved.
			current.UnknownReason = reason
		}
		if err := repos.Tasks().SetTaskState(ctx, current, previous); err != nil {
			return err
		}
		actor := systemActor()
		if err := s.recordAudit(ctx, repos, actor, domain.AuditActionTaskTransitioned, current,
			&trigger, map[string]any{
				"from":        string(previous),
				"to":          string(current.Status()),
				"reason_code": reason,
			}); err != nil {
			return err
		}
		result = current
		return nil
	})
	if err != nil {
		return domain.Task{}, nil, err
	}
	return result, agentID, nil
}

// leaseExpiryTransition returns the declared edge for a task whose lease lapsed.
//
// It is a table rather than a switch so a state that gains an expiry edge later is a one-line
// addition, and so the `ok` result is what forces the caller to handle an undeclared state
// explicitly instead of applying a trigger that does not exist.
func leaseExpiryTransition(status domain.TaskStatus) (trigger, reason string, ok bool) {
	switch status {
	case contract.TaskStatusClaimed:
		// Nothing started, so the work is safe to offer again.
		return "lease_expired", "lease_expired_before_start", true
	case contract.TaskStatusRunning:
		// The Agent was executing: the outcome is genuinely uncertain, not failed and not retryable.
		return "outcome_uncertain", "unanswered_while_running", true
	case contract.TaskStatusCancelling:
		// The stop was requested and the Agent that would confirm it is gone.
		return "lease_expired", "lease_expired_while_cancelling", true
	default:
		return "", "", false
	}
}

// ExpireDueTasks moves tasks past their TTL to `expired`.
//
// Like the lease sweep, one bad row never stops the pass; see expireBatch.
func (s *Service) ExpireDueTasks(ctx context.Context, now domain.Timestamp) ([]domain.Task, error) {
	return s.expireBatch(ctx, now, "ttl", func(task domain.Task) (domain.Task, *domain.AgentIdentityID, error) {
		return s.expireTask(ctx, task, now)
	}, func(ctx context.Context, now domain.Timestamp) ([]domain.Task, error) {
		return s.store.Tasks().DueTasks(ctx, now, SweepBatch)
	})
}

// expireBatch applies one expiry to each candidate, continuing past per-row failures.
//
// The sweep is the mechanism that keeps leases and TTLs from accumulating, so its failure mode
// matters more than its happy path: a single row that cannot transition - a state without a
// declared expiry edge, a corrupt record, an unexpected error - must not stop every other row from
// being swept. That is exactly how a bug in one state turned into "the whole engine stops" before,
// because the loop returned on the first error and the caller aborted the rest of the pass.
//
// A row another writer already moved is not a failure: it is skipped silently, because the next
// pass reads the new state. Real failures are collected and returned together, so the caller still
// learns that something went wrong without losing the work that did succeed.
func (s *Service) expireBatch(
	ctx context.Context,
	now domain.Timestamp,
	kind string,
	apply func(domain.Task) (domain.Task, *domain.AgentIdentityID, error),
	list func(context.Context, domain.Timestamp) ([]domain.Task, error),
) ([]domain.Task, error) {
	candidates, err := list(ctx, now)
	if err != nil {
		return nil, mapStoreError(err)
	}
	expired := make([]domain.Task, 0, len(candidates))
	var failures []error
	for _, candidate := range candidates {
		updated, agentID, applyErr := apply(candidate)
		switch {
		case applyErr == nil:
			expired = append(expired, updated)
			s.publish(updated)
			s.observeWithAgent(ctx, updated, agentID)
		case errors.Is(applyErr, persistence.ErrConflict):
			// Another writer moved it between the read and the update; the next pass sees the
			// new state.
		default:
			failures = append(failures, fmt.Errorf("task %s: %w", candidate.ID, applyErr))
			s.logger.Warn("task expiry skipped one row and continued",
				slog.String("sweep", kind),
				slog.String("task_id", candidate.ID),
				slog.String("status", string(candidate.Status())),
				slog.String("error", applyErr.Error()))
		}
	}
	if len(failures) > 0 {
		return expired, fmt.Errorf("%d of %d %s expiries failed: %w",
			len(failures), len(candidates), kind, errors.Join(failures...))
	}
	return expired, nil
}

// expireTask applies one TTL expiry.
func (s *Service) expireTask(ctx context.Context, task domain.Task, now domain.Timestamp) (domain.Task, *domain.AgentIdentityID, error) {
	var result domain.Task
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		current, err := repos.Tasks().GetTask(ctx, task.ID)
		if err != nil {
			return err
		}
		if current.ExpiresAt == nil || current.ExpiresAt.After(now) {
			return persistence.ErrConflict
		}
		previous := current.Status()
		trigger := "ttl_elapsed"
		if previous == contract.TaskStatusAwaitingApproval {
			trigger = "approval_expired"
		}
		if err := current.ApplyTrigger(trigger, now); err != nil {
			return fmt.Errorf("expire task: %w", err)
		}
		if err := repos.Tasks().SetTaskState(ctx, current, previous); err != nil {
			return err
		}
		actor := systemActor()
		if err := s.recordAudit(ctx, repos, actor, domain.AuditActionTaskTransitioned, current,
			&trigger, map[string]any{
				"from": string(previous),
				"to":   string(current.Status()),
			}); err != nil {
			return err
		}
		result = current
		return nil
	})
	if err != nil {
		return domain.Task{}, nil, err
	}
	return result, nil, nil
}

// CancelOnPermissionRevocation cancels pending work for one Agent that lost a grant.
//
// It is the system action behind security invariant 8: a permission revocation cancels pending
// tasks immediately and moves running ones to a cooperative stop. It is idempotent, because a
// revocation may be replayed by an operator or by a retried account edit.
//
// The selection has two halves:
//
//   - leased work is selected by lease owner, which is unambiguously this Agent's: a `claimed`
//     task is cancelled immediately, and a `running` one moves to `cancelling` so the Agent can
//     stop at a safe checkpoint and confirm;
//   - an `approved` task is not bound to an Agent yet, but a task that *directly targets the
//     revoked Agent's node* has no other active Agent that could claim it - the enrollment rule
//     allows one active identity per node - so leaving it claimable would only strand it until its
//     TTL. Those tasks are cancelled too, but only ones that already existed when the identity was
//     revoked: a task approved later may belong to a replacement Agent on the same node. Group- and
//     instance-targeted approved tasks are left alone: another node's Agent may still execute them.
func (s *Service) CancelOnPermissionRevocation(ctx context.Context, agentID domain.AgentIdentityID, reason string) (int, error) {
	if strings.TrimSpace(reason) == "" {
		reason = "permission_revoked"
	}
	agent, err := s.store.Agents().GetAgentIdentity(ctx, agentID)
	if err != nil {
		return 0, mapStoreError(err)
	}
	nodeID := agent.NodeID
	now := s.Now()
	// A replay must not cancel work that a replacement Agent created after the original
	// revocation. When the identity carries its revocation instant, that is the cut-off; a direct
	// call against an active identity has no earlier cut-off than now.
	createdBefore := now
	if agent.RevokedAt != nil {
		createdBefore = *agent.RevokedAt
	}
	filters := []persistence.TaskFilter{
		{
			Statuses: []domain.TaskStatus{contract.TaskStatusClaimed, contract.TaskStatusRunning},
			AgentID:  &agentID,
		},
		{
			Statuses: []domain.TaskStatus{contract.TaskStatusApproved},
			NodeID:   &nodeID,
			To:       &createdBefore,
		},
	}
	var changed []domain.Task
	err = s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		var drainErr error
		changed, drainErr = s.revokeTasksTx(ctx, repos, filters, now, reason)
		return drainErr
	})
	if err != nil {
		return 0, mapStoreError(err)
	}
	s.notifyRevocations(ctx, changed)
	return len(changed), nil
}

// RevokeUserTasksTx participates in the account write transaction. The caller
// must still have the pre-revocation Agent set and run the returned notification
// only after a successful commit, discarding it on rollback or retry.
func (s *Service) RevokeUserTasksTx(ctx context.Context, repos persistence.Repositories, id domain.UserID, now domain.Timestamp) (int, func(), error) {
	filter := persistence.TaskFilter{
		DisablingUserID: &id,
		Statuses: []domain.TaskStatus{
			contract.TaskStatusQueued, contract.TaskStatusAwaitingApproval,
			contract.TaskStatusApproved, contract.TaskStatusClaimed, contract.TaskStatusRunning,
		},
	}
	changed, err := s.revokeTasksTx(ctx, repos, []persistence.TaskFilter{filter}, now, "owner_disabled")
	if err != nil {
		return 0, nil, err
	}
	return len(changed), func() { s.notifyRevocations(ctx, changed) }, nil
}

func (s *Service) notifyRevocations(ctx context.Context, changed []domain.Task) {
	for _, task := range changed {
		s.publish(task)
		s.observe(ctx, task)
	}
}

func (s *Service) revokeTasksTx(ctx context.Context, repos persistence.Repositories, filters []persistence.TaskFilter, now domain.Timestamp, reason string) ([]domain.Task, error) {
	var changed []domain.Task
	for _, filter := range filters {
		// Every transition removes its row from this filter. Read the first
		// remaining page in this transaction, even when timestamps tie.
		for {
			page, err := repos.Tasks().ListTasks(ctx, filter, persistence.Page{Limit: persistence.MaxPageLimit})
			if err != nil {
				return nil, err
			}
			if page.HasMore && len(page.Items) == 0 {
				return nil, errors.New("task revocation made no progress")
			}
			for _, task := range page.Items {
				if filter.AgentID != nil && (task.ClaimedByAgentID == nil || *task.ClaimedByAgentID != *filter.AgentID) {
					return nil, errors.New("task lease owner does not match the revoked Agent")
				}
				if err := s.revokePending(ctx, repos, &task, now, reason); err != nil {
					return nil, err
				}
				changed = append(changed, task)
			}
			if !page.HasMore {
				break
			}
		}
	}
	return changed, nil
}

// revokePending applies the permission-revocation trigger to one task.
//
// `permission_revoked` is the declared edge for this action, not `cancel_requested`: a claimed task
// has not started, so it is cancelled in one step, while a running task moves to `cancelling` and
// waits for the Agent to confirm the stop at a safe checkpoint.
func (s *Service) revokePending(ctx context.Context, repos persistence.Repositories, task *domain.Task, now domain.Timestamp, reason string) error {
	previous := task.Status()
	trigger := "permission_revoked"
	if previous == contract.TaskStatusQueued {
		trigger = "cancelled_before_start"
	}
	if err := task.ApplyTrigger(trigger, now); err != nil {
		return err
	}
	requested := now
	task.CancellationRequested = &requested
	if err := repos.Tasks().SetTaskState(ctx, *task, previous); err != nil {
		return err
	}
	return s.recordTransition(ctx, repos, task, previous, trigger, reason)
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

// recordTransition appends the audit event for a system-driven transition.
func (s *Service) recordTransition(ctx context.Context, repos persistence.Repositories, task *domain.Task, previous domain.TaskStatus, trigger, reason string) error {
	return s.recordAudit(ctx, repos, systemActor(), domain.AuditActionTaskTransitioned, *task, &trigger, map[string]any{
		"from":        string(previous),
		"to":          string(task.Status()),
		"reason_code": reason,
	})
}

// recordAudit appends one task audit event inside the caller's transaction.
//
// The detail carries stable identifiers and machine values only: no task parameters, no log text
// and no free-form operator note. A task's content is evidence in its own right; duplicating it
// into the audit chain would spread untrusted text into the one place that must stay verifiable.
func (s *Service) recordAudit(ctx context.Context, repos persistence.Repositories, actor app.Actor, action string, task domain.Task, trigger *string, detail map[string]any) error {
	return s.recordAuditOutcome(ctx, repos, actor, action, contract.AuditOutcomeSuccess, task, trigger, detail)
}

// recordAuditOutcome appends one task audit event with an explicit outcome. It exists for the
// decisions whose semantics are not "success": a denied request and an unresolved reconciliation
// are facts the chain has to state, not refusals the chain should dress as successes.
func (s *Service) recordAuditOutcome(ctx context.Context, repos persistence.Repositories, actor app.Actor, action string, outcome contract.AuditOutcome, task domain.Task, trigger *string, detail map[string]any) error {
	eventID, err := s.newID()
	if err != nil {
		return fmt.Errorf("generate task audit id: %w", err)
	}
	now := s.Now()
	auditActor := domain.AuditActor{
		Principal:     actor.Principal,
		PrincipalKind: actor.Principal.Kind,
		OwningUserID:  actor.OwningUserID,
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		agentID := actor.Principal.ID
		auditActor.AgentID = &agentID
	}
	taskID := task.ID
	payload := make(map[string]any, len(detail)+3)
	for key, value := range detail {
		payload[key] = value
	}
	payload["task_id"] = task.ID
	payload["task_status"] = string(task.Status())
	if trigger != nil {
		payload["trigger"] = *trigger
	}
	event := domain.AuditEvent{
		ID:          eventID,
		OccurredAt:  now,
		RecordedAt:  now,
		Action:      action,
		Outcome:     outcome,
		Actor:       auditActor,
		Target:      append([]domain.ResourceScope(nil), task.Targets...),
		TaskID:      &taskID,
		RequestID:   actor.RequestID,
		Transport:   transportOrInternal(actor.Transport),
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: payload,
	}
	if task.PlanID != nil {
		planID := *task.PlanID
		event.PlanID = &planID
	}
	_, err = s.auditTx.RecordTx(ctx, repos, event)
	return err
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// requireRead enforces the read permission.
func requireRead(actor app.Actor) error {
	if !actor.Can(domain.PermissionTasksRead) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot read durable tasks")
	}
	return nil
}

// requireOperate enforces the operate permission.
func requireOperate(actor app.Actor) error {
	if !actor.Can(domain.PermissionTasksOperate) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot operate durable tasks")
	}
	return nil
}

// validationError renders a field-scoped validation failure.
func validationError(field, detail string) *app.AuthError {
	err := app.NewAuthError(app.AuthCodeValidationFailed, detail)
	err.Field = field
	return err
}

// actorHasScopesFor reports whether every target of a plan is inside the caller's scope.
//
// A `resource` target is resolved to its node before the scope check. Resource-scoped grants do
// not widen to a node in this release (docs/RBAC.md records #40 as the owner of that mapping), so
// an operator with only a resource grant can read the inventory row but cannot authorize an
// operation through it. Resolving the node is still required: otherwise a plan could name any
// resource id and inherit a node grant it never proved.
func (s *Service) actorHasScopesFor(ctx context.Context, actor app.Actor, targets []domain.ResourceScope) bool {
	if actor.HasInstanceScope() {
		return true
	}
	scope := actor.NodeScope()
	if scope.Empty() {
		return false
	}
	for _, target := range targets {
		switch target.Type {
		case contract.ScopeTypeInstance:
			return false
		case contract.ScopeTypeNode:
			if !scope.AllowsNode(target.ID, nil) {
				return false
			}
		case contract.ScopeTypeNodeGroup:
			if !grantCoversGroup(scope, target.ID) {
				return false
			}
		case contract.ScopeTypeResource:
			nodeID, groupID, ok := s.resourceNode(ctx, target.ID)
			if !ok {
				return false
			}
			if !scope.AllowsNode(nodeID, groupID) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// resourceNode resolves the node and group a current resource belongs to.
func (s *Service) resourceNode(ctx context.Context, id domain.ResourceID) (domain.NodeID, *domain.NodeGroupID, bool) {
	if strings.TrimSpace(id) == "" {
		return "", nil, false
	}
	resource, err := s.store.Telemetry().GetResource(ctx, id)
	if err != nil || resource.NodeID == nil || *resource.NodeID == "" {
		return "", nil, false
	}
	node, err := s.store.Nodes().GetNode(ctx, *resource.NodeID)
	if err != nil {
		return "", nil, false
	}
	return node.ID, node.NodeGroupID, true
}

// systemActor is the attribution for a scheduler-driven transition.
func systemActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindService, ID: "task_engine"},
		Transport: domain.TransportScheduler,
	}
}

// transportOrInternal defaults an unset transport.
func transportOrInternal(transport domain.TransportKind) domain.TransportKind {
	if transport == "" {
		return domain.TransportInternal
	}
	return transport
}

// clampPageLimit applies the shared list bounds.
func clampPageLimit(limit int) int {
	switch {
	case limit <= 0:
		return persistence.DefaultPageLimit
	case limit > persistence.MaxPageLimit:
		return persistence.MaxPageLimit
	default:
		return limit
	}
}

// stringPtr returns a pointer to a literal, for the optional trigger argument.
func stringPtr(value string) *string { return &value }

// formatTimestamp renders an instant for audit detail. It is a machine value, not a display one.
func formatTimestamp(value domain.Timestamp) string {
	return value.UTC().Format(time.RFC3339Nano)
}

// currentAttempt reports the newest attempt of a task, or zero when there is none.
func (s *Service) currentAttempt(ctx context.Context, taskID domain.TaskID) int {
	attempt, err := s.store.Tasks().LatestAttempt(ctx, taskID)
	if err != nil {
		return 0
	}
	return attempt.Attempt
}

// refusalSummary renders the refusal counters in a stable order for logging.
func refusalSummary(refusals map[string]int) []string {
	out := make([]string, 0, len(refusals))
	for reason, count := range refusals {
		out = append(out, fmt.Sprintf("%s=%d", reason, count))
	}
	sort.Strings(out)
	return out
}

// mapStoreError translates storage sentinels into the stable problem vocabulary.
func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "the task was not found")
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the task changed while the request was applied; retry")
	case errors.Is(err, persistence.ErrLeaseLost):
		return app.NewAuthError(app.AuthCodeStateTransitionRejected,
			"the task lease is no longer held by this attempt")
	case errors.Is(err, persistence.ErrTaskAwaitingReconciliation):
		return app.NewAuthError(app.AuthCodeTaskUnknownOutcome,
			"the task outcome is unknown; reconcile it instead of reporting another result")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the task record is not storable")
	case errors.Is(err, persistence.ErrBusy):
		return app.NewAuthError(app.AuthCodeDependencyUnavailable,
			"the database is busy; retry the request after the writer releases the lock")
	case errors.Is(err, persistence.ErrTaskNotClaimable):
		return app.NewAuthError(app.AuthCodePreconditionFailed, "no task is claimable")
	case errors.Is(err, persistence.ErrPackageUpgradeInProgress):
		return app.NewAuthError(app.AuthCodePreconditionFailed,
			"another package upgrade is already active on this node")
	default:
		var claimErr *domain.ClaimError
		if errors.As(err, &claimErr) {
			return claimProblem(claimErr)
		}
		return err
	}
}

// claimProblem maps a domain claim refusal onto a stable problem.
func claimProblem(err *domain.ClaimError) error {
	switch err.Reason {
	case domain.ClaimRejectedStaleAttempt:
		return app.NewAuthError(app.AuthCodeStateTransitionRejected,
			"the report does not belong to the current attempt")
	case domain.ClaimRejectedExpired:
		return app.NewAuthError(app.AuthCodePreconditionFailed, "the task expired before it could be claimed")
	case domain.ClaimRejectedLeased:
		return app.NewAuthError(app.AuthCodeConflict, "the task is leased to another Agent")
	case domain.ClaimRejectedScope:
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent grant no longer covers the node this task targets")
	case domain.ClaimRejectedSchema:
		return app.NewAuthError(app.AuthCodePreconditionFailed,
			"the task parameters do not satisfy the declared schema")
	default:
		return app.NewAuthError(app.AuthCodePreconditionFailed, "the task cannot be claimed")
	}
}
