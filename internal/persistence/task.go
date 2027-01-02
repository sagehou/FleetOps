package persistence

import (
	"context"
	"errors"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Durable Task Engine storage (Issue #20).
//
// The Task Engine's source of truth is the `tasks` table, never an in-memory queue: a claim is a
// write that takes a lease, an expired lease is a stored fact, and a result is a row change that is
// refused once the task is terminal. Every method below runs inside the caller's write transaction
// (`Store.WriteTx`), which the store opens as `BEGIN IMMEDIATE` on a single writer connection. That
// is what lets a read-decide-write sequence be atomic without this package holding its own lock.
//
// # Compare-and-set
//
// A state change names the state the caller observed and only applies while the row still holds it.
// A caller that lost a race gets ErrConflict and re-reads, so "exactly one of two concurrent claims
// wins" is a property of storage instead of a mutex that exists only inside one process.

// Task claim and lease errors.
var (
	// ErrTaskNotClaimable reports that no task matched a claim.
	ErrTaskNotClaimable = errors.New("no task is claimable")
	// ErrLeaseLost reports that the caller no longer holds the lease it reports against: the
	// lease lapsed, another attempt took the task, or the attempt number is stale.
	ErrLeaseLost = errors.New("the task lease is no longer held by this attempt")
	// ErrTaskTerminal reports an attempt to change a task that already reached a final state.
	ErrTaskTerminal = errors.New("the task already reached a terminal state")
	// ErrTaskAwaitingReconciliation reports a result report against an unknown outcome. Only a
	// reconciliation (#43) may resolve `unknown`; a plain result must not be mistaken for one.
	ErrTaskAwaitingReconciliation = errors.New("the task outcome is unknown and requires reconciliation")
	// ErrPackageUpgradeInProgress reports that the node already has a live package upgrade.
	// The package manager is a node-wide singleton; a second task would interleave or fail on
	// the manager's own lock, so submission is refused before a task row exists.
	ErrPackageUpgradeInProgress = errors.New("another package upgrade is active on this node")
)

// TaskCancellationOutcome values.
const (
	TaskCancellationAccepted = "accepted"
	TaskCancellationRefused  = "refused"
)

// TaskClaimCandidate is one row the claim scan offers to the application service.
//
// The scan is deliberately a *candidate* list rather than "the next task": capability, node scope
// and integrity checks happen in the service, and it needs to know which candidates it rejected
// and why in order to return a diagnosable refusal instead of an empty queue.
type TaskClaimCandidate struct {
	Task domain.Task
}

// TaskClaimGrant records one granted claim.
type TaskClaimGrant struct {
	TaskID         domain.TaskID
	AgentID        domain.AgentIdentityID
	Attempt        int
	ClaimedAt      domain.Timestamp
	LeaseExpiresAt domain.Timestamp
}

// TaskClaimRequest is one claim attempt, already filtered by the caller's authorization.
type TaskClaimRequest struct {
	AgentID         domain.AgentIdentityID
	Now             domain.Timestamp
	LeaseExpiresAt  domain.Timestamp
	CandidateLimit  int
	ApprovedStatus  string
	ClaimableStatus []string
}

// TaskProgressUpdate is one persisted progress report.
type TaskProgressUpdate struct {
	TaskID        domain.TaskID
	AgentID       domain.AgentIdentityID
	Attempt       int
	Progress      float64
	CurrentStepID string
	Steps         []domain.TaskStep
	ReportedAt    domain.Timestamp
	UpdatedAt     domain.Timestamp
	// LeaseRenewal, when set, extends the attempt's lease to at most this instant. It is capped by
	// the caller: a progress report proves the Agent is alive, but it must not let an Agent hold a
	// task indefinitely.
	LeaseRenewal *domain.Timestamp
}

// TaskResultUpdate is one persisted result report.
type TaskResultUpdate struct {
	TaskID        domain.TaskID
	AgentID       domain.AgentIdentityID
	Attempt       int
	Status        domain.TaskStatus
	Result        domain.TaskResult
	Steps         []domain.TaskStep
	UpdatedAt     domain.Timestamp
	FinishedAt    domain.Timestamp
	UnknownReason string
}

// TaskCancelRecord is one cancellation decision written with the task state it produced.
type TaskCancelRecord struct {
	TaskID      domain.TaskID
	Sequence    int64
	RequestedAt domain.Timestamp
	ActorKind   domain.PrincipalKind
	ActorID     string
	ReasonCode  string
	ReasonNote  string
	Outcome     string
	// RefusalCode is required for a refused request and must be empty for an accepted one.
	RefusalCode string
}

// TaskFilter is a declared task list filter.
//
// Scope fields are applied in SQL before the page is cut, so a page boundary cannot leak the
// existence of a task outside the caller's scope.
type TaskFilter struct {
	Statuses []domain.TaskStatus
	NodeID   *domain.NodeID
	From     *domain.Timestamp
	To       *domain.Timestamp
	// DisablingUserID selects work affected by an account disable, before
	// revoking the account's Agent identities. Internal writes only.
	DisablingUserID *domain.UserID
	// AgentID restricts the list to tasks leased by one Agent.
	AgentID *domain.AgentIdentityID
	// LeaseActiveAt limits Agent reads to live leases. Internal revocation also
	// needs expired, unswept rows and leaves this unset.
	LeaseActiveAt *domain.Timestamp
	// Scoped marks the authorization set as authoritative.
	Scoped          bool
	Unrestricted    bool
	AllowedNodeIDs  []domain.NodeID
	AllowedGroupIDs []domain.NodeGroupID
}

// TaskPage is one page of tasks.
type TaskPage struct {
	Items      []domain.Task
	NextCursor string
	HasMore    bool
}

// PlanStepRecord is one immutable plan step as stored on the plan row.
//
// The Task Engine only needs to copy it onto the task; it never re-derives a step.
type PlanStepRecord struct {
	StepID         string
	Operation      string
	DependsOn      []string
	FailurePolicy  domain.TaskStepFailurePolicy
	ParametersHash string
	// Reversible records whether the operation declares an approved rollback path. It is part of
	// the plan fingerprint, so a plan cannot become irreversible after approval.
	Reversible bool
	// Parameters are the declared parameter *names* of the step. Values are never stored: the
	// hash binds them to the approval. They exist so a claim can validate the step's parameter
	// schema against the operation that will run it.
	Parameters []string
}

// StoredPlan is the read-only plan projection the Task Engine binds an execution to.
//
// #25/#42 own plan creation, fingerprints and approval decisions. The Task Engine only needs to
// answer "is this plan approved, unexpired and unbound?", so it reads exactly those columns instead
// of declaring a second plan model.
type StoredPlan struct {
	ID          domain.PlanID
	TaskType    string
	Risk        domain.RiskLevel
	Status      domain.PlanStatus
	Fingerprint string
	// TargetKey is the canonical target-set digest used to version plans that share a task type.
	TargetKey        string
	Targets          []domain.ResourceScope
	Steps            []PlanStepRecord
	RequiresApproval bool
	DryRunOnly       bool
	CreatedBy        domain.Principal
	CreatedAt        domain.Timestamp
	ExpiresAt        domain.Timestamp
	ApprovalID       *domain.ApprovalID
	TaskID           *domain.TaskID
	SupersededBy     *domain.PlanID
	SupersededAt     *domain.Timestamp
	Impact           domain.ImpactSnapshot
	// ImpactProvenance records how Impact was produced so execution can recompute and compare it.
	// It is provenance, excluded from the plan fingerprint.
	ImpactProvenance domain.PlanImpactProvenance
	// IdempotencyKey is the caller key that created the plan. It is empty for plans written by a
	// caller that did not supply one.
	IdempotencyKey string
}

// TaskRepository stores the durable task state machine, its leases, attempts and cancellation ledger.
type TaskRepository interface {
	// CreateTask inserts a task, its steps and its creation idempotency binding in one
	// transaction. A duplicate id fails with ErrConflict instead of producing a second task.
	CreateTask(ctx context.Context, task domain.Task) error
	// GetTask returns one task with its steps.
	GetTask(ctx context.Context, id domain.TaskID) (domain.Task, error)
	// FindTaskByPlan returns the task bound to a plan, or ErrNotFound.
	FindTaskByPlan(ctx context.Context, planID domain.PlanID) (domain.Task, error)
	// FindTaskByIdempotencyKey returns the task created with a caller's key, or ErrNotFound.
	FindTaskByIdempotencyKey(ctx context.Context, kind domain.PrincipalKind, principalID, key string) (domain.Task, error)
	// ListTasks returns one scope-filtered cursor page.
	ListTasks(ctx context.Context, filter TaskFilter, page Page) (TaskPage, error)

	// GetStoredPlan reads the plan projection the execution binds to, or ErrNotFound.
	GetStoredPlan(ctx context.Context, id domain.PlanID) (StoredPlan, error)
	// TaskForAgent returns the task an Agent currently holds an unexpired lease on, or
	// ErrNotFound. It makes a replayed claim return the same attempt instead of ratcheting up a
	// second lease on the same work.
	TaskForAgent(ctx context.Context, agentID domain.AgentIdentityID, now domain.Timestamp) (domain.Task, error)
	// LatestAttempt returns the newest attempt row for a task, or ErrNotFound.
	LatestAttempt(ctx context.Context, taskID domain.TaskID) (TaskAttempt, error)
	// BindPlanTask sets plans.task_id once. A plan that is already bound fails with ErrConflict,
	// which is the schema's write-once rule rather than a service convention.
	BindPlanTask(ctx context.Context, planID domain.PlanID, taskID domain.TaskID) error
	// AcquirePackageUpgradeLock takes the node-wide package-upgrade singleton for one task. The
	// row is inserted in the caller's task-creation transaction and released by the migration's
	// terminal-state trigger. A live upgrade on the node returns ErrPackageUpgradeInProgress.
	AcquirePackageUpgradeLock(ctx context.Context, nodeID domain.NodeID, planID domain.PlanID, taskID domain.TaskID, acquiredAt domain.Timestamp) error

	// ClaimCandidates prioritizes approved, unexpired, unleased tasks targeting the caller's
	// node, direct group or instance. Within those, supported task families come first.
	// Other targets fill spare slots for refusal diagnostics.
	// Each tier is oldest first with ID as tie-breaker. Claimable still decides eligibility.
	ClaimCandidates(ctx context.Context, claim domain.ClaimContext, limit int) ([]domain.Task, error)
	// GrantClaim takes the lease on one candidate. It fails with ErrConflict when another claim
	// won, which is the compare-and-set that makes a duplicate claim harmless.
	GrantClaim(ctx context.Context, request TaskClaimRequest, taskID domain.TaskID) (TaskClaimGrant, error)

	// ExpiredLeases returns claimed/running/cancelling tasks whose lease lapsed.
	ExpiredLeases(ctx context.Context, now domain.Timestamp, limit int) ([]domain.Task, error)
	// DueTasks returns queued/awaiting_approval/approved tasks whose TTL passed.
	DueTasks(ctx context.Context, now domain.Timestamp, limit int) ([]domain.Task, error)

	// SetTaskState persists a domain-produced state change. Expected is the state the caller
	// observed: the write applies only while the row still holds it.
	SetTaskState(ctx context.Context, task domain.Task, expected domain.TaskStatus) error

	// RecordProgress persists progress and step state for the current attempt.
	RecordProgress(ctx context.Context, update TaskProgressUpdate) (domain.Task, error)
	// RecordResult persists a terminal or unknown result. It reports replayed=true when the same
	// attempt had already reported, and returns the stored task unchanged for a terminal task.
	RecordResult(ctx context.Context, update TaskResultUpdate) (domain.Task, bool, error)

	// RecordCancellation appends one cancellation decision.
	RecordCancellation(ctx context.Context, record TaskCancelRecord) error
	// NextCancellationSequence returns the next ledger sequence for a task.
	NextCancellationSequence(ctx context.Context, taskID domain.TaskID) (int64, error)

	// ListTaskAttempts returns the lease history of one task in attempt order.
	ListTaskAttempts(ctx context.Context, taskID domain.TaskID) ([]TaskAttempt, error)

	// GetTaskStepConfirmation returns the durable write permit issued for one task, attempt,
	// step and fixed sub-operation, or ErrNotFound. The composite identity makes a retried
	// confirmation request return the original permit instead of issuing a second one.
	GetTaskStepConfirmation(ctx context.Context, taskID domain.TaskID, attempt int,
		stepID string, subOperation int) (TaskStepConfirmation, error)
	// CreateTaskStepConfirmation inserts one write permit. The composite key and the unique
	// confirmation id make a duplicate insert fail with ErrConflict instead of replacing a
	// previously issued permit.
	CreateTaskStepConfirmation(ctx context.Context, confirmation TaskStepConfirmation) error

	// UnknownTasks returns up to limit oldest unknown tasks with automatic checks remaining.
	// The service rechecks the budget inside the write transaction before appending a check.
	UnknownTasks(ctx context.Context, limit int) ([]domain.Task, error)
	// NextReconciliationSequence returns the next per-task ledger sequence.
	NextReconciliationSequence(ctx context.Context, taskID domain.TaskID) (int64, error)
	// CreateReconciliation appends one reconciliation record. The row is write-once at the schema
	// level, so a second write for the same (task, sequence) fails with ErrConflict.
	CreateReconciliation(ctx context.Context, record TaskReconciliation) error
	// CountReconciliations counts one task's records of a kind ('automatic' or 'manual').
	CountReconciliations(ctx context.Context, taskID domain.TaskID, kind string) (int, error)
	// ListReconciliations returns one task's records in decision order.
	ListReconciliations(ctx context.Context, taskID domain.TaskID) ([]TaskReconciliation, error)

	// UnknownObservationTasks returns up to limit unknown tasks for the independent remote
	// observation scheduling pass, regardless of the local automatic-check budget.
	UnknownObservationTasks(ctx context.Context, now domain.Timestamp, limit int) ([]domain.Task, error)
	// CreateUnknownObservation inserts one read-only observation request.
	CreateUnknownObservation(ctx context.Context, observation domain.UnknownObservation) error
	// ClaimUnknownObservations transitions up to limit pending requests for one Agent to
	// dispatched and returns them in request order.
	ClaimUnknownObservations(ctx context.Context, agentID domain.AgentIdentityID, nodeID domain.NodeID, now domain.Timestamp, limit int) ([]domain.UnknownObservation, error)
	// ListUnknownObservations returns one task's requests in creation order.
	ListUnknownObservations(ctx context.Context, taskID domain.TaskID) ([]domain.UnknownObservation, error)
	// GetUnknownObservation reads one request by id.
	GetUnknownObservation(ctx context.Context, id string) (domain.UnknownObservation, error)
	// CompleteUnknownObservation writes a terminal result exactly once while the request is
	// dispatched; a concurrent second result fails with ErrConflict.
	CompleteUnknownObservation(ctx context.Context, observation domain.UnknownObservation) error
	// ExpireUnknownObservations marks pending/dispatched requests whose validity elapsed.
	ExpireUnknownObservations(ctx context.Context, now domain.Timestamp) error
}

// TaskStepConfirmation is one durable one-time write permit issued for a fixed step write (#291).
//
// The composite identity is (task, attempt, step, fixed sub-operation). A retry with the same
// identity and the same content returns the stored permit; different content is a conflict. The
// permit can never be reused for a different resource set and its expiry is fixed at issue time.
type TaskStepConfirmation struct {
	TaskID            domain.TaskID
	Attempt           int
	StepID            string
	SubOperation      int
	AgentID           domain.AgentIdentityID
	Operation         string
	ParametersHash    string
	PlanFingerprint   string
	PlanBindingDigest string
	ResourceIDs       []domain.ResourceID
	ConfirmationID    string
	BindingDigest     string
	AuditID           string
	IssuedAt          domain.Timestamp
	ExpiresAt         domain.Timestamp
}

// TaskReconciliation is one appended reconciliation record (#43).
//
// It is the durable, readable basis of an `unknown` resolution: who decided, on which frozen
// evidence snapshot, with which reason and at which instant. The audit chain records the same
// decision; this row keeps the evidence reference queryable next to the task without duplicating
// the audit payload.
type TaskReconciliation struct {
	ID         string
	TaskID     domain.TaskID
	Sequence   int64
	Kind       string
	Decision   domain.ReconciliationDecision
	FromStatus domain.TaskStatus
	ToStatus   domain.TaskStatus
	// Attempt is the task attempt the decision is about.
	Attempt            int
	EvidenceSnapshotID string
	Reason             string
	ActorKind          domain.PrincipalKind
	ActorID            string
	ActorRole          domain.Role
	StepUpMethod       *domain.StepUpMethod
	StepUpAt           *domain.Timestamp
	// Correction marks a decision appended after the task already reached its terminal state.
	// It never rewrites the original row and never changes the task row.
	Correction bool
	// Supersedes is the id of the reconciliation row this correction corrects.
	Supersedes string
	// IdempotencyKey is the caller-supplied retry key for a manual decision; empty for
	// automatic checks and historical rows.
	IdempotencyKey string
	CreatedAt      domain.Timestamp
}

// TaskAttempt is one stored claim record.
type TaskAttempt struct {
	TaskID         domain.TaskID
	Attempt        int
	AgentID        domain.AgentIdentityID
	ClaimedAt      domain.Timestamp
	LeaseExpiresAt domain.Timestamp
	FinishedAt     *domain.Timestamp
}

// GrantChangeTx surrounds an authorization mutation with the Task Engine's
// before/after check in the caller's SQLite transaction.
type GrantChangeTx func(context.Context, Repositories, func() error) (func(), error)

// Write publishes changes only for the writer attempt that actually committed.
func (check GrantChangeTx) Write(ctx context.Context, store Store, mutate func(context.Context, Repositories) error) error {
	if check == nil {
		return errors.New("task authorization check unavailable")
	}
	var notify func()
	err := store.WriteTx(ctx, func(ctx context.Context, repos Repositories) error {
		var err error
		notify, err = check(ctx, repos, func() error { return mutate(ctx, repos) })
		return err
	})
	if err == nil && notify != nil {
		notify()
	}
	return err
}
