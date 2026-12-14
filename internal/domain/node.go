package domain

import (
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// ErrStateTransition is returned for every rejected lifecycle change. Callers map it to
// the contract error code `state_transition_rejected`; the domain never invents a second
// vocabulary for the same condition.
var ErrStateTransition = errors.New("state transition rejected")

// transitionError keeps the machine, state and trigger in the message so an operator can
// diagnose a rejection from a log line without reading the transition table.
//
// The state is generic over the enum's underlying type so every lifecycle can report its own
// named type without converting it to a plain string at each call site.
func transitionError[S ~string](machine string, from S, trigger string) error {
	return fmt.Errorf("%w: %s cannot apply trigger %q from state %q", ErrStateTransition, machine, trigger, string(from))
}

// NodeStatus is the node lifecycle state. The zero value is invalid so a partially built
// Node can never be persisted as an accidental legal state.
type NodeStatus = contract.NodeStatus

// Node is a managed host.
//
// The lifecycle field is unexported: code outside this package reads it through Status and
// changes it only through ApplyTrigger, which consults the generated transition table.
// Metadata is freely writable because it can never affect authorization or lifecycle.
type Node struct {
	ID              NodeID
	DisplayName     string
	Hostname        string
	NodeGroupID     *NodeGroupID
	AgentRegistered bool
	Tags            []string
	Platform        PlatformInfo
	ClockSync       ClockSyncState
	LastHeartbeatAt *Timestamp
	CreatedAt       Timestamp
	UpdatedAt       Timestamp
	RetiredAt       *Timestamp

	status NodeStatus
}

// NewNode starts a node in the contract's initial state. Nodes become active only through
// Agent enrollment, so there is no constructor that takes an arbitrary status.
func NewNode(id NodeID, displayName string, now Timestamp) (*Node, error) {
	if id == "" {
		return nil, errors.New("node id is required")
	}
	if displayName == "" {
		return nil, errors.New("node display name is required")
	}
	return &Node{
		ID:          id,
		DisplayName: displayName,
		CreatedAt:   now,
		UpdatedAt:   now,
		status:      contract.NodeLifecycleInitial,
	}, nil
}

// Status reports the current lifecycle state.
func (n *Node) Status() NodeStatus {
	if n == nil {
		return ""
	}
	return n.status
}

// ApplyTrigger advances the lifecycle through one documented transition. An unknown state,
// an unknown trigger or a transition that is not declared in the contract is rejected and
// leaves the node untouched.
func (n *Node) ApplyTrigger(trigger string, now Timestamp) error {
	if n == nil {
		return errors.New("node is nil")
	}
	if !contract.NodeLifecycleIsKnown(n.status) {
		return fmt.Errorf("%w: node %s holds undeclared state %q", ErrStateTransition, n.ID, n.status)
	}
	next, err := contract.NodeLifecycleNext(n.status, trigger)
	if err != nil {
		return transitionError("NodeLifecycle", n.status, trigger)
	}
	n.status = next
	n.UpdatedAt = now
	if next == contract.NodeStatusRetired {
		retired := now
		n.RetiredAt = &retired
	}
	return nil
}

// CanApply reports whether the trigger is legal from the current state. Callers use it to
// render only legal actions; it never mutates the node.
func (n *Node) CanApply(trigger string) bool {
	if n == nil {
		return false
	}
	return contract.NodeLifecycleCanTransition(n.status, trigger)
}

// IsRetired reports whether the node reached its terminal tombstone state.
func (n *Node) IsRetired() bool {
	return n != nil && n.status == contract.NodeStatusRetired
}

// HydrateNode rebuilds a node from persisted values. Persistence adapters call it after a
// read; the state must be a declared value or hydration fails rather than guessing.
func HydrateNode(id NodeID, status NodeStatus, displayName string) (*Node, error) {
	if !contract.NodeLifecycleIsKnown(status) {
		return nil, fmt.Errorf("undeclared node status %q", status)
	}
	node := &Node{ID: id, DisplayName: displayName, status: status}
	return node, nil
}

// HydrateTask rebuilds a task from persisted values.
//
// Persistence adapters use it after a read. It rejects an undeclared status instead of
// coercing it, so a corrupted row surfaces as an error rather than as a legal-looking task.
func HydrateTask(id TaskID, status TaskStatus, taskType string, risk RiskLevel, createdBy Principal) (*Task, error) {
	if !contract.TaskLifecycleIsKnown(status) {
		return nil, fmt.Errorf("undeclared task status %q", status)
	}
	if !isKnownRisk(risk) {
		return nil, fmt.Errorf("undeclared risk level %q", risk)
	}
	return &Task{ID: id, Type: taskType, Risk: risk, CreatedBy: createdBy, status: status}, nil
}

// AgentIdentityStatus is the Agent identity lifecycle state.
type AgentIdentityStatus = contract.AgentIdentityStatus

// AgentIdentity is a device-specific Agent principal.
//
// Private key material is intentionally absent: it never leaves the Agent and never enters
// the Control Plane. Only public key material and a non-secret fingerprint are modelled.
type AgentIdentity struct {
	ID                   AgentIdentityID
	NodeID               NodeID
	DisplayName          string
	KeyAlgorithm         AgentKeyAlgorithm
	PublicKeyFingerprint string
	// PublicKey is the algorithm's canonical public-key encoding. It is not a secret and
	// is never returned by the REST contract; it exists so a future signed-authorization
	// verifier (#30) can verify with the registered key.
	PublicKey string
	// OwningUserID is the human permission ceiling for this Agent. It is stored, never
	// inferred from the node, so an Agent can never exceed the account that enrolled it.
	OwningUserID     UserID
	KeyCreatedAt     Timestamp
	RotationDueAt    *Timestamp
	AgentVersion     string
	Capabilities     []AgentCapability
	EffectiveScope   []ResourceScope
	LastSeenAt       *Timestamp
	RevokedAt        *Timestamp
	RevocationReason string
	CreatedAt        Timestamp
	UpdatedAt        Timestamp

	status AgentIdentityStatus
}

// NewAgentIdentity starts an identity in the contract's initial state. The identity becomes
// active only when a one-time enrollment is consumed.
func NewAgentIdentity(id AgentIdentityID, nodeID NodeID, fingerprint string, algorithm AgentKeyAlgorithm, now Timestamp) (*AgentIdentity, error) {
	if id == "" || nodeID == "" {
		return nil, errors.New("agent identity id and node id are required")
	}
	if fingerprint == "" {
		return nil, errors.New("public key fingerprint is required")
	}
	if !isKnownAgentKeyAlgorithm(algorithm) {
		return nil, fmt.Errorf("unsupported agent key algorithm %q", algorithm)
	}
	return &AgentIdentity{
		ID:                   id,
		NodeID:               nodeID,
		KeyAlgorithm:         algorithm,
		PublicKeyFingerprint: fingerprint,
		KeyCreatedAt:         now,
		CreatedAt:            now,
		UpdatedAt:            now,
		status:               contract.AgentIdentityLifecycleInitial,
	}, nil
}

func isKnownAgentKeyAlgorithm(algorithm AgentKeyAlgorithm) bool {
	for _, candidate := range contract.AgentKeyAlgorithmValues {
		if candidate == algorithm {
			return true
		}
	}
	return false
}

// Status reports the current identity lifecycle state.
func (a *AgentIdentity) Status() AgentIdentityStatus {
	if a == nil {
		return ""
	}
	return a.status
}

// ApplyTrigger advances the identity lifecycle through one documented transition.
func (a *AgentIdentity) ApplyTrigger(trigger string, now Timestamp) error {
	if a == nil {
		return errors.New("agent identity is nil")
	}
	if !contract.AgentIdentityLifecycleIsKnown(a.status) {
		return fmt.Errorf("%w: agent %s holds undeclared state %q", ErrStateTransition, a.ID, a.status)
	}
	next, err := contract.AgentIdentityLifecycleNext(a.status, trigger)
	if err != nil {
		return transitionError("AgentIdentityLifecycle", a.status, trigger)
	}
	a.status = next
	a.UpdatedAt = now
	if next == contract.AgentIdentityStatusRevoked {
		revoked := now
		a.RevokedAt = &revoked
	}
	return nil
}

// CanApply reports whether the trigger is legal from the current state.
func (a *AgentIdentity) CanApply(trigger string) bool {
	if a == nil {
		return false
	}
	return contract.AgentIdentityLifecycleCanTransition(a.status, trigger)
}

// IsActive reports whether the identity may authenticate new requests.
func (a *AgentIdentity) IsActive() bool {
	return a != nil && a.status == contract.AgentIdentityStatusActive
}

// TaskStatus is the durable task lifecycle state.
type TaskStatus = contract.TaskStatus

// TaskStepStatus is the per-step execution state.
type TaskStepStatus = contract.StepStatus

// TaskStep is one immutable plan step bound to a task plus its execution state.
type TaskStep struct {
	StepID        string
	Operation     string
	DependsOn     []string
	FailurePolicy TaskStepFailurePolicy
	// ParametersHash binds the step to the plan parameters that were approved. It is the plan
	// step's hash, copied at task creation; the values themselves are never stored.
	ParametersHash string
	// Parameters are the declared parameter *names* of the step, never their values. They exist
	// so a claim can validate the step's parameter schema against the operation that will run it.
	Parameters    []string
	StartedAt     *Timestamp
	FinishedAt    *Timestamp
	Checkpoint    map[string]any
	ResultSummary map[string]any
	Progress      float64

	status TaskStepStatus
}

// Status reports the step execution state.
func (s *TaskStep) Status() TaskStepStatus {
	if s == nil {
		return ""
	}
	return s.status
}

// ApplyTrigger advances the step through one documented transition. A terminal step is
// immutable: a late result can never reopen a finished step.
func (s *TaskStep) ApplyTrigger(trigger string, now Timestamp) error {
	if s == nil {
		return errors.New("task step is nil")
	}
	if contract.TaskStepLifecycleIsTerminal(s.status) {
		return transitionError("TaskStepLifecycle", s.status, trigger)
	}
	next, err := contract.TaskStepLifecycleNext(s.status, trigger)
	if err != nil {
		return transitionError("TaskStepLifecycle", s.status, trigger)
	}
	s.status = next
	if contract.TaskStepLifecycleIsTerminal(next) {
		finished := now
		s.FinishedAt = &finished
	}
	return nil
}

// Task is durable work that must be persisted before it is acknowledged.
//
// The lifecycle field is private and terminal states are frozen: a duplicate or late
// Agent result cannot overwrite a terminal outcome, and an uncertain outcome becomes
// `unknown` instead of being reported as a failure.
type Task struct {
	ID              TaskID
	Type            string
	Risk            RiskLevel
	PlanID          *PlanID
	PlanFingerprint string
	// PlanBindingDigest is PlanBindingDigest(plan): the frozen plan content with the impact
	// snapshot represented by its digest. A privileged executor (#52) recomputes it to prove the
	// content it runs is the content the Control Plane froze, without receiving the snapshot.
	PlanBindingDigest string
	// ImpactDigest is ImpactSnapshotDigest of the frozen snapshot, published beside the binding so
	// the executor can bind the analysis the approval covered.
	ImpactDigest string
	// ImpactGraphVersion is the provenance graph version the snapshot was captured at (context).
	ImpactGraphVersion string
	// ImpactCapturedAt is when the snapshot was frozen (context).
	ImpactCapturedAt      *Timestamp
	ApprovalID            *ApprovalID
	IdempotencyKey        string
	CreatedBy             Principal
	Targets               []ResourceScope
	Steps                 []TaskStep
	ProgressPercent       float64
	CreatedAt             Timestamp
	UpdatedAt             Timestamp
	ClaimedByAgentID      *AgentIdentityID
	LeaseExpiresAt        *Timestamp
	ExpiresAt             *Timestamp
	FinishedAt            *Timestamp
	CancellationRequested *Timestamp
	UnknownReason         string
	Result                *TaskResult

	status TaskStatus
}

// NewTask creates a task in the contract's initial state. Risk must be a declared level so
// approval windows are always defined.
func NewTask(id TaskID, taskType string, risk RiskLevel, createdBy Principal, now Timestamp) (*Task, error) {
	if id == "" {
		return nil, errors.New("task id is required")
	}
	if taskType == "" {
		return nil, errors.New("task type is required")
	}
	if !isKnownRisk(risk) {
		return nil, fmt.Errorf("undeclared risk level %q", risk)
	}
	return &Task{
		ID:        id,
		Type:      taskType,
		Risk:      risk,
		CreatedBy: createdBy,
		CreatedAt: now,
		UpdatedAt: now,
		status:    contract.TaskLifecycleInitial,
	}, nil
}

func isKnownRisk(risk RiskLevel) bool {
	for _, candidate := range contract.RiskLevelValues {
		if candidate == risk {
			return true
		}
	}
	return false
}

// Status reports the current task state.
func (t *Task) Status() TaskStatus {
	if t == nil {
		return ""
	}
	return t.status
}

// IsTerminal reports whether the task reached an immutable final state.
func (t *Task) IsTerminal() bool {
	return t != nil && contract.TaskLifecycleIsTerminal(t.status)
}

// NeedsReconciliation reports whether the task outcome is uncertain and must be reconciled
// against actual state before any retry.
func (t *Task) NeedsReconciliation() bool {
	return t != nil && contract.TaskLifecycleIsUnknownOutcome(t.status)
}

// CanApply reports whether the trigger is legal from the current state.
func (t *Task) CanApply(trigger string) bool {
	if t == nil {
		return false
	}
	return contract.TaskLifecycleCanTransition(t.status, trigger)
}

// ApplyTrigger advances the task through one documented transition.
//
// Terminal states are frozen here as well as in the transition table, so a late duplicate
// report is rejected with ErrStateTransition instead of silently rewriting history.
func (t *Task) ApplyTrigger(trigger string, now Timestamp) error {
	if t == nil {
		return errors.New("task is nil")
	}
	if t.IsTerminal() {
		return transitionError("TaskLifecycle", t.status, trigger)
	}
	if !contract.TaskLifecycleIsKnown(t.status) {
		return fmt.Errorf("%w: task %s holds undeclared state %q", ErrStateTransition, t.ID, t.status)
	}
	next, err := contract.TaskLifecycleNext(t.status, trigger)
	if err != nil {
		return transitionError("TaskLifecycle", t.status, trigger)
	}
	t.status = next
	t.UpdatedAt = now
	if contract.TaskLifecycleIsTerminal(next) {
		finished := now
		t.FinishedAt = &finished
	}
	return nil
}

// TaskStatusForResult maps an Agent-reported result outcome to the task state it may enter.
//
// It exists so an adapter never maps `unknown` to `failed`: an unconfirmed side effect is
// reconciliation work, not a failure.
func TaskStatusForResult(outcome TaskOutcome) (TaskStatus, error) {
	switch outcome {
	case TaskOutcomeSucceeded:
		return contract.TaskStatusSucceeded, nil
	case TaskOutcomeFailed:
		return contract.TaskStatusFailed, nil
	case TaskOutcomePartiallySucceeded:
		return contract.TaskStatusPartiallySucceeded, nil
	case TaskOutcomeCancelled:
		return contract.TaskStatusCancelled, nil
	case TaskOutcomeUnknown:
		return contract.TaskStatusUnknown, nil
	default:
		return "", fmt.Errorf("undeclared task outcome %q", outcome)
	}
}

// PlanStatus is the immutable plan lifecycle state.
type PlanStatus = contract.PlanStatus

// ApprovalStatus is the approval lifecycle state.
type ApprovalStatus = contract.ApprovalStatus

// ApprovalWindow returns the contract approval lifetime for a risk level. Risk policy is
// data, not a per-caller decision, so an adapter cannot quietly grant a longer window.
func ApprovalWindow(risk RiskLevel) (Seconds, error) {
	seconds, ok := contract.RiskLevelApprovalExpirySeconds[risk]
	if !ok {
		return 0, fmt.Errorf("undeclared risk level %q", risk)
	}
	return Seconds(seconds), nil
}
