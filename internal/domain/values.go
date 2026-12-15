package domain

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

var (
	errZeroTimestamp       = errors.New("timestamp is zero")
	errUnknownPrincipal    = errors.New("unknown principal kind")
	errUnknownScopeType    = errors.New("unknown scope type")
	errInvalidResourcePair = errors.New("resource scope is incomplete")
)

// PrincipalKind identifies what kind of actor is behind a request. Human users, Agents and
// services are separate principals and are never interchangeable.
type PrincipalKind = contract.PrincipalKind

// Principal is the authenticated actor recorded in tasks, approvals and audit.
type Principal struct {
	Kind        PrincipalKind
	ID          string
	DisplayName string
}

// NewPrincipal validates the actor kind. A free-form kind is rejected so audit attribution
// can never degrade into an untyped string.
func NewPrincipal(kind PrincipalKind, id string) (Principal, error) {
	if !isKnownPrincipalKind(kind) {
		return Principal{}, fmt.Errorf("%w: %q", errUnknownPrincipal, kind)
	}
	if id == "" {
		return Principal{}, errors.New("principal id is required")
	}
	return Principal{Kind: kind, ID: id}, nil
}

func isKnownPrincipalKind(kind PrincipalKind) bool {
	for _, candidate := range contract.PrincipalKindValues {
		if candidate == kind {
			return true
		}
	}
	return false
}

// IsHuman reports whether the actor is a human user. Only humans may approve plans.
func (p Principal) IsHuman() bool { return p.Kind == contract.PrincipalKindUser }

// IsAgent reports whether the actor is an Agent identity.
func (p Principal) IsAgent() bool { return p.Kind == contract.PrincipalKindAgent }

// ScopeType is the kind of authorization scope.
type ScopeType = contract.ScopeType

// ResourceScope is one authorization scope. Scope is enforced on every read and write, so a
// scope value is validated at construction instead of at the authorization boundary.
type ResourceScope struct {
	Type ScopeType
	ID   string
}

// InstanceScope is the widest scope and carries no identifier.
func InstanceScope() ResourceScope {
	return ResourceScope{Type: contract.ScopeTypeInstance}
}

// NewResourceScope validates a scope. Non-instance scopes require an identifier; an instance
// scope with an identifier is rejected as ambiguous.
func NewResourceScope(scopeType ScopeType, id string) (ResourceScope, error) {
	if !isKnownScopeType(scopeType) {
		return ResourceScope{}, fmt.Errorf("%w: %q", errUnknownScopeType, scopeType)
	}
	if scopeType == contract.ScopeTypeInstance {
		if id != "" {
			return ResourceScope{}, errors.New("instance scope must not carry a scope id")
		}
		return ResourceScope{Type: scopeType}, nil
	}
	if id == "" {
		return ResourceScope{}, fmt.Errorf("%w: %s scope requires an id", errInvalidResourcePair, scopeType)
	}
	return ResourceScope{Type: scopeType, ID: id}, nil
}

func isKnownScopeType(scopeType ScopeType) bool {
	for _, candidate := range contract.ScopeTypeValues {
		if candidate == scopeType {
			return true
		}
	}
	return false
}

// AgentCapabilityKind is a fixed capability family.
type AgentCapabilityKind = contract.AgentCapabilityKind

// AgentCapabilityStatus is the grant state of one capability.
type AgentCapabilityStatus = contract.AgentCapabilityStatus

// AgentCapability is one granted capability with its optional narrowing constraints.
type AgentCapability struct {
	Kind        AgentCapabilityKind
	Scope       []ResourceScope
	Constraints map[string]string
}

// AgentKeyAlgorithm is the approved Agent signature algorithm.
type AgentKeyAlgorithm = contract.AgentKeyAlgorithm

// RiskLevel is the operation risk classification.
type RiskLevel = contract.RiskLevel

// TaskStepFailurePolicy is how a failed step propagates to dependents.
type TaskStepFailurePolicy = contract.TaskStepFailurePolicy

// TaskOutcome is the structured terminal outcome reported by an Agent.
type TaskOutcome string

// Declared task outcomes. These mirror the TaskResult.outcome enum in the contract.
const (
	TaskOutcomeSucceeded          TaskOutcome = "succeeded"
	TaskOutcomeFailed             TaskOutcome = "failed"
	TaskOutcomePartiallySucceeded TaskOutcome = "partially_succeeded"
	TaskOutcomeCancelled          TaskOutcome = "cancelled"
	TaskOutcomeUnknown            TaskOutcome = "unknown"
)

// TaskResult is the structured terminal result of a task.
//
// Free-form command output is deliberately absent: untrusted text belongs in bounded log
// storage referenced by LogReference, never inlined in a machine-readable result.
type TaskResult struct {
	Outcome        TaskOutcome
	CompletedSteps []string
	FailedSteps    []string
	ExitSummary    map[string]any
	LogReference   string
}

// PlatformInfo is reported host platform data. Every field is untrusted display input.
type PlatformInfo struct {
	OS            string
	OSVersion     string
	Kernel        string
	Architecture  string
	MachineIDHash string
	// Virtualization is the hypervisor the Agent detected from procfs, for example "kvm".
	// The literal "none" means no hypervisor was reported. It is reported data, not a
	// verified platform fact.
	Virtualization string
}

// ClockSyncState is reported clock trust metadata.
//
// It never changes a stored instant: it only records whether the source clock was trusted,
// so a skewed Agent cannot silently backdate or forward-date evidence.
type ClockSyncState struct {
	Synchronized  bool
	OffsetSeconds float64
	Confidence    string
}

// NodeGroupStatus is the group lifecycle state.
type NodeGroupStatus = contract.NodeGroupStatus

// NodeGroup groups nodes for policy assignment and resource scope.
type NodeGroup struct {
	ID            NodeGroupID
	Name          string
	Description   string
	ParentGroupID *NodeGroupID
	MemberCount   int
	CreatedAt     Timestamp
	UpdatedAt     Timestamp

	status NodeGroupStatus
}

// NewNodeGroup starts a group in the contract's initial state.
func NewNodeGroup(id NodeGroupID, name string, now Timestamp) (*NodeGroup, error) {
	if id == "" || name == "" {
		return nil, errors.New("node group id and name are required")
	}
	return &NodeGroup{
		ID:        id,
		Name:      name,
		CreatedAt: now,
		UpdatedAt: now,
		status:    contract.NodeGroupLifecycleInitial,
	}, nil
}

// Status reports the group lifecycle state.
func (g *NodeGroup) Status() NodeGroupStatus {
	if g == nil {
		return ""
	}
	return g.status
}

// ApplyTrigger advances the group lifecycle through one documented transition.
func (g *NodeGroup) ApplyTrigger(trigger string, now Timestamp) error {
	if g == nil {
		return errors.New("node group is nil")
	}
	next, err := contract.NodeGroupLifecycleNext(g.status, trigger)
	if err != nil {
		return transitionError("NodeGroupLifecycle", g.status, trigger)
	}
	g.status = next
	g.UpdatedAt = now
	return nil
}

// EnrollmentStatus is the one-time bootstrap lifecycle state.
type EnrollmentStatus = contract.EnrollmentStatus

// Enrollment is a one-time bootstrap record.
//
// The token plaintext is not modelled: only its hash is stored, and the plaintext exists
// solely in the creation response.
type Enrollment struct {
	ID                EnrollmentID
	NodeID            NodeID
	ExpiresAt         Timestamp
	ConsumedAt        *Timestamp
	ConsumedByAgentID *AgentIdentityID
	CreatedAt         Timestamp
	CreatedBy         Principal
	// Note is operator-supplied display metadata. It never affects authorization and is
	// never included in a token or an audit payload.
	Note string
	// IdempotencyKey and RequestHash are creation metadata. The bootstrap token plaintext is
	// deliberately absent: only its hash is stored, so a replay cannot reconstruct it.
	IdempotencyKey string
	RequestHash    string

	status EnrollmentStatus
}

// NewEnrollment starts an enrollment in the contract's initial state.
func NewEnrollment(id EnrollmentID, nodeID NodeID, expiresAt Timestamp, createdBy Principal, now Timestamp) (*Enrollment, error) {
	if id == "" || nodeID == "" {
		return nil, errors.New("enrollment id and node id are required")
	}
	if !expiresAt.After(now) {
		return nil, errors.New("enrollment expiry must be in the future")
	}
	return &Enrollment{
		ID:        id,
		NodeID:    nodeID,
		ExpiresAt: expiresAt,
		CreatedAt: now,
		CreatedBy: createdBy,
		status:    contract.EnrollmentLifecycleInitial,
	}, nil
}

// Status reports the enrollment lifecycle state.
func (e *Enrollment) Status() EnrollmentStatus {
	if e == nil {
		return ""
	}
	return e.status
}

// ApplyTrigger advances the enrollment through one documented transition. A consumed,
// expired or revoked enrollment is terminal, so a token can never be replayed.
func (e *Enrollment) ApplyTrigger(trigger string, now Timestamp) error {
	if e == nil {
		return errors.New("enrollment is nil")
	}
	if contract.EnrollmentLifecycleIsTerminal(e.status) {
		return transitionError("EnrollmentLifecycle", e.status, trigger)
	}
	next, err := contract.EnrollmentLifecycleNext(e.status, trigger)
	if err != nil {
		return transitionError("EnrollmentLifecycle", e.status, trigger)
	}
	e.status = next
	if next == contract.EnrollmentStatusConsumed {
		consumed := now
		e.ConsumedAt = &consumed
	}
	return nil
}

// samplingLabelPattern constrains metric series keys so aggregation stays stable and no
// free-form text (which could carry user content) becomes a series identity.
var samplingLabelPattern = regexp.MustCompile(`^[A-Za-z0-9_.:/-]+$`)

// MetricKind is the metric semantics used for aggregation.
type MetricKind = contract.MetricKind

// MetricCategory is the collection category of a metric.
type MetricCategory = contract.MetricCategory

// MetricUnit is the canonical unit of a metric.
type MetricUnit = contract.MetricUnit

// SamplingTier is the adaptive sampling tier currently in force.
type SamplingTier = contract.SamplingTier

// UploadTier is the adaptive upload cadence tier.
type UploadTier = contract.UploadTier

// MetricSample is one typed, deduplicable sample.
type MetricSample struct {
	SampleID   string
	SeriesKey  string
	Kind       MetricKind
	Category   MetricCategory
	Unit       MetricUnit
	Value      float64
	StateValue string
	Labels     map[string]string
	SampledAt  Timestamp
}

// Validate checks the invariants the ingestion layer relies on: a stable deduplication ID,
// a schema-safe series key and a state label for state metrics.
func (s MetricSample) Validate() error {
	if s.SampleID == "" {
		return errors.New("metric sample id is required for deduplication")
	}
	if !samplingLabelPattern.MatchString(s.SeriesKey) {
		return fmt.Errorf("series key %q is not a schema-safe identifier", s.SeriesKey)
	}
	if s.SampledAt.IsZero() {
		return errZeroTimestamp
	}
	if s.Kind == contract.MetricKindState && s.StateValue == "" {
		return errors.New("state metrics require state_value")
	}
	if err := ValidateMetricLabels(s.Labels); err != nil {
		return fmt.Errorf("sample %q labels: %w", s.SampleID, err)
	}
	return nil
}

// Severity is the event severity.
type Severity = contract.Severity

// EventType is a stable machine event type.
type EventType = contract.EventType

// Event is a durable product event.
type Event struct {
	ID            EventID
	Type          EventType
	Severity      Severity
	OccurredAt    Timestamp
	NodeID        *NodeID
	ResourceID    *ResourceID
	TaskID        *TaskID
	Source        string
	CorrelationID string
	Payload       map[string]any
}

// Validate rejects events that could not be deduplicated or routed.
func (e Event) Validate() error {
	if e.ID == "" {
		return errors.New("event id is required")
	}
	if e.OccurredAt.IsZero() {
		return errZeroTimestamp
	}
	if e.Source == "" {
		return errors.New("event source is required")
	}
	return nil
}

// IsCritical reports whether the event bypasses batching. Critical events are persisted
// before acknowledgement and delivered immediately.
func (e Event) IsCritical() bool { return e.Severity == contract.SeverityCritical }
