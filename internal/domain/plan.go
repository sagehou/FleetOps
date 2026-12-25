package domain

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Approval decision errors. They are sentinels so an adapter maps one rule to one stable problem
// code instead of parsing an error string.
var (
	ErrPlanFingerprintMismatch = errors.New("plan fingerprint does not match the approval")
	ErrApprovalWindowClosed    = errors.New("approval window is closed")
	ErrApprovalStepUpRequired  = errors.New("approval decision requires fresh MFA step-up")
)

// PlanStep is one immutable declarative step of a plan.
//
// Parameters are not stored: only their canonical hash is, so a plan can be fingerprinted
// and revalidated without persisting secret values.
type PlanStep struct {
	StepID         string
	Operation      string
	DependsOn      []string
	FailurePolicy  TaskStepFailurePolicy
	ParametersHash string
	// ParameterNames are the declared names of the hashed parameters. Values are never kept;
	// the names exist so a claim can validate the step's parameter shape against its operation.
	ParameterNames []string
	Reversible     bool
}

// stepIDSafePattern keeps step identifiers stable and language-neutral.
var stepIDSafePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)

// Validate checks the invariants the plan engine depends on: stable identifiers, no
// self-reference and only declared dependency policy values.
func (s PlanStep) Validate() error {
	if !stepIDSafePattern.MatchString(s.StepID) {
		return fmt.Errorf("step id %q is not schema-safe", s.StepID)
	}
	if s.Operation == "" {
		return fmt.Errorf("step %s has no operation", s.StepID)
	}
	if len(s.DependsOn) > maxStepDependencies {
		return fmt.Errorf("step %s declares %d dependencies, limit is %d", s.StepID, len(s.DependsOn), maxStepDependencies)
	}
	for _, dependency := range s.DependsOn {
		if dependency == s.StepID {
			return fmt.Errorf("step %s depends on itself", s.StepID)
		}
	}
	if !isKnownStepFailurePolicy(s.FailurePolicy) {
		return fmt.Errorf("step %s has undeclared failure policy %q", s.StepID, s.FailurePolicy)
	}
	if len(s.ParameterNames) > maxStepParameterNames {
		return fmt.Errorf("step %s declares %d parameter names, limit is %d", s.StepID, len(s.ParameterNames), maxStepParameterNames)
	}
	seen := make(map[string]struct{}, len(s.ParameterNames))
	for _, name := range s.ParameterNames {
		if !stepIDSafePattern.MatchString(name) {
			return fmt.Errorf("step %s declares parameter name %q that is not schema-safe", s.StepID, name)
		}
		if _, duplicate := seen[name]; duplicate {
			return fmt.Errorf("step %s declares duplicate parameter name %q", s.StepID, name)
		}
		seen[name] = struct{}{}
	}
	return nil
}

// maxStepParameterNames mirrors the contract's bound on a step's declared parameters.
const maxStepParameterNames = 64

// maxStepDependencies mirrors the contract's maxItems for a step's dependency array.
const maxStepDependencies = 64

func isKnownStepFailurePolicy(policy TaskStepFailurePolicy) bool {
	for _, candidate := range contract.TaskStepFailurePolicyValues {
		if candidate == policy {
			return true
		}
	}
	return false
}

// ImpactConfidence is the confidence of one impacted relationship.
type ImpactConfidence = contract.ImpactConfidence

// ImpactedResource is one resource in the frozen impact snapshot.
type ImpactedResource struct {
	ResourceID ResourceID
	Kind       ResourceKind
	Confidence ImpactConfidence
	Path       []ResourceID
}

// ResourceKind is the stable kind of a Resource Graph node.
type ResourceKind = contract.ResourceKind

// ImpactSnapshot is the frozen Dry Run impact analysis.
//
// It is part of the plan fingerprint, so a material impact change invalidates approval
// instead of letting an approval drift onto a different set of affected resources.
type ImpactSnapshot struct {
	CapturedAt           Timestamp
	DirectlyChanged      []ImpactedResource
	IndirectlyAffected   []ImpactedResource
	DepthLimitReached    bool
	BlockedRelationships []ResourceRelationship
}

// ResourceRelationship is one typed directed graph edge.
type ResourceRelationship struct {
	FromResourceID   ResourceID
	ToResourceID     ResourceID
	RelationshipType RelationshipType
	Visibility       ResourceVisibility
	Source           RelationshipSource
	Confidence       float64
	ObservedAt       *Timestamp
	ConfirmedAt      *Timestamp
}

// RelationshipType is the typed edge kind.
type RelationshipType = contract.RelationshipType

// ResourceVisibility is the relationship confidence lifecycle state.
type ResourceVisibility = contract.ResourceVisibility

// RelationshipSource is the provenance of a relationship.
type RelationshipSource = contract.RelationshipSource

// IsUncertain reports whether the relationship blocks a Critical plan. Unverified and stale
// relationships do not silently count as confirmed dependencies.
func (r ResourceRelationship) IsUncertain() bool {
	return r.Visibility == contract.ResourceVisibilityUnverified ||
		r.Visibility == contract.ResourceVisibilityStale
}

// BlockingRelationships returns the uncertain relationships that must be resolved, or
// explicitly cleared by an Owner override, before a Critical plan may execute.
func (s ImpactSnapshot) BlockingRelationships() []ResourceRelationship {
	out := make([]ResourceRelationship, 0, len(s.BlockedRelationships))
	for _, relationship := range s.BlockedRelationships {
		if relationship.IsUncertain() {
			out = append(out, relationship)
		}
	}
	return out
}

// PlanImpactSource records how a plan's frozen impact snapshot was produced.
//
// It is provenance, not plan content: it is stored beside the snapshot but excluded from the
// fingerprint. Execution uses it to decide whether the snapshot can be recomputed from the
// Resource Graph (graph), must be trusted as a planner-supplied value (caller), or is explicitly
// empty because the target set has no graph seed (empty).
type PlanImpactSource string

// Declared impact provenance sources.
const (
	// PlanImpactSourceGraph means the plan service computed the snapshot through Issue #41.
	PlanImpactSourceGraph PlanImpactSource = "graph"
	// PlanImpactSourceCaller means a planner that owns a domain-specific snapshot supplied it.
	PlanImpactSourceCaller PlanImpactSource = "caller"
	// PlanImpactSourceEmpty means the target set has no Resource Graph seed, or no analyzer was
	// wired. It is an explicit empty snapshot, never a guessed one.
	PlanImpactSourceEmpty PlanImpactSource = "empty"
)

// PlanImpactProvenance makes a frozen impact snapshot reproducible.
//
// Seeds, depth and relationship types are the exact analysis input, so an execution precondition
// can run the same analysis and compare its content digest. GraphVersion is the content digest of
// the frozen snapshot (CapturedAt is excluded), which is the plan's graph version: a material graph
// change changes it, while an unrelated relationship change does not.
//
// The zero value is a legacy row written before migration 0027. It is accepted on read so an
// upgrade does not turn stored plans into corrupt rows, but execution refuses it: there is no
// analysis input to reproduce. A new plan always carries a source.
type PlanImpactProvenance struct {
	Source       PlanImpactSource
	Seeds        []ResourceID
	Depth        int
	Types        []RelationshipType
	GraphVersion string
}

// Validate checks that provenance can be used to reproduce or verify its snapshot.
func (p PlanImpactProvenance) Validate() error {
	switch p.Source {
	case "":
		// A legacy row has no provenance at all. Any other field would make it an
		// unrecognized half-written value rather than an upgrade-compatible one.
		if len(p.Seeds) != 0 || p.Depth != 0 || len(p.Types) != 0 || p.GraphVersion != "" {
			return errors.New("impact provenance has no source but carries analysis fields")
		}
		return nil
	case PlanImpactSourceGraph:
		if len(p.Seeds) == 0 {
			return errors.New("graph impact provenance requires at least one seed")
		}
		if p.Depth < 1 || p.Depth > MaxImpactDepth {
			return fmt.Errorf("graph impact provenance depth %d is outside 1..%d", p.Depth, MaxImpactDepth)
		}
	case PlanImpactSourceCaller, PlanImpactSourceEmpty:
		if len(p.Seeds) != 0 || p.Depth != 0 || len(p.Types) != 0 {
			return fmt.Errorf("impact provenance source %q must not carry graph analysis fields", p.Source)
		}
	default:
		return fmt.Errorf("undeclared impact provenance source %q", p.Source)
	}
	if len(p.GraphVersion) != len("sha256:")+64 || !strings.HasPrefix(p.GraphVersion, "sha256:") {
		return errors.New("impact provenance graph_version must be a sha256 content digest")
	}
	seenSeeds := make(map[ResourceID]struct{}, len(p.Seeds))
	for _, seed := range p.Seeds {
		if strings.TrimSpace(seed) == "" {
			return errors.New("impact provenance contains an empty seed")
		}
		if _, duplicate := seenSeeds[seed]; duplicate {
			return fmt.Errorf("impact provenance contains duplicate seed %q", seed)
		}
		seenSeeds[seed] = struct{}{}
	}
	seenTypes := make(map[RelationshipType]struct{}, len(p.Types))
	for _, kind := range p.Types {
		if _, err := contract.ParseRelationshipType(string(kind)); err != nil {
			return err
		}
		if _, duplicate := seenTypes[kind]; duplicate {
			return fmt.Errorf("impact provenance contains duplicate relationship type %q", kind)
		}
		seenTypes[kind] = struct{}{}
	}
	return nil
}

// Plan is an immutable Dry Run plan bound to one execution.
//
// The lifecycle field is private: a plan is created `proposed` and can only move through
// documented transitions. Plan content is never mutated, so the fingerprint stays valid.
type Plan struct {
	ID               PlanID
	TaskType         string
	Risk             RiskLevel
	Fingerprint      string
	TargetKey        string
	Targets          []ResourceScope
	Steps            []PlanStep
	Impact           ImpactSnapshot
	ImpactProvenance PlanImpactProvenance
	RequiresApproval bool
	DryRunOnly       bool
	CreatedBy        Principal
	CreatedAt        Timestamp
	ExpiresAt        Timestamp
	ApprovalID       *ApprovalID
	TaskID           *TaskID
	SupersededBy     *PlanID
	SupersededAt     *Timestamp

	status PlanStatus
}

// NewPlan creates a proposed plan. The fingerprint is supplied by the caller's canonical
// hashing routine and must not be empty: an unfingerprinted plan cannot be approved safely.
func NewPlan(id PlanID, taskType string, risk RiskLevel, fingerprint string, createdBy Principal, now Timestamp) (*Plan, error) {
	if id == "" {
		return nil, errors.New("plan id is required")
	}
	if taskType == "" {
		return nil, errors.New("plan task type is required")
	}
	if fingerprint == "" {
		return nil, errors.New("plan fingerprint is required")
	}
	if !isKnownRisk(risk) {
		return nil, fmt.Errorf("undeclared risk level %q", risk)
	}
	return &Plan{
		ID:          id,
		TaskType:    taskType,
		Risk:        risk,
		Fingerprint: fingerprint,
		CreatedBy:   createdBy,
		CreatedAt:   now,
		status:      contract.PlanLifecycleInitial,
	}, nil
}

// Status reports the plan lifecycle state.
func (p *Plan) Status() PlanStatus {
	if p == nil {
		return ""
	}
	return p.status
}

// ApplyTrigger advances the plan through one documented transition.
func (p *Plan) ApplyTrigger(trigger string, _ Timestamp) error {
	if p == nil {
		return errors.New("plan is nil")
	}
	if contract.PlanLifecycleIsTerminal(p.status) {
		return transitionError("PlanLifecycle", p.status, trigger)
	}
	next, err := contract.PlanLifecycleNext(p.status, trigger)
	if err != nil {
		return transitionError("PlanLifecycle", p.status, trigger)
	}
	p.status = next
	return nil
}

// Validate checks that the plan is internally consistent before it is stored: every step is
// valid, dependency targets exist, the target set is not empty and DoS bounds are respected.
func (p *Plan) Validate(maxSteps int) error {
	if p == nil {
		return errors.New("plan is nil")
	}
	if err := p.ImpactProvenance.Validate(); err != nil {
		return err
	}
	if p.ImpactProvenance.GraphVersion != "" &&
		p.ImpactProvenance.GraphVersion != ImpactSnapshotDigest(p.Impact) {
		return errors.New("plan impact provenance does not match the frozen impact snapshot")
	}
	if p.TargetKey != "" && p.TargetKey != PlanTargetsDigest(p.Targets) {
		return errors.New("plan target key does not match the target set")
	}
	if len(p.Targets) == 0 {
		return errors.New("plan must target at least one resource scope")
	}
	if len(p.Steps) == 0 {
		return errors.New("plan must contain at least one step")
	}
	if maxSteps > 0 && len(p.Steps) > maxSteps {
		return fmt.Errorf("plan has %d steps, limit is %d", len(p.Steps), maxSteps)
	}
	known := make(map[string]struct{}, len(p.Steps))
	for _, step := range p.Steps {
		if _, duplicate := known[step.StepID]; duplicate {
			return fmt.Errorf("duplicate step id %q", step.StepID)
		}
		known[step.StepID] = struct{}{}
		if err := step.Validate(); err != nil {
			return err
		}
	}
	for _, step := range p.Steps {
		for _, dependency := range step.DependsOn {
			if _, exists := known[dependency]; !exists {
				return fmt.Errorf("step %s depends on unknown step %q", step.StepID, dependency)
			}
		}
	}
	return detectStepCycle(p.Steps)
}

// detectStepCycle rejects cyclic dependencies, which would otherwise deadlock the engine.
func detectStepCycle(steps []PlanStep) error {
	dependencies := make(map[string][]string, len(steps))
	for _, step := range steps {
		dependencies[step.StepID] = step.DependsOn
	}
	const (
		unvisited = 0
		visiting  = 1
		done      = 2
	)
	state := make(map[string]int, len(steps))
	var visit func(id string) error
	visit = func(id string) error {
		switch state[id] {
		case visiting:
			return fmt.Errorf("cyclic step dependency involving %q", id)
		case done:
			return nil
		}
		state[id] = visiting
		for _, dependency := range dependencies[id] {
			if err := visit(dependency); err != nil {
				return err
			}
		}
		state[id] = done
		return nil
	}
	for _, step := range steps {
		if err := visit(step.StepID); err != nil {
			return err
		}
	}
	return nil
}

// StepUpMethod is the fresh MFA method used for an approval decision.
type StepUpMethod = contract.StepUpMethod

// Approval is a decision bound to exactly one plan fingerprint.
type Approval struct {
	ID                ApprovalID
	PlanID            PlanID
	PlanFingerprint   string
	Risk              RiskLevel
	RequestedBy       Principal
	RequestedAt       Timestamp
	ExpiresAt         Timestamp
	DecidedBy         *Principal
	DecidedAt         *Timestamp
	DecisionReason    string
	StepUp            *StepUpEvidence
	SelfApproved      bool
	EmergencyOverride *EmergencyOverride

	status ApprovalStatus
}

// StepUpEvidence records that fresh MFA happened for a decision. It never holds the secret.
type StepUpEvidence struct {
	Method      StepUpMethod
	SatisfiedAt Timestamp
	ValidUntil  *Timestamp
}

// NewApproval creates a pending approval with the contract's risk-based window.
//
// The window comes from the generated contract table, so a caller cannot widen it.
func NewApproval(id ApprovalID, plan *Plan, requestedBy Principal, now Timestamp) (*Approval, error) {
	if id == "" {
		return nil, errors.New("approval id is required")
	}
	if plan == nil {
		return nil, errors.New("approval requires a plan")
	}
	window, err := ApprovalWindow(plan.Risk)
	if err != nil {
		return nil, err
	}
	return &Approval{
		ID:              id,
		PlanID:          plan.ID,
		PlanFingerprint: plan.Fingerprint,
		Risk:            plan.Risk,
		RequestedBy:     requestedBy,
		RequestedAt:     now,
		ExpiresAt:       now.Add(window.Duration()),
		status:          contract.ApprovalLifecycleInitial,
	}, nil
}

// Status reports the approval lifecycle state.
func (a *Approval) Status() ApprovalStatus {
	if a == nil {
		return ""
	}
	return a.status
}

// ApplyTrigger advances the approval through one documented transition.
func (a *Approval) ApplyTrigger(trigger string, _ Timestamp) error {
	if a == nil {
		return errors.New("approval is nil")
	}
	if contract.ApprovalLifecycleIsTerminal(a.status) {
		return transitionError("ApprovalLifecycle", a.status, trigger)
	}
	next, err := contract.ApprovalLifecycleNext(a.status, trigger)
	if err != nil {
		return transitionError("ApprovalLifecycle", a.status, trigger)
	}
	a.status = next
	return nil
}

// EmergencyOverride is the one-time Owner override for a Critical plan blocked by uncertain
// relationships. It is bound to the exact plan and fingerprint and clears only the listed
// relationships; it never bypasses identity, authorization, approval or other Critical checks.
type EmergencyOverride struct {
	PlanID                 PlanID
	PlanFingerprint        string
	Reason                 string
	ClearedRelationshipIDs []string
	ApprovedAt             Timestamp
	ApprovedBy             Principal
}

// Validate rejects an override that is not tightly bound to the plan it clears.
func (e EmergencyOverride) Validate(plan *Plan, minReasonLength int) error {
	if plan == nil {
		return errors.New("emergency override requires a plan")
	}
	if e.PlanID != plan.ID || e.PlanFingerprint != plan.Fingerprint {
		return errors.New("emergency override is not bound to this plan fingerprint")
	}
	if plan.Risk != contract.RiskLevelCritical {
		return errors.New("emergency override applies only to Critical plans")
	}
	if len(e.ClearedRelationshipIDs) == 0 {
		return errors.New("emergency override must list the relationships it clears")
	}
	if minReasonLength > 0 && len(e.Reason) < minReasonLength {
		return fmt.Errorf("emergency override reason must be at least %d characters", minReasonLength)
	}
	if !e.ApprovedBy.IsHuman() {
		return errors.New("emergency override requires a human Owner principal")
	}
	return nil
}

// DecisionRequest is the structured input of an approval decision.
type DecisionRequest struct {
	Approve             bool
	StepUpMethod        StepUpMethod
	StepUpAt            Timestamp
	Reason              string
	ExpectedFingerprint string
	At                  Timestamp
}

// Decide records an approval or rejection decision.
//
// It is the single place where the approval rules live, so REST, CLI, Web and MCP adapters
// cannot diverge: the fingerprint must match, the window must be open, fresh MFA is
// required, and self-approval is allowed only for a requester who is also a human.
func (a *Approval) Decide(request DecisionRequest, plan *Plan, decider Principal) error {
	if a == nil || plan == nil {
		return errors.New("approval and plan are required")
	}
	if a.status != contract.ApprovalStatusPending {
		return transitionError("ApprovalLifecycle", a.status, "decide")
	}
	if request.ExpectedFingerprint != "" && request.ExpectedFingerprint != plan.Fingerprint {
		return fmt.Errorf("%w: expected %q, plan holds %q", ErrPlanFingerprintMismatch, request.ExpectedFingerprint, plan.Fingerprint)
	}
	if !request.At.Before(a.ExpiresAt) {
		return fmt.Errorf("%w: closed at %s", ErrApprovalWindowClosed, a.ExpiresAt.Format("2006-01-02T15:04:05Z"))
	}
	if !isKnownStepUpMethod(request.StepUpMethod) || !IsFreshMFAAt(request.StepUpAt, request.At) {
		return ErrApprovalStepUpRequired
	}
	if !decider.IsHuman() {
		return errors.New("only a human principal may approve or reject a plan")
	}
	selfApproval := decider.ID == a.RequestedBy.ID
	if selfApproval && a.RequestedBy.Kind != contract.PrincipalKindUser {
		return errors.New("self-approval requires an owning human requester")
	}

	a.SelfApproved = selfApproval
	a.DecidedBy = &decider
	decidedAt := request.At
	a.DecidedAt = &decidedAt
	a.DecisionReason = request.Reason
	validUntil := request.StepUpAt.Add(StepUpWindow)
	a.StepUp = &StepUpEvidence{Method: request.StepUpMethod, SatisfiedAt: request.StepUpAt, ValidUntil: &validUntil}

	if request.Approve {
		return a.ApplyTrigger("approved", request.At)
	}
	return a.ApplyTrigger("rejected", request.At)
}

func isKnownStepUpMethod(method StepUpMethod) bool {
	for _, candidate := range contract.StepUpMethodValues {
		if candidate == method {
			return true
		}
	}
	return false
}

// AuditOutcome is the stable audit outcome.
type AuditOutcome = contract.AuditOutcome

// Sensitivity is the data classification of an audit event.
type Sensitivity = contract.Sensitivity

// RedactionProfile is the evidence redaction profile.
type RedactionProfile = contract.RedactionProfile

// RedactionRule is a stable redaction rule identifier.
type RedactionRule = contract.RedactionRule

// RedactionRecord proves that filtering ran before persistence.
//
// It records field paths only: the removed values are never retained, so a redaction record
// cannot itself become a secret leak.
type RedactionRecord struct {
	Profile            RedactionProfile
	RulesApplied       []RedactionRule
	RedactedFields     []string
	RedactedFieldCount int
}

// AuditEvent is an append-only security audit record.
//
// The struct has no update or delete method and the service layer exposes no such operation,
// so the append-only rule is expressed by the type's shape rather than by convention.
type AuditEvent struct {
	ID          AuditEventID
	Sequence    int64
	OccurredAt  Timestamp
	RecordedAt  Timestamp
	Action      string
	Outcome     AuditOutcome
	Actor       AuditActor
	Target      []ResourceScope
	TaskID      *TaskID
	PlanID      *PlanID
	ExportID    *ExportID
	RequestID   RequestID
	Transport   TransportKind
	SourceIP    string
	UserAgent   string
	Sensitivity Sensitivity
	Redaction   RedactionRecord
	Detail      map[string]any
	Integrity   AuditIntegrity
}

// AuditActor attributes an action to a principal and, for Agents, to the owning user whose
// permission ceiling always applies.
type AuditActor struct {
	Principal             Principal
	PrincipalKind         PrincipalKind
	OwningUserID          *UserID
	AgentID               *AgentIdentityID
	CredentialFingerprint string
}

// TransportKind is the interface that produced an action. Business rules are identical for
// all transports, so this is attribution only.
type TransportKind string

// Declared transports, mirroring the AuditEvent.transport enum.
const (
	TransportWeb       TransportKind = "web"
	TransportREST      TransportKind = "rest"
	TransportCLI       TransportKind = "cli"
	TransportMCP       TransportKind = "mcp"
	TransportAgent     TransportKind = "agent"
	TransportScheduler TransportKind = "scheduler"
	TransportInternal  TransportKind = "internal"
)

// AuditIntegrity is the hash-chain linkage maintained by #33.
type AuditIntegrity struct {
	PrevHash     string
	Hash         string
	CheckpointID *string
}

// Validate rejects an audit event that cannot be trusted as evidence: it must be deduplicable,
// attributable, timestamped and already linked into the hash chain.
func (e AuditEvent) Validate() error {
	if e.ID == "" {
		return errors.New("audit event id is required")
	}
	if e.Sequence < 1 {
		return errors.New("audit sequence must be positive")
	}
	if e.Action == "" {
		return errors.New("audit action is required")
	}
	if e.OccurredAt.IsZero() || e.RecordedAt.IsZero() {
		return errors.New("audit event requires occurred_at and recorded_at")
	}
	if e.Actor.Principal.ID == "" {
		return errors.New("audit actor is required")
	}
	if e.Actor.PrincipalKind == contract.PrincipalKindAgent && (e.Actor.OwningUserID == nil || *e.Actor.OwningUserID == "") {
		return errors.New("agent audit events must record the owning user")
	}
	if e.Integrity.Hash == "" {
		return errors.New("audit event must carry a chain hash")
	}
	return nil
}
