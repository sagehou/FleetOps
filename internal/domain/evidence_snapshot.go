package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Evidence snapshot, core evidence and source provenance (Issue #44).
//
// This file owns the model. Packaging, redaction passes, ZIP writing and delivery belong to
// #45–#49; they consume these types instead of inventing a second snapshot vocabulary.
//
// Four rules shape everything here:
//
//  1. A snapshot is write-once. NewEvidenceSnapshot is the only constructor and it freezes the
//     collection instant, the coverage scope and the cutoff together, so later evidence can never
//     join an existing snapshot. Re-collecting is a new Snapshot ID, never a mutation.
//  2. Every record points at the original row through a stable identity plus a content digest.
//     Copying a value without its source would make the snapshot unfalsifiable, so a record
//     without a source subject, source id and collector is rejected.
//  3. Provenance is not truth. A source class says where a value came from, never whether it is
//     correct, and two disagreeing sources are both retained with an explicit conflict record.
//  4. The snapshot carries its own content digest and references the #33 audit chain by
//     checkpoint identity. It never re-hashes or copies the chain, because a copy would claim
//     chain integrity from a module that does not own it.

// EvidenceSnapshotID is one frozen evidence collection.
//
// It is generated once, frozen with the snapshot and never reused: re-collecting the same scope
// produces a new ID rather than a second version of the same snapshot.
type EvidenceSnapshotID = string

// EvidenceItemID is one immutable item inside a snapshot.
type EvidenceItemID = string

// evidenceInstantLayout is the fixed-width UTC form the content digest hashes.
//
// It is local to this file on purpose: the layout is part of the digest definition, so it must not
// silently follow a formatting change made for display somewhere else.
const evidenceInstantLayout = "2006-01-02T15:04:05.000000000Z"

// EvidenceSourceKind classifies who produced a piece of evidence.
//
// The five values are the project baseline's source classes. They describe origin, not
// authenticity: "Agent reported" and "Control Plane generated" are equally untrusted as facts
// until a reader checks them against the referenced original.
type EvidenceSourceKind string

// Declared source classes.
const (
	// EvidenceSourceControlPlane is a record the Control Plane itself produced, such as a task
	// row or an approval decision.
	EvidenceSourceControlPlane EvidenceSourceKind = "control_plane_generated"
	// EvidenceSourceAgentCollected is a value the Agent actually read from the host, such as a
	// journal excerpt or an observed unit state.
	EvidenceSourceAgentCollected EvidenceSourceKind = "agent_collected"
	// EvidenceSourceAgentReported is a value the Agent asserted without host read-back, such as a
	// summary it computed.
	EvidenceSourceAgentReported EvidenceSourceKind = "agent_reported"
	// EvidenceSourceUserUploaded is an attachment or note supplied by a human.
	EvidenceSourceUserUploaded EvidenceSourceKind = "user_uploaded"
	// EvidenceSourceFleetOpsProcessed is a derived copy produced by FleetOps processing, such as a
	// redacted view of an original. Its processing chain records what produced it.
	EvidenceSourceFleetOpsProcessed EvidenceSourceKind = "fleetops_processed"
)

// EvidenceSourceKindValues lists every legal source class once.
var EvidenceSourceKindValues = []EvidenceSourceKind{
	EvidenceSourceControlPlane,
	EvidenceSourceAgentCollected,
	EvidenceSourceAgentReported,
	EvidenceSourceUserUploaded,
	EvidenceSourceFleetOpsProcessed,
}

// IsKnownEvidenceSourceKind reports whether the value is a declared source class.
func IsKnownEvidenceSourceKind(kind EvidenceSourceKind) bool {
	for _, candidate := range EvidenceSourceKindValues {
		if candidate == kind {
			return true
		}
	}
	return false
}

// RequiresAgent reports whether a source class can only be produced by an Agent identity.
//
// The distinction matters at validation time: an Agent-collected or Agent-reported record without
// an Agent identity has lost the one field that would let an operator ask the Agent about it.
func RequiresAgent(kind EvidenceSourceKind) bool {
	return kind == EvidenceSourceAgentCollected || kind == EvidenceSourceAgentReported
}

// EvidenceKind is one core evidence category the snapshot can carry.
type EvidenceKind string

// Declared evidence kinds.
//
// The first five are the core kinds the #44 acceptance criteria name. They must be present and
// integrity-checked or the snapshot cannot be frozen; #46 blocks packaging on that rule.
const (
	// EvidenceKindNodeStatus is the observed lifecycle and clock state of one node.
	EvidenceKindNodeStatus EvidenceKind = "node_status"
	// EvidenceKindConfigFingerprint is one resource's configuration fingerprint together with its
	// redacted diff, referenced by the drift record that produced it.
	EvidenceKindConfigFingerprint EvidenceKind = "config_fingerprint"
	// EvidenceKindTaskRecord is the durable task row: identity, lifecycle, steps and result.
	EvidenceKindTaskRecord EvidenceKind = "task_record"
	// EvidenceKindApprovalRecord is one approval decision bound to a plan fingerprint.
	EvidenceKindApprovalRecord EvidenceKind = "approval_record"
	// EvidenceKindAuditChainPosition is the interval or checkpoint of the #33 audit chain that
	// covers the task. It references the chain; it never duplicates an event or a hash.
	EvidenceKindAuditChainPosition EvidenceKind = "audit_chain_position"
	// EvidenceKindLogFragment is a bounded, redacted log excerpt reference.
	EvidenceKindLogFragment EvidenceKind = "log_fragment"
	// EvidenceKindCommandOutput is a captured command's stdout/stderr reference.
	EvidenceKindCommandOutput EvidenceKind = "command_output"
	// EvidenceKindResourceSnapshot is a related resource's observed state.
	EvidenceKindResourceSnapshot EvidenceKind = "resource_snapshot"
	// EvidenceKindUserAttachment is a human-supplied attachment.
	EvidenceKindUserAttachment EvidenceKind = "user_attachment"
)

// EvidenceKindValues lists every legal evidence kind once.
var EvidenceKindValues = []EvidenceKind{
	EvidenceKindNodeStatus,
	EvidenceKindConfigFingerprint,
	EvidenceKindTaskRecord,
	EvidenceKindApprovalRecord,
	EvidenceKindAuditChainPosition,
	EvidenceKindLogFragment,
	EvidenceKindCommandOutput,
	EvidenceKindResourceSnapshot,
	EvidenceKindUserAttachment,
}

// IsKnownEvidenceKind reports whether the value is a declared evidence kind.
func IsKnownEvidenceKind(kind EvidenceKind) bool {
	for _, candidate := range EvidenceKindValues {
		if candidate == kind {
			return true
		}
	}
	return false
}

// IsCoreEvidenceKind reports whether the kind can never be recorded as an absent gap.
//
// Core kinds are the ones Issue #44 requires before a package may be produced: the task, its
// approval and the audit interval it sits in — plus the node state of a node-scoped collection.
// Whether a core kind is *required* for one particular snapshot also depends on what that task
// actually had; RequiredEvidenceKinds resolves that per snapshot.
func IsCoreEvidenceKind(kind EvidenceKind) bool {
	switch kind {
	case EvidenceKindNodeStatus, EvidenceKindTaskRecord, EvidenceKindApprovalRecord,
		EvidenceKindAuditChainPosition:
		return true
	case EvidenceKindConfigFingerprint, EvidenceKindLogFragment, EvidenceKindCommandOutput,
		EvidenceKindResourceSnapshot, EvidenceKindUserAttachment:
		return false
	default:
		// An undeclared kind is not core; validation rejects it before this point.
		return false
	}
}

// RequiredEvidenceKinds returns the core kinds one snapshot must actually contain.
//
// The list is derived from what the task had, not assumed:
//
//   - the task record and the audit interval are always required;
//   - an approval record is required when the task was plan-bound, because an approval is what
//     authorized that plan and its absence would be unrecoverable;
//   - a node status is required when the collection covers at least one node.
//
// Configuration fingerprints, logs, command output, resource snapshots and attachments are
// auxiliary: Issue #44 permits them to be partial, provided the absence is declared with a source,
// a reason and a time. A freshly enrolled node legitimately has no fingerprint yet, and making one
// mandatory would block evidence for a task that is fully documented otherwise.
func RequiredEvidenceKinds(snapshot EvidenceSnapshot) []EvidenceKind {
	required := []EvidenceKind{EvidenceKindTaskRecord, EvidenceKindAuditChainPosition}
	if snapshot.PlanID != nil {
		required = append(required, EvidenceKindApprovalRecord)
	}
	for _, scope := range snapshot.Scope {
		if scope.Type == contract.ScopeTypeNode {
			required = append(required, EvidenceKindNodeStatus)
			break
		}
	}
	return required
}

// ItemNodeID returns the node identity one item is about, or "" when it names none.
//
// The identity comes from the subject when the item is about a node, and otherwise from the
// kind-specific reference, which names the node whose record the item points at. A task, plan,
// approval or audit-interval item is about the work rather than a host and has no node identity.
func ItemNodeID(item EvidenceItem) NodeID {
	if item.Subject.NodeID != nil && *item.Subject.NodeID != "" {
		return *item.Subject.NodeID
	}
	switch {
	case item.NodeStatus != nil:
		return item.NodeStatus.NodeID
	case item.ConfigDrift != nil:
		return item.ConfigDrift.NodeID
	case item.LogFragment != nil:
		return item.LogFragment.NodeID
	case item.Observation != nil:
		return item.Observation.NodeID
	default:
		return ""
	}
}

// NodeIdentities returns every node identity the snapshot references.
//
// The set is the union of the frozen scope and the nodes the items and declared gaps are about.
// The write path requires the second to be a subset of the first, so in a valid snapshot this is
// exactly the scope's node set. It is computed as a union anyway because the read path must not
// depend on that invariant holding: an authorization decision that trusted a stored scope while the
// rows behind it named other nodes would hand out evidence outside the caller's reach.
//
// The result is sorted and de-duplicated so it is stable for comparison and for storage.
func (s EvidenceSnapshot) NodeIdentities() []NodeID {
	seen := make(map[NodeID]struct{}, len(s.Scope)+len(s.Items))
	for _, scope := range s.Scope {
		if scope.Type == contract.ScopeTypeNode && scope.ID != "" {
			seen[scope.ID] = struct{}{}
		}
	}
	for _, item := range s.Items {
		if nodeID := ItemNodeID(item); nodeID != "" {
			seen[nodeID] = struct{}{}
		}
	}
	for _, missing := range s.Missing {
		if missing.Subject.NodeID != nil && *missing.Subject.NodeID != "" {
			seen[*missing.Subject.NodeID] = struct{}{}
		}
	}
	nodes := make([]NodeID, 0, len(seen))
	for nodeID := range seen {
		nodes = append(nodes, nodeID)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i] < nodes[j] })
	return nodes
}

// ValidateScope reports whether every referenced node is inside the frozen scope.
//
// This is the write-path half of the authorization rule. A snapshot is readable only when the
// reader's scope covers everything it contains, so a snapshot that contains a node outside its own
// declared scope would be permanently unreadable-but-readable: the scope would authorize one set of
// nodes while the rows disclosed another, and because a snapshot is write-once the widening could
// never be undone. Refusing at construction is the only place the mistake is still cheap.
func (s EvidenceSnapshot) ValidateScope() error {
	allowed := make(map[NodeID]struct{}, len(s.Scope))
	for _, scope := range s.Scope {
		if scope.Type == contract.ScopeTypeNode && scope.ID != "" {
			allowed[scope.ID] = struct{}{}
		}
	}
	for _, item := range s.Items {
		nodeID := ItemNodeID(item)
		if nodeID == "" {
			continue
		}
		if _, covered := allowed[nodeID]; !covered {
			return fmt.Errorf("%w: evidence item %q names node %q outside the frozen scope",
				ErrEvidenceInvalid, item.ID, nodeID)
		}
	}
	for _, missing := range s.Missing {
		if missing.Subject.NodeID == nil || *missing.Subject.NodeID == "" {
			continue
		}
		if _, covered := allowed[*missing.Subject.NodeID]; !covered {
			return fmt.Errorf("%w: declared gap %q names node %q outside the frozen scope",
				ErrEvidenceInvalid, missing.Kind, *missing.Subject.NodeID)
		}
	}
	return nil
}

// EvidenceGapReason is the stable machine reason a piece of evidence is absent.
//
// It mirrors the contract's `ExportMissingEvidence.reason` enum so a missing-evidence record can
// be carried into a manifest unchanged. It is never a localized sentence.
type EvidenceGapReason string

// Declared gap reasons.
const (
	EvidenceGapNotCollected     EvidenceGapReason = "not_collected"
	EvidenceGapRetentionElapsed EvidenceGapReason = "retention_elapsed"
	EvidenceGapCollectionFailed EvidenceGapReason = "collection_failed"
	EvidenceGapExcludedByPolicy EvidenceGapReason = "excluded_by_policy"
	EvidenceGapPermissionDenied EvidenceGapReason = "permission_denied"
	EvidenceGapQuarantined      EvidenceGapReason = "quarantined"
	EvidenceGapUnsupportedType  EvidenceGapReason = "unsupported_type"
)

// EvidenceGapReasonValues lists every legal gap reason once.
var EvidenceGapReasonValues = []EvidenceGapReason{
	EvidenceGapNotCollected,
	EvidenceGapRetentionElapsed,
	EvidenceGapCollectionFailed,
	EvidenceGapExcludedByPolicy,
	EvidenceGapPermissionDenied,
	EvidenceGapQuarantined,
	EvidenceGapUnsupportedType,
}

// IsKnownEvidenceGapReason reports whether the value is a declared gap reason.
func IsKnownEvidenceGapReason(reason EvidenceGapReason) bool {
	for _, candidate := range EvidenceGapReasonValues {
		if candidate == reason {
			return true
		}
	}
	return false
}

// EvidenceSubject identifies the original record a piece of evidence is about.
//
// Every field except SourceKind is a stable identity from the owning module: a node id, a resource
// id, a task id or an approval id. The subject is deliberately a set of typed pointers rather than
// a free-form string so a reader cannot mistake a display name for an identity.
type EvidenceSubject struct {
	NodeID     *NodeID
	ResourceID *ResourceID
	TaskID     *TaskID
	PlanID     *PlanID
	ApprovalID *ApprovalID
}

// Validate requires at least one stable identity and rejects an empty one.
func (s EvidenceSubject) Validate() error {
	empty := true
	for _, candidate := range []*string{s.NodeID, s.ResourceID, s.TaskID, s.PlanID, s.ApprovalID} {
		if candidate == nil {
			continue
		}
		empty = false
		if strings.TrimSpace(*candidate) == "" {
			return errors.New("evidence subject identity must not be empty")
		}
	}
	if empty {
		return errors.New("evidence subject requires at least one stable identity")
	}
	return nil
}

// EvidenceSourceTime is the source-local time and timezone preserved next to the UTC instant.
//
// It is provenance only: it never overrides CollectedAt or any stored instant, and an unusable
// clock never becomes trusted time.
type EvidenceSourceTime struct {
	Local         string
	Timezone      string
	OffsetSeconds int
}

// Validate bounds the preserved rendering so a source cannot store free-form host data here.
func (s EvidenceSourceTime) Validate() error {
	if len(s.Local) > 64 {
		return errors.New("source time local rendering exceeds 64 characters")
	}
	if len(s.Timezone) > 64 {
		return errors.New("source time timezone exceeds 64 characters")
	}
	if s.OffsetSeconds < -86400 || s.OffsetSeconds > 86400 {
		return errors.New("source time offset is outside +/-86400 seconds")
	}
	return nil
}

// EvidenceProcessingStep is one entry in a derived record's processing chain.
//
// The chain answers "what was done to the original to produce this copy": redaction, decoding or
// normalization. It carries rule identifiers and counts only, never a removed value, so the chain
// cannot become the leak it was meant to prevent.
type EvidenceProcessingStep struct {
	Action  string
	Profile RedactionProfile
	Rules   []RedactionRule
	// FieldCount is how many fields this step removed or rewrote.
	FieldCount int
	At         Timestamp
}

// Validate rejects a step a reader could not interpret.
func (s EvidenceProcessingStep) Validate() error {
	if strings.TrimSpace(s.Action) == "" {
		return errors.New("processing step action is required")
	}
	if len(s.Action) > 64 {
		return errors.New("processing step action exceeds 64 characters")
	}
	if s.FieldCount < 0 {
		return errors.New("processing step field count must not be negative")
	}
	if s.At.IsZero() {
		return errors.New("processing step instant is required")
	}
	if s.Profile != "" && !isKnownRedactionProfile(s.Profile) {
		return fmt.Errorf("undeclared redaction profile %q", s.Profile)
	}
	return nil
}

func isKnownRedactionProfile(profile RedactionProfile) bool {
	for _, candidate := range contract.RedactionProfileValues {
		if candidate == profile {
			return true
		}
	}
	return false
}

// AuditChainPosition references an interval of the #33 audit chain.
//
// It is a reference, not a copy: the snapshot records which checkpoint and which sequence interval
// covered the task, and a reader re-reads those events through the audit service. Re-hashing the
// chain here would claim an integrity guarantee this module does not own.
type AuditChainPosition struct {
	// FirstSequence and LastSequence bound the interval that covers the task. They are inclusive.
	FirstSequence int64
	LastSequence  int64
	// CheckpointID is the signed checkpoint that commits to the interval's head, when one exists.
	// An interval that ends after the newest checkpoint still records the newest checkpoint it
	// covers, so a reader can tell which statement covered which part of the interval.
	CheckpointID string
	// EventCount is the number of audit events in the interval at collection time. A reader that
	// re-reads the interval through the audit service can compare it with what is still retained.
	EventCount int
}

// Validate checks the interval is coherent.
func (p AuditChainPosition) Validate() error {
	if p.FirstSequence < 1 {
		return errors.New("audit interval first sequence must be at least 1")
	}
	if p.LastSequence < p.FirstSequence {
		return errors.New("audit interval last sequence must not precede the first")
	}
	if p.EventCount != int(p.LastSequence-p.FirstSequence+1) {
		return fmt.Errorf("audit interval event count %d does not match sequences %d..%d",
			p.EventCount, p.FirstSequence, p.LastSequence)
	}
	if p.CheckpointID != "" && len(p.CheckpointID) > 128 {
		return errors.New("audit checkpoint id exceeds 128 characters")
	}
	return nil
}

// Covers reports whether the interval contains a sequence.
func (p AuditChainPosition) Covers(sequence int64) bool {
	return sequence >= p.FirstSequence && sequence <= p.LastSequence
}

// LogFragmentReference points at a bounded log read instead of copying its lines.
//
// Log content is unbounded, untrusted text. The snapshot references the (node, source, window)
// that was read and the redacted digest of what was returned, so a reader can re-run the same
// bounded query rather than trusting a frozen transcript.
type LogFragmentReference struct {
	NodeID    NodeID
	Source    string
	Target    string
	From      Timestamp
	To        Timestamp
	LineCount int
	// Digest is the redacted content digest, never the content.
	Digest string
}

// Validate checks the fragment window is bounded and coherent.
func (f LogFragmentReference) Validate() error {
	if f.NodeID == "" {
		return errors.New("log fragment node id is required")
	}
	if strings.TrimSpace(f.Source) == "" {
		return errors.New("log fragment source is required")
	}
	if f.From.IsZero() || f.To.IsZero() {
		return errors.New("log fragment window is required")
	}
	if f.To.Before(f.From) {
		return errors.New("log fragment window ends before it starts")
	}
	if f.LineCount < 0 {
		return errors.New("log fragment line count must not be negative")
	}
	if f.Digest != "" && !isHexDigest(f.Digest) {
		return errors.New("log fragment digest must be a lowercase hex SHA-256")
	}
	return nil
}

// ConfigFingerprintReference points at the #22 drift record that holds a fingerprint and its
// redacted diff. The payload is not duplicated: the snapshot keeps the identity and digest.
type ConfigFingerprintReference struct {
	NodeID             NodeID
	ResourceKind       string
	ResourceKey        string
	FingerprintVersion string
	DiffDigest         string
	FieldCount         int
}

// Validate checks the reference names a real #22 record.
func (f ConfigFingerprintReference) Validate() error {
	if f.NodeID == "" {
		return errors.New("config fingerprint node id is required")
	}
	if !isKnownDriftKind(f.ResourceKind) {
		return fmt.Errorf("undeclared drift resource kind %q", f.ResourceKind)
	}
	if strings.TrimSpace(f.ResourceKey) == "" {
		return errors.New("config fingerprint resource key is required")
	}
	if strings.TrimSpace(f.FingerprintVersion) == "" {
		return errors.New("config fingerprint version is required")
	}
	if f.DiffDigest == "" {
		return errors.New("config fingerprint diff digest is required")
	}
	if f.FieldCount < 0 {
		return errors.New("config fingerprint field count must not be negative")
	}
	return nil
}

// Drift resource kinds, mirrored from migration 0019's CHECK constraint. The values are stable
// machine identifiers owned by #22; this list only lets the reference validate without importing
// the drift package into the domain.
const (
	driftKindDockerContainer = "docker_container"
	driftKindComposeService  = "compose_service"
	driftKindSystemdUnit     = "systemd_unit"
	driftKindAgentConfig     = "agent_config"
	driftKindFile            = "file"
)

func isKnownDriftKind(kind string) bool {
	switch kind {
	case driftKindDockerContainer, driftKindComposeService, driftKindSystemdUnit,
		driftKindAgentConfig, driftKindFile:
		return true
	default:
		return false
	}
}

// TaskEvidenceReference points at one durable task row.
type TaskEvidenceReference struct {
	TaskID   TaskID
	TaskType string
	Status   TaskStatus
	// Attempt is the execution attempt the frozen task row belongs to. An unknown outcome is an
	// attempt-scoped fact, so reconciliation (#43) can refuse a snapshot that documented a
	// different attempt than the one being resolved.
	Attempt         int
	PlanID          *PlanID
	PlanFingerprint string
	CreatedAt       Timestamp
	FinishedAt      *Timestamp
}

// Validate checks the task reference carries a stable identity and a declared status.
func (r TaskEvidenceReference) Validate() error {
	if r.TaskID == "" {
		return errors.New("task evidence requires a task id")
	}
	if strings.TrimSpace(r.TaskType) == "" {
		return errors.New("task evidence requires a task type")
	}
	if !contract.TaskLifecycleIsKnown(r.Status) {
		return fmt.Errorf("undeclared task status %q", r.Status)
	}
	if r.CreatedAt.IsZero() {
		return errors.New("task evidence requires a creation instant")
	}
	if r.Attempt < 0 {
		return errors.New("task evidence attempt must not be negative")
	}
	return nil
}

// ApprovalEvidenceReference points at one approval decision.
type ApprovalEvidenceReference struct {
	ApprovalID      ApprovalID
	PlanID          PlanID
	PlanFingerprint string
	Status          ApprovalStatus
	DecidedAt       *Timestamp
}

// Validate checks the approval reference carries a stable identity and a declared status.
func (r ApprovalEvidenceReference) Validate() error {
	if r.ApprovalID == "" {
		return errors.New("approval evidence requires an approval id")
	}
	if r.PlanID == "" {
		return errors.New("approval evidence requires a plan id")
	}
	if !contract.ApprovalLifecycleIsKnown(r.Status) {
		return fmt.Errorf("undeclared approval status %q", r.Status)
	}
	return nil
}

// NodeStatusEvidenceReference points at one node's observed lifecycle and clock state.
type NodeStatusEvidenceReference struct {
	NodeID          NodeID
	Status          NodeStatus
	LastHeartbeatAt *Timestamp
	ClockSync       ClockSyncState
}

// Validate checks the node reference carries a stable identity and a declared status.
func (r NodeStatusEvidenceReference) Validate() error {
	if r.NodeID == "" {
		return errors.New("node status evidence requires a node id")
	}
	if !contract.NodeLifecycleIsKnown(r.Status) {
		return fmt.Errorf("undeclared node status %q", r.Status)
	}
	return nil
}

func validObservationEvidenceCode(value string) bool {
	if value == "" || len(value) > 64 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for index := 1; index < len(value); index++ {
		ch := value[index]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9':
		case ch == '_' || ch == '.' || ch == '-':
		default:
			return false
		}
	}
	return true
}

// ObservationEvidenceReference is the frozen reference to one completed Agent read-only
// observation. It uses the existing resource_snapshot kind so evidence schema storage does not
// need a new kind while preserving the observed source time and structured fields.
type ObservationEvidenceReference struct {
	ObservationID string
	NodeID        NodeID
	Attempt       int
	Validator     string
	Status        string
	ObservedAt    Timestamp
	CompletedAt   Timestamp
	ErrorCode     string
	Findings      []ObservationFinding
}

// Validate checks the observation reference is bounded and matches a registered validator.
func (r ObservationEvidenceReference) Validate() error {
	if strings.TrimSpace(r.ObservationID) == "" || len(r.ObservationID) > 128 {
		return errors.New("observation evidence requires a bounded observation id")
	}
	if r.NodeID == "" || r.Attempt < 1 {
		return errors.New("observation evidence requires a node and attempt")
	}
	if !KnownObservationValidator(r.Validator) {
		return fmt.Errorf("undeclared observation validator %q", r.Validator)
	}
	if r.CompletedAt.IsZero() {
		return errors.New("observation evidence requires a completion instant")
	}
	if len(r.ErrorCode) > 64 {
		return errors.New("observation evidence error code is too long")
	}
	if r.ErrorCode != "" && !validObservationEvidenceCode(r.ErrorCode) {
		return errors.New("observation evidence error code has an invalid format")
	}
	switch r.Status {
	case ObservationResultObserved, ObservationResultUnavailable, ObservationResultFailed:
	default:
		return fmt.Errorf("undeclared observation result status %q", r.Status)
	}
	if r.ObservedAt.IsZero() {
		return errors.New("observation evidence requires an observed instant")
	}
	if len(r.Findings) > MaxObservationFindings {
		return errors.New("observation evidence carries too many findings")
	}
	if r.Status == ObservationResultObserved && len(r.Findings) == 0 {
		return errors.New("observed evidence requires findings")
	}
	if r.Status != ObservationResultObserved && len(r.Findings) != 0 {
		return errors.New("unavailable or failed observation evidence must not carry findings")
	}
	for _, finding := range r.Findings {
		if finding.TargetResourceID == "" || finding.Kind == "" || finding.ObservedAt.IsZero() {
			return errors.New("observation finding requires target, kind and observed instant")
		}
		if finding.ObservedAt.After(r.ObservedAt) {
			return errors.New("observation finding cannot be observed after the result instant")
		}
		if len(finding.State) > MaxObservationStateFields {
			return errors.New("observation finding carries too many state fields")
		}
		for key, value := range finding.State {
			if key == "" || len(key) > 64 || len(value) > 256 {
				return errors.New("observation finding state field is out of bounds")
			}
		}
	}
	return nil
}

// EvidenceItem is one frozen piece of evidence.
//
// Exactly one kind-specific reference is set, chosen by Kind. The item always carries provenance
// (SourceKind, SourceID, Collector, CollectedAt) so a reader can go back to the original row; a
// record without a source id is rejected rather than stored as unattributable evidence.
type EvidenceItem struct {
	ID      EvidenceItemID
	Kind    EvidenceKind
	Subject EvidenceSubject
	Source  EvidenceSourceKind
	// SourceID is the stable identity of the original record in its own module: the task id, the
	// audit event id, the drift row key, the log request id. It is never a display name.
	SourceID string
	// Collector names the component that collected the item, for example "control_plane" or an
	// Agent identity. It is deliberately a string: a collector may be an Agent, a worker or the
	// Control Plane itself.
	Collector   string
	CollectedAt Timestamp
	// SourceTime is the source-local rendering, preserved as provenance only.
	SourceTime *EvidenceSourceTime
	// ClockSync is the node clock trust state at collection time. It never changes CollectedAt.
	ClockSync *ClockSyncState
	// ContentDigest is the digest of the original content, used to detect a change between
	// collection and export. It is not a copy of the content.
	ContentDigest string
	// ProcessingChain records every derived step, empty for an unprocessed original.
	ProcessingChain []EvidenceProcessingStep
	// Sensitivity drives the export redaction profile; it is not an access decision.
	Sensitivity Sensitivity
	// Partial marks an item that was collected but is known to be incomplete, for example a
	// bounded log read that hit its line ceiling. It is allowed only with a GapReason.
	Partial   bool
	GapReason EvidenceGapReason
	// GapDetail is safe English operator text. It never contains a secret or untrusted content.
	GapDetail string

	NodeStatus  *NodeStatusEvidenceReference
	ConfigDrift *ConfigFingerprintReference
	Task        *TaskEvidenceReference
	Approval    *ApprovalEvidenceReference
	AuditChain  *AuditChainPosition
	LogFragment *LogFragmentReference
	Observation *ObservationEvidenceReference
}

// Validate checks one item before it can join a snapshot.
//
// It is strict by design: an item that cannot be traced back to its original row, or whose kind
// does not match the reference it carries, is refused instead of being stored as evidence.
func (i EvidenceItem) Validate() error {
	if i.ID == "" {
		return errors.New("evidence item id is required")
	}
	if !IsKnownEvidenceKind(i.Kind) {
		return fmt.Errorf("undeclared evidence kind %q", i.Kind)
	}
	if err := i.Subject.Validate(); err != nil {
		return err
	}
	if !IsKnownEvidenceSourceKind(i.Source) {
		return fmt.Errorf("undeclared evidence source %q", i.Source)
	}
	if strings.TrimSpace(i.SourceID) == "" {
		return errors.New("evidence item requires a source id")
	}
	if len(i.SourceID) > 256 {
		return errors.New("evidence source id exceeds 256 characters")
	}
	if strings.TrimSpace(i.Collector) == "" {
		return errors.New("evidence item requires a collector")
	}
	if len(i.Collector) > 256 {
		return errors.New("evidence collector exceeds 256 characters")
	}
	if i.CollectedAt.IsZero() {
		return errors.New("evidence item requires a collection instant")
	}
	if i.SourceTime != nil {
		if err := i.SourceTime.Validate(); err != nil {
			return err
		}
	}
	if i.ContentDigest != "" && !isHexDigest(i.ContentDigest) {
		return errors.New("evidence content digest must be a lowercase hex SHA-256")
	}
	if i.Sensitivity != "" && !isKnownSensitivity(i.Sensitivity) {
		return fmt.Errorf("undeclared sensitivity %q", i.Sensitivity)
	}
	for _, step := range i.ProcessingChain {
		if err := step.Validate(); err != nil {
			return err
		}
	}
	if i.Partial && !IsKnownEvidenceGapReason(i.GapReason) {
		return errors.New("a partial evidence item requires a declared gap reason")
	}
	if !i.Partial && i.GapReason != "" {
		return errors.New("a gap reason is only valid on a partial evidence item")
	}
	if len(i.GapDetail) > 512 {
		return errors.New("evidence gap detail exceeds 512 characters")
	}
	if err := i.validateKindReference(); err != nil {
		return err
	}
	// A derived copy must explain how it was produced.
	if i.Source == EvidenceSourceFleetOpsProcessed && len(i.ProcessingChain) == 0 {
		return errors.New("a processed evidence item requires a processing chain")
	}
	return nil
}

// validateKindReference requires exactly the reference the kind names.
func (i EvidenceItem) validateKindReference() error {
	// A kind carries its own reference and no other. Keeping this explicit is what stops a
	// config item from being accepted with a task reference merely because one field was set.
	if (i.NodeStatus != nil) != (i.Kind == EvidenceKindNodeStatus) {
		return fmt.Errorf("evidence kind %q must carry exactly its own node status reference", i.Kind)
	}
	if (i.ConfigDrift != nil) != (i.Kind == EvidenceKindConfigFingerprint) {
		return fmt.Errorf("evidence kind %q must carry exactly its own config fingerprint reference", i.Kind)
	}
	if (i.Task != nil) != (i.Kind == EvidenceKindTaskRecord) {
		return fmt.Errorf("evidence kind %q must carry exactly its own task reference", i.Kind)
	}
	if (i.Approval != nil) != (i.Kind == EvidenceKindApprovalRecord) {
		return fmt.Errorf("evidence kind %q must carry exactly its own approval reference", i.Kind)
	}
	if (i.AuditChain != nil) != (i.Kind == EvidenceKindAuditChainPosition) {
		return fmt.Errorf("evidence kind %q must carry exactly its own audit chain reference", i.Kind)
	}
	if (i.LogFragment != nil) != (i.Kind == EvidenceKindLogFragment) {
		return fmt.Errorf("evidence kind %q must carry exactly its own log fragment reference", i.Kind)
	}
	if i.Observation != nil && i.Kind != EvidenceKindResourceSnapshot {
		return fmt.Errorf("evidence kind %q cannot carry an observation reference", i.Kind)
	}

	switch {
	case i.NodeStatus != nil:
		return i.NodeStatus.Validate()
	case i.ConfigDrift != nil:
		return i.ConfigDrift.Validate()
	case i.Task != nil:
		return i.Task.Validate()
	case i.Approval != nil:
		return i.Approval.Validate()
	case i.AuditChain != nil:
		return i.AuditChain.Validate()
	case i.LogFragment != nil:
		return i.LogFragment.Validate()
	case i.Observation != nil:
		return i.Observation.Validate()
	default:
		return nil
	}
}

func isKnownSensitivity(sensitivity Sensitivity) bool {
	for _, candidate := range contract.SensitivityValues {
		if candidate == sensitivity {
			return true
		}
	}
	return false
}

// isHexDigest reports whether the value is exactly a lowercase hex SHA-256.
func isHexDigest(value string) bool {
	return sha256HexPattern.MatchString(value)
}

// EvidenceSnapshotDefect is one reason a snapshot cannot be frozen.
type EvidenceSnapshotDefect struct {
	Kind   EvidenceKind
	Reason string
}

// EvidenceMissingEvidence records a declared absence of optional evidence.
//
// A missing optional item is allowed only with a source, a reason and a time, so a reader can tell
// "not applicable" from "lost". A missing core kind is never a gap: it blocks the snapshot.
type EvidenceMissingEvidence struct {
	Kind       EvidenceKind
	Subject    EvidenceSubject
	Source     string
	Reason     EvidenceGapReason
	RecordedAt Timestamp
	Detail     string
}

// Validate checks the gap is explainable.
func (m EvidenceMissingEvidence) Validate() error {
	if !IsKnownEvidenceKind(m.Kind) {
		return fmt.Errorf("undeclared missing evidence kind %q", m.Kind)
	}
	if IsCoreEvidenceKind(m.Kind) {
		return fmt.Errorf("core evidence kind %q cannot be recorded as missing", m.Kind)
	}
	if strings.TrimSpace(m.Source) == "" {
		return errors.New("missing evidence requires a source")
	}
	if len(m.Source) > 128 {
		return errors.New("missing evidence source exceeds 128 characters")
	}
	if !IsKnownEvidenceGapReason(m.Reason) {
		return fmt.Errorf("undeclared missing evidence reason %q", m.Reason)
	}
	if m.RecordedAt.IsZero() {
		return errors.New("missing evidence requires a recorded instant")
	}
	if len(m.Detail) > 512 {
		return errors.New("missing evidence detail exceeds 512 characters")
	}
	return nil
}

// EvidenceConflict records that two sources asserted different values for the same subject and
// kind. Both items stay in the snapshot; the conflict names both sides and is never resolved by
// silently keeping one of them.
type EvidenceConflict struct {
	Kind       EvidenceKind
	Subject    EvidenceSubject
	ItemIDs    []EvidenceItemID
	DetectedAt Timestamp
}

// Validate checks the conflict names at least two distinct items.
func (c EvidenceConflict) Validate() error {
	if !IsKnownEvidenceKind(c.Kind) {
		return fmt.Errorf("undeclared conflict evidence kind %q", c.Kind)
	}
	if len(c.ItemIDs) < 2 {
		return errors.New("an evidence conflict requires at least two items")
	}
	seen := make(map[EvidenceItemID]struct{}, len(c.ItemIDs))
	for _, id := range c.ItemIDs {
		if id == "" {
			return errors.New("an evidence conflict requires non-empty item ids")
		}
		if _, duplicate := seen[id]; duplicate {
			return fmt.Errorf("evidence conflict repeats item %q", id)
		}
		seen[id] = struct{}{}
	}
	if c.DetectedAt.IsZero() {
		return errors.New("an evidence conflict requires a detection instant")
	}
	return nil
}

// EvidenceSnapshot is one frozen evidence collection.
//
// The struct is immutable by construction: NewEvidenceSnapshot returns a value whose content
// digest is already computed, and there is no method that adds, removes or rewrites an item. A
// change to the frozen scope or cutoff is a new snapshot with a new ID.
type EvidenceSnapshot struct {
	ID     EvidenceSnapshotID
	TaskID TaskID
	PlanID *PlanID
	// PlanFingerprint is the plan digest the approval was bound to, when the task had a plan.
	PlanFingerprint string
	// Scope and CutoffAt freeze what the snapshot covers. Evidence after CutoffAt can never join.
	Scope    []ResourceScope
	CutoffAt Timestamp
	// CollectedAt is the Control Plane instant the snapshot was frozen. It is not a source time.
	CollectedAt Timestamp
	CreatedBy   Principal
	// CreatedByAgentID is set when an Agent requested the collection.
	CreatedByAgentID *AgentIdentityID
	Items            []EvidenceItem
	Missing          []EvidenceMissingEvidence
	Conflicts        []EvidenceConflict
	// ContentDigest covers the frozen content. VerifyEvidenceSnapshot recomputes it.
	ContentDigest string
	// AuditChain references the #33 interval that covers the task. It is required.
	AuditChain AuditChainPosition
}

// EvidenceSnapshotRequest is the input NewEvidenceSnapshot validates and freezes.
type EvidenceSnapshotRequest struct {
	ID               EvidenceSnapshotID
	TaskID           TaskID
	PlanID           *PlanID
	PlanFingerprint  string
	Scope            []ResourceScope
	CutoffAt         Timestamp
	CreatedBy        Principal
	CreatedByAgentID *AgentIdentityID
	Items            []EvidenceItem
	Missing          []EvidenceMissingEvidence
	AuditChain       AuditChainPosition
}

// NewEvidenceSnapshot validates a request and freezes it.
//
// The instant is the Control Plane's collection instant. Every item collected after CutoffAt is
// refused: the cutoff is what makes "later data never joins this snapshot" a rule instead of a
// hope. The returned snapshot has its content digest already computed and cannot be modified.
func NewEvidenceSnapshot(request EvidenceSnapshotRequest, now Timestamp) (*EvidenceSnapshot, error) {
	if request.ID == "" {
		return nil, errors.New("evidence snapshot id is required")
	}
	if request.TaskID == "" {
		return nil, errors.New("evidence snapshot requires a task id")
	}
	if now.IsZero() {
		return nil, errZeroTimestamp
	}
	if request.CutoffAt.IsZero() {
		return nil, errors.New("evidence snapshot requires a cutoff instant")
	}
	if request.CutoffAt.After(now) {
		return nil, errors.New("evidence snapshot cutoff must not be in the future")
	}
	if len(request.Scope) == 0 {
		return nil, errors.New("evidence snapshot requires a non-empty scope")
	}
	for _, scope := range request.Scope {
		if !isKnownScopeType(scope.Type) {
			return nil, fmt.Errorf("undeclared evidence scope type %q", scope.Type)
		}
	}
	if !isKnownPrincipalKind(request.CreatedBy.Kind) || request.CreatedBy.ID == "" {
		return nil, errors.New("evidence snapshot requires a valid creator principal")
	}
	if err := request.AuditChain.Validate(); err != nil {
		return nil, fmt.Errorf("evidence snapshot audit chain position: %w", err)
	}

	snapshot := &EvidenceSnapshot{
		ID:               request.ID,
		TaskID:           request.TaskID,
		PlanID:           request.PlanID,
		PlanFingerprint:  request.PlanFingerprint,
		Scope:            append([]ResourceScope(nil), request.Scope...),
		CutoffAt:         request.CutoffAt.UTC(),
		CollectedAt:      now.UTC(),
		CreatedBy:        request.CreatedBy,
		CreatedByAgentID: request.CreatedByAgentID,
		AuditChain:       request.AuditChain,
	}
	snapshot.Items = append([]EvidenceItem(nil), request.Items...)
	snapshot.Missing = append([]EvidenceMissingEvidence(nil), request.Missing...)
	sort.Slice(snapshot.Items, func(i, j int) bool { return snapshot.Items[i].ID < snapshot.Items[j].ID })

	seen := make(map[EvidenceItemID]struct{}, len(snapshot.Items))
	for index, item := range snapshot.Items {
		if err := item.Validate(); err != nil {
			return nil, fmt.Errorf("evidence item %q: %w", item.ID, err)
		}
		// An item that names no sensitivity is `internal`. Normalizing here rather than in storage
		// keeps the frozen digest equal to the digest a reader recomputes from the stored rows.
		if snapshot.Items[index].Sensitivity == "" {
			snapshot.Items[index].Sensitivity = contract.SensitivityInternal
		}
		if _, duplicate := seen[item.ID]; duplicate {
			return nil, fmt.Errorf("evidence item id %q is repeated in the snapshot", item.ID)
		}
		seen[item.ID] = struct{}{}
		if item.CollectedAt.After(snapshot.CutoffAt) {
			return nil, fmt.Errorf("evidence item %q was collected after the frozen cutoff %s",
				item.ID, snapshot.CutoffAt.Format(evidenceInstantLayout))
		}
	}
	// Two declared gaps must not describe the same absence: a reader that saw "no fingerprint" twice
	// for one node could not tell a duplicated record from two nodes.
	declaredGaps := make(map[string]struct{}, len(snapshot.Missing))
	for _, missing := range snapshot.Missing {
		if err := missing.Validate(); err != nil {
			return nil, err
		}
		key := string(missing.Kind) + "\x00" + missing.Source + "\x00" + subjectKey(missing.Subject)
		if _, duplicate := declaredGaps[key]; duplicate {
			return nil, fmt.Errorf("evidence gap %q/%q is declared twice for the same subject",
				missing.Kind, missing.Source)
		}
		declaredGaps[key] = struct{}{}
	}
	if err := snapshot.ValidateScope(); err != nil {
		return nil, err
	}
	if err := snapshot.ValidateCore(); err != nil {
		return nil, err
	}
	snapshot.Conflicts = DetectEvidenceConflicts(snapshot.Items, now)
	snapshot.ContentDigest = EvidenceSnapshotDigest(*snapshot)
	if err := snapshot.Verify(); err != nil {
		return nil, err
	}
	return snapshot, nil
}

// ValidateCore reports whether the core evidence this task required is present.
//
// A snapshot is only frozen with a complete core, so an incomplete collection cannot be described
// as valid evidence. #46 relies on this rule to block packaging rather than emit a partial package.
// A partial item never satisfies a requirement: "incomplete" is not the same as "absent with a
// reason", and a package that presented one as the other would be lying about its coverage.
func (s EvidenceSnapshot) ValidateCore() error {
	present := make(map[EvidenceKind]struct{}, len(s.Items))
	for _, item := range s.Items {
		if item.Partial {
			continue
		}
		present[item.Kind] = struct{}{}
	}
	for _, kind := range RequiredEvidenceKinds(s) {
		if _, complete := present[kind]; !complete {
			return fmt.Errorf("%w: core evidence kind %q is missing or partial", ErrEvidenceInvalid, kind)
		}
	}
	return nil
}

// Verify recomputes the content digest and compares it with the frozen value.
//
// A mismatch means the stored snapshot was altered after it was frozen, which is exactly what the
// digest exists to detect.
func (s EvidenceSnapshot) Verify() error {
	expected := EvidenceSnapshotDigest(s)
	if s.ContentDigest == "" {
		return fmt.Errorf("%w: evidence snapshot has no content digest", ErrEvidenceInvalid)
	}
	if expected != s.ContentDigest {
		return fmt.Errorf("%w: content digest %s does not match the frozen content %s",
			ErrEvidenceIntegrity, s.ContentDigest, expected)
	}
	return nil
}

// EvidenceSnapshotDigest is the canonical content digest of a frozen snapshot.
//
// The digest covers the frozen identity, scope, cutoff, every item's provenance and kind-specific
// reference, the declared gaps and the audit position. It excludes CollectedAt on purpose: two
// collections of the same evidence describe the same content even when they ran at different
// instants, and #46 can therefore compare a manifest with a snapshot without a false mismatch.
// The collection instant is still part of the stored record; it is simply not content.
func EvidenceSnapshotDigest(snapshot EvidenceSnapshot) string {
	var builder strings.Builder
	writeEvidenceSnapshot(&builder, snapshot)
	return hexDigest([]byte(builder.String()))
}

// writeEvidenceSnapshot writes the canonical encoding.
func writeEvidenceSnapshot(b *strings.Builder, snapshot EvidenceSnapshot) {
	b.WriteString(`{"schema":"evidence-snapshot-v1","id":`)
	writeJSONString(b, snapshot.ID)
	b.WriteString(`,"task_id":`)
	writeJSONString(b, snapshot.TaskID)
	b.WriteString(`,"plan_id":`)
	writeOptionalString(b, snapshot.PlanID)
	b.WriteString(`,"plan_fingerprint":`)
	writeJSONString(b, snapshot.PlanFingerprint)
	b.WriteString(`,"cutoff_at":`)
	writeJSONString(b, formatCanonicalInstant(snapshot.CutoffAt))
	b.WriteString(`,"scope":[`)
	for i, scope := range canonicalEvidenceScopes(snapshot.Scope) {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"type":`)
		writeJSONString(b, string(scope.Type))
		b.WriteString(`,"id":`)
		writeJSONString(b, scope.ID)
		b.WriteString("}")
	}
	b.WriteString(`],"created_by":{"kind":`)
	writeJSONString(b, string(snapshot.CreatedBy.Kind))
	b.WriteString(`,"id":`)
	writeJSONString(b, snapshot.CreatedBy.ID)
	b.WriteString(`},"created_by_agent_id":`)
	writeOptionalString(b, snapshot.CreatedByAgentID)
	b.WriteString(`,"audit_chain":{`)
	b.WriteString(`"first_sequence":`)
	b.WriteString(strconv.FormatInt(snapshot.AuditChain.FirstSequence, 10))
	b.WriteString(`,"last_sequence":`)
	b.WriteString(strconv.FormatInt(snapshot.AuditChain.LastSequence, 10))
	b.WriteString(`,"checkpoint_id":`)
	writeJSONString(b, snapshot.AuditChain.CheckpointID)
	b.WriteString(`,"event_count":`)
	b.WriteString(strconv.Itoa(snapshot.AuditChain.EventCount))
	b.WriteString(`},"items":[`)
	for i, item := range canonicalItems(snapshot.Items) {
		if i > 0 {
			b.WriteString(",")
		}
		writeEvidenceItem(b, item)
	}
	b.WriteString(`],"missing":[`)
	for i, missing := range canonicalMissing(snapshot.Missing) {
		if i > 0 {
			b.WriteString(",")
		}
		writeMissingEvidence(b, missing)
	}
	b.WriteString(`],"conflicts":[`)
	for i, conflict := range canonicalConflicts(snapshot.Conflicts) {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"kind":`)
		writeJSONString(b, string(conflict.Kind))
		b.WriteString(`,"subject":`)
		writeEvidenceSubject(b, conflict.Subject)
		b.WriteString(`,"item_ids":[`)
		for j, id := range conflict.ItemIDs {
			if j > 0 {
				b.WriteString(",")
			}
			writeJSONString(b, id)
		}
		b.WriteString(`]}`)
	}
	b.WriteString("]}")
}

// writeEvidenceItem writes one item's canonical form.
func writeEvidenceItem(b *strings.Builder, item EvidenceItem) {
	b.WriteString(`{"id":`)
	writeJSONString(b, item.ID)
	b.WriteString(`,"kind":`)
	writeJSONString(b, string(item.Kind))
	b.WriteString(`,"subject":`)
	writeEvidenceSubject(b, item.Subject)
	b.WriteString(`,"source":`)
	writeJSONString(b, string(item.Source))
	b.WriteString(`,"source_id":`)
	writeJSONString(b, item.SourceID)
	b.WriteString(`,"collector":`)
	writeJSONString(b, item.Collector)
	b.WriteString(`,"collected_at":`)
	writeJSONString(b, formatCanonicalInstant(item.CollectedAt))
	b.WriteString(`,"source_time":`)
	if item.SourceTime == nil {
		b.WriteString("null")
	} else {
		b.WriteString(`{"local":`)
		writeJSONString(b, item.SourceTime.Local)
		b.WriteString(`,"timezone":`)
		writeJSONString(b, item.SourceTime.Timezone)
		b.WriteString(`,"offset_seconds":`)
		b.WriteString(strconv.Itoa(item.SourceTime.OffsetSeconds))
		b.WriteString(`}`)
	}
	b.WriteString(`,"clock_sync":`)
	if item.ClockSync == nil {
		b.WriteString("null")
	} else {
		b.WriteString(`{"synchronized":`)
		writeJSONBool(b, item.ClockSync.Synchronized)
		b.WriteString(`,"offset_seconds":`)
		b.WriteString(strconv.FormatFloat(item.ClockSync.OffsetSeconds, 'g', -1, 64))
		b.WriteString(`,"confidence":`)
		writeJSONString(b, item.ClockSync.Confidence)
		b.WriteString(`}`)
	}
	b.WriteString(`,"content_digest":`)
	writeJSONString(b, item.ContentDigest)
	b.WriteString(`,"processing_chain":[`)
	for i, step := range item.ProcessingChain {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"action":`)
		writeJSONString(b, step.Action)
		b.WriteString(`,"profile":`)
		writeJSONString(b, string(step.Profile))
		b.WriteString(`,"rules":[`)
		for j, rule := range step.Rules {
			if j > 0 {
				b.WriteString(",")
			}
			writeJSONString(b, string(rule))
		}
		b.WriteString(`],"field_count":`)
		b.WriteString(strconv.Itoa(step.FieldCount))
		b.WriteString(`,"at":`)
		writeJSONString(b, formatCanonicalInstant(step.At))
		b.WriteString("}")
	}
	b.WriteString(`],"sensitivity":`)
	writeJSONString(b, string(item.Sensitivity))
	b.WriteString(`,"partial":`)
	writeJSONBool(b, item.Partial)
	b.WriteString(`,"gap_reason":`)
	writeJSONString(b, string(item.GapReason))
	b.WriteString(`,"gap_detail":`)
	writeJSONString(b, item.GapDetail)
	b.WriteString(`,"reference":`)
	writeItemReference(b, item)
	b.WriteString("}")
}

// writeItemReference writes the kind-specific reference.
func writeItemReference(b *strings.Builder, item EvidenceItem) {
	switch {
	case item.NodeStatus != nil:
		b.WriteString(`{"node_id":`)
		writeJSONString(b, item.NodeStatus.NodeID)
		b.WriteString(`,"status":`)
		writeJSONString(b, string(item.NodeStatus.Status))
		b.WriteString(`,"last_heartbeat_at":`)
		writeOptionalInstant(b, item.NodeStatus.LastHeartbeatAt)
		b.WriteString(`,"clock_sync":{"synchronized":`)
		writeJSONBool(b, item.NodeStatus.ClockSync.Synchronized)
		b.WriteString(`,"offset_seconds":`)
		b.WriteString(strconv.FormatFloat(item.NodeStatus.ClockSync.OffsetSeconds, 'g', -1, 64))
		b.WriteString(`,"confidence":`)
		writeJSONString(b, item.NodeStatus.ClockSync.Confidence)
		b.WriteString("}}")
	case item.ConfigDrift != nil:
		b.WriteString(`{"node_id":`)
		writeJSONString(b, item.ConfigDrift.NodeID)
		b.WriteString(`,"resource_kind":`)
		writeJSONString(b, item.ConfigDrift.ResourceKind)
		b.WriteString(`,"resource_key":`)
		writeJSONString(b, item.ConfigDrift.ResourceKey)
		b.WriteString(`,"fingerprint_version":`)
		writeJSONString(b, item.ConfigDrift.FingerprintVersion)
		b.WriteString(`,"diff_digest":`)
		writeJSONString(b, item.ConfigDrift.DiffDigest)
		b.WriteString(`,"field_count":`)
		b.WriteString(strconv.Itoa(item.ConfigDrift.FieldCount))
		b.WriteString("}")
	case item.Task != nil:
		b.WriteString(`{"task_id":`)
		writeJSONString(b, item.Task.TaskID)
		b.WriteString(`,"task_type":`)
		writeJSONString(b, item.Task.TaskType)
		b.WriteString(`,"status":`)
		writeJSONString(b, string(item.Task.Status))
		b.WriteString(`,"attempt":`)
		b.WriteString(strconv.Itoa(item.Task.Attempt))
		b.WriteString(`,"plan_id":`)
		writeOptionalString(b, item.Task.PlanID)
		b.WriteString(`,"plan_fingerprint":`)
		writeJSONString(b, item.Task.PlanFingerprint)
		b.WriteString(`,"created_at":`)
		writeJSONString(b, formatCanonicalInstant(item.Task.CreatedAt))
		b.WriteString(`,"finished_at":`)
		writeOptionalInstant(b, item.Task.FinishedAt)
		b.WriteString("}")
	case item.Approval != nil:
		b.WriteString(`{"approval_id":`)
		writeJSONString(b, item.Approval.ApprovalID)
		b.WriteString(`,"plan_id":`)
		writeJSONString(b, item.Approval.PlanID)
		b.WriteString(`,"plan_fingerprint":`)
		writeJSONString(b, item.Approval.PlanFingerprint)
		b.WriteString(`,"status":`)
		writeJSONString(b, string(item.Approval.Status))
		b.WriteString(`,"decided_at":`)
		writeOptionalInstant(b, item.Approval.DecidedAt)
		b.WriteString("}")
	case item.AuditChain != nil:
		b.WriteString(`{"first_sequence":`)
		b.WriteString(strconv.FormatInt(item.AuditChain.FirstSequence, 10))
		b.WriteString(`,"last_sequence":`)
		b.WriteString(strconv.FormatInt(item.AuditChain.LastSequence, 10))
		b.WriteString(`,"checkpoint_id":`)
		writeJSONString(b, item.AuditChain.CheckpointID)
		b.WriteString(`,"event_count":`)
		b.WriteString(strconv.Itoa(item.AuditChain.EventCount))
		b.WriteString("}")
	case item.LogFragment != nil:
		b.WriteString(`{"node_id":`)
		writeJSONString(b, item.LogFragment.NodeID)
		b.WriteString(`,"source":`)
		writeJSONString(b, item.LogFragment.Source)
		b.WriteString(`,"target":`)
		writeJSONString(b, item.LogFragment.Target)
		b.WriteString(`,"from":`)
		writeJSONString(b, formatCanonicalInstant(item.LogFragment.From))
		b.WriteString(`,"to":`)
		writeJSONString(b, formatCanonicalInstant(item.LogFragment.To))
		b.WriteString(`,"line_count":`)
		b.WriteString(strconv.Itoa(item.LogFragment.LineCount))
		b.WriteString(`,"digest":`)
		writeJSONString(b, item.LogFragment.Digest)
		b.WriteString("}")
	case item.Observation != nil:
		writeObservationReference(b, item.Observation)
	default:
		// The bounded kinds without a dedicated reference still encode their identity through
		// SourceID, so an empty object here is deterministic and complete.
		b.WriteString("{}")
	}
}

func writeObservationReference(b *strings.Builder, observation *ObservationEvidenceReference) {
	b.WriteString(`{"observation_id":`)
	writeJSONString(b, observation.ObservationID)
	b.WriteString(`,"node_id":`)
	writeJSONString(b, observation.NodeID)
	b.WriteString(`,"attempt":`)
	b.WriteString(strconv.Itoa(observation.Attempt))
	b.WriteString(`,"validator":`)
	writeJSONString(b, observation.Validator)
	b.WriteString(`,"status":`)
	writeJSONString(b, observation.Status)
	b.WriteString(`,"observed_at":`)
	writeJSONString(b, formatCanonicalInstant(observation.ObservedAt))
	b.WriteString(`,"completed_at":`)
	writeJSONString(b, formatCanonicalInstant(observation.CompletedAt))
	b.WriteString(`,"error_code":`)
	writeJSONString(b, observation.ErrorCode)
	b.WriteString(`,"findings":[`)
	findings := append([]ObservationFinding(nil), observation.Findings...)
	sort.Slice(findings, func(left, right int) bool {
		return findings[left].TargetResourceID < findings[right].TargetResourceID
	})
	for index, finding := range findings {
		if index > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"target_resource_id":`)
		writeJSONString(b, finding.TargetResourceID)
		b.WriteString(`,"kind":`)
		writeJSONString(b, finding.Kind)
		b.WriteString(`,"found":`)
		writeJSONBool(b, finding.Found)
		b.WriteString(`,"observed_at":`)
		writeJSONString(b, formatCanonicalInstant(finding.ObservedAt))
		b.WriteString(`,"state":{`)
		keys := make([]string, 0, len(finding.State))
		for key := range finding.State {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for keyIndex, key := range keys {
			if keyIndex > 0 {
				b.WriteString(",")
			}
			writeJSONString(b, key)
			b.WriteString(":")
			writeJSONString(b, finding.State[key])
		}
		b.WriteString("}}")
	}
	b.WriteString("]}")
}

// writeEvidenceSubject writes the subject's identities in a fixed order.
func writeEvidenceSubject(b *strings.Builder, subject EvidenceSubject) {
	b.WriteString(`{"node_id":`)
	writeOptionalString(b, subject.NodeID)
	b.WriteString(`,"resource_id":`)
	writeOptionalString(b, subject.ResourceID)
	b.WriteString(`,"task_id":`)
	writeOptionalString(b, subject.TaskID)
	b.WriteString(`,"plan_id":`)
	writeOptionalString(b, subject.PlanID)
	b.WriteString(`,"approval_id":`)
	writeOptionalString(b, subject.ApprovalID)
	b.WriteString("}")
}

// writeMissingEvidence writes one declared gap.
func writeMissingEvidence(b *strings.Builder, missing EvidenceMissingEvidence) {
	b.WriteString(`{"kind":`)
	writeJSONString(b, string(missing.Kind))
	b.WriteString(`,"subject":`)
	writeEvidenceSubject(b, missing.Subject)
	b.WriteString(`,"source":`)
	writeJSONString(b, missing.Source)
	b.WriteString(`,"reason":`)
	writeJSONString(b, string(missing.Reason))
	b.WriteString(`,"recorded_at":`)
	writeJSONString(b, formatCanonicalInstant(missing.RecordedAt))
	b.WriteString(`,"detail":`)
	writeJSONString(b, missing.Detail)
	b.WriteString("}")
}

// writeOptionalString writes a quoted value or null.
func writeOptionalString[T ~string](b *strings.Builder, value *T) {
	if value == nil {
		b.WriteString("null")
		return
	}
	writeJSONString(b, string(*value))
}

// writeOptionalInstant writes a canonical instant or null.
func writeOptionalInstant(b *strings.Builder, instant *Timestamp) {
	if instant == nil || instant.IsZero() {
		b.WriteString("null")
		return
	}
	writeJSONString(b, formatCanonicalInstant(*instant))
}

// formatCanonicalInstant renders an instant in the audit chain's fixed-width form.
//
// A single fixed layout is what makes the digest reproducible across processes and time zones.
func formatCanonicalInstant(instant Timestamp) string {
	return instant.UTC().Format(evidenceInstantLayout)
}

// canonicalScopes sorts scopes so the digest does not depend on request order.
func canonicalEvidenceScopes(scopes []ResourceScope) []ResourceScope {
	out := append([]ResourceScope(nil), scopes...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// canonicalItems sorts items by identity so the digest does not depend on insertion order.
func canonicalItems(items []EvidenceItem) []EvidenceItem {
	out := append([]EvidenceItem(nil), items...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// canonicalMissing sorts gaps so the digest does not depend on the order they were declared in.
//
// The kind alone is not enough: one snapshot may declare the same kind of gap for several subjects,
// which is exactly why the storage primary key is an explicit position. Ordering by kind, subject,
// source and instant makes two equal gap sets produce one encoding whatever order they arrived in.
func canonicalMissing(missing []EvidenceMissingEvidence) []EvidenceMissingEvidence {
	out := append([]EvidenceMissingEvidence(nil), missing...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if left, right := subjectKey(out[i].Subject), subjectKey(out[j].Subject); left != right {
			return left < right
		}
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return formatCanonicalInstant(out[i].RecordedAt) < formatCanonicalInstant(out[j].RecordedAt)
	})
	return out
}

// canonicalConflicts sorts conflicts by kind and first item.
func canonicalConflicts(conflicts []EvidenceConflict) []EvidenceConflict {
	out := append([]EvidenceConflict(nil), conflicts...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if len(out[i].ItemIDs) == 0 || len(out[j].ItemIDs) == 0 {
			return len(out[i].ItemIDs) < len(out[j].ItemIDs)
		}
		return out[i].ItemIDs[0] < out[j].ItemIDs[0]
	})
	return out
}

// DetectEvidenceConflicts finds items that assert different content for the same subject and kind.
//
// Both sides are kept. A conflict is a property of the collected evidence, not an error: two
// Agents can legitimately report different unit states, and silently keeping the newest would make
// the snapshot a claim rather than a record. Items from the same source asserting the same content
// digest are agreement, not conflict.
func DetectEvidenceConflicts(items []EvidenceItem, now Timestamp) []EvidenceConflict {
	if now.IsZero() || len(items) < 2 {
		return nil
	}
	groups := make(map[string][]EvidenceItem, len(items))
	for _, item := range items {
		key := subjectKindKey(item)
		groups[key] = append(groups[key], item)
	}
	conflicts := make([]EvidenceConflict, 0)
	for _, group := range groups {
		if len(group) < 2 {
			continue
		}
		// Agreement means every item carries the same content digest. Two items may share a source
		// id (the same record observed twice) or differ in source while agreeing on content (two
		// Agents reporting the same state); only a different content digest for the same claim is a
		// disagreement worth recording.
		digests := make(map[string]struct{}, len(group))
		for _, item := range group {
			digests[item.ContentDigest] = struct{}{}
		}
		if len(digests) < 2 {
			continue
		}
		ids := make([]EvidenceItemID, 0, len(group))
		for _, item := range group {
			ids = append(ids, item.ID)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		conflicts = append(conflicts, EvidenceConflict{
			Kind:       group[0].Kind,
			Subject:    group[0].Subject,
			ItemIDs:    ids,
			DetectedAt: now.UTC(),
		})
	}
	sort.Slice(conflicts, func(i, j int) bool {
		if conflicts[i].Kind != conflicts[j].Kind {
			return conflicts[i].Kind < conflicts[j].Kind
		}
		return conflicts[i].ItemIDs[0] < conflicts[j].ItemIDs[0]
	})
	return conflicts
}

// subjectKindKey groups items that make a claim about the same thing.
//
// The subject alone is too coarse to decide that two items are about the same object: a node's
// subject is only the node id, yet two different configuration records on that node are two
// different things and must not be reported as disagreeing. The kind-specific reference therefore
// refines the key whenever it identifies something narrower than the subject.
func subjectKindKey(item EvidenceItem) string {
	return string(item.Kind) + "\x00" + subjectKey(item.Subject) + "\x00" + referenceKey(item)
}

// referenceKey renders the narrowest identity the kind-specific reference provides.
//
// An empty result means the subject is the whole identity. The values come from the owning module's
// stable identities (a drift resource kind and key, an audit interval, a log source), never from
// display text, so a renamed object does not start a second claim.
func referenceKey(item EvidenceItem) string {
	switch {
	case item.ConfigDrift != nil:
		return item.ConfigDrift.ResourceKind + "/" + item.ConfigDrift.ResourceKey
	case item.AuditChain != nil:
		return "seq:" + formatCanonicalInstant(item.CollectedAt)
	case item.LogFragment != nil:
		return item.LogFragment.Source + "/" + item.LogFragment.Target
	case item.Observation != nil:
		return "observation/" + item.Observation.ObservationID
	default:
		return ""
	}
}

// subjectKey renders the subject's identities as a comparable key.
func subjectKey(subject EvidenceSubject) string {
	parts := make([]string, 0, 5)
	for _, candidate := range []struct {
		name  string
		value *string
	}{
		{"node", subject.NodeID},
		{"resource", subject.ResourceID},
		{"task", subject.TaskID},
		{"plan", subject.PlanID},
		{"approval", subject.ApprovalID},
	} {
		if candidate.value == nil {
			continue
		}
		parts = append(parts, candidate.name+"="+*candidate.value)
	}
	return strings.Join(parts, ",")
}

// hexDigest renders the SHA-256 of payload as lowercase hex.
//
// It is deliberately separate from sha256Digest, which prefixes `sha256:` for fingerprint
// display. Every evidence digest is a bare lowercase hex value because the stored columns and the
// contract's `^[a-f0-9]{64}$` pattern require exactly that shape.
func hexDigest(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// Evidence errors. An adapter maps them onto stable API codes without inspecting a message.
var (
	// ErrEvidenceInvalid reports a snapshot or item the model refused before storage.
	ErrEvidenceInvalid = errors.New("evidence request is invalid")
	// ErrEvidenceIntegrity reports a frozen snapshot whose content no longer matches its digest.
	ErrEvidenceIntegrity = errors.New("evidence integrity check failed")
)

// Evidence snapshot audit actions. Dotted lowercase identifiers like every other action; the
// values are stable machine identifiers and are never localized.
const (
	// AuditActionEvidenceSnapshotCreated records that a snapshot was frozen.
	AuditActionEvidenceSnapshotCreated = "evidence.snapshot_created"
	// AuditActionEvidenceSnapshotRead records an authorized read of one snapshot.
	AuditActionEvidenceSnapshotRead = "evidence.snapshot_read"
	// AuditActionEvidenceSnapshotVerified records a successful integrity re-check.
	AuditActionEvidenceSnapshotVerified = "evidence.snapshot_verified"
	// AuditActionEvidenceSnapshotRejected records a snapshot the model refused to freeze.
	AuditActionEvidenceSnapshotRejected = "evidence.snapshot_rejected"
	// AuditActionEvidenceConflictRecorded records that disagreeing sources were retained.
	AuditActionEvidenceConflictRecorded = "evidence.conflict_recorded"
)
