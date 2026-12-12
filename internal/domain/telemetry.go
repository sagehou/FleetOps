package domain

import (
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// This file holds telemetry ingestion and collection policy as domain types.
//
// Two rules matter here:
//
//  1. Ingestion is at-least-once, so every input carries a stable client identifier. The
//     acknowledgement is what allows the Agent to delete local data; nothing else may.
//  2. Policy revisions are immutable. Editing a policy creates a new revision, which is what
//     keeps a report's referenced revision meaningful months later.

// MetricBatch is one batched metric upload.
type MetricBatch struct {
	BatchID        BatchID
	NodeID         NodeID
	AgentID        AgentIdentityID
	Tier           UploadTier
	ConfigRevision int64
	Samples        []MetricSample
}

// Validate checks the batch envelope and every sample before any write occurs.
//
// Validation is all-or-nothing: a batch is acknowledged whole, never partially, so the Agent
// can always delete a batch on success and retry it on failure without losing samples.
func (b MetricBatch) Validate(maxSamples int) error {
	if b.BatchID == "" {
		return errors.New("metric batch id is required")
	}
	if b.NodeID == "" || b.AgentID == "" {
		return errors.New("metric batch requires node and agent identity")
	}
	if len(b.Samples) == 0 {
		return errors.New("metric batch must contain at least one sample")
	}
	if maxSamples > 0 && len(b.Samples) > maxSamples {
		return fmt.Errorf("metric batch has %d samples, limit is %d", len(b.Samples), maxSamples)
	}
	seen := make(map[string]struct{}, len(b.Samples))
	for index, sample := range b.Samples {
		if err := sample.Validate(); err != nil {
			return fmt.Errorf("sample %d: %w", index, err)
		}
		if _, duplicate := seen[sample.SampleID]; duplicate {
			return fmt.Errorf("sample %d: duplicate sample id %q in one batch", index, sample.SampleID)
		}
		seen[sample.SampleID] = struct{}{}
	}
	return nil
}

// MetricBatchAck is the durable acknowledgement that lets an Agent delete local data.
type MetricBatchAck struct {
	BatchID         BatchID
	Accepted        bool
	AcceptedSamples int
	RejectedSamples int
	ServerTime      Timestamp
}

// EventReport is one event delivery, either immediate or batched.
type EventReport struct {
	BatchID BatchID
	NodeID  NodeID
	AgentID AgentIdentityID
	Events  []Event
}

// Validate checks the report envelope and each event.
func (r EventReport) Validate() error {
	if r.BatchID == "" {
		return errors.New("event report batch id is required")
	}
	if r.NodeID == "" || r.AgentID == "" {
		return errors.New("event report requires node and agent identity")
	}
	if len(r.Events) == 0 {
		return errors.New("event report must contain at least one event")
	}
	seen := make(map[EventID]struct{}, len(r.Events))
	for index, event := range r.Events {
		if err := event.Validate(); err != nil {
			return fmt.Errorf("event %d: %w", index, err)
		}
		if _, duplicate := seen[event.ID]; duplicate {
			return fmt.Errorf("event %d: duplicate event id %q in one report", index, event.ID)
		}
		seen[event.ID] = struct{}{}
	}
	return nil
}

// EventReportAck acknowledges delivered events.
type EventReportAck struct {
	BatchID          BatchID
	AcceptedEventIDs []EventID
	Duplicates       int
	ServerTime       Timestamp
}

// InventoryReport is an Agent inventory snapshot.
type InventoryReport struct {
	BatchID     BatchID
	NodeID      NodeID
	AgentID     AgentIdentityID
	CollectedAt Timestamp
	Platform    PlatformInfo
	ClockSync   ClockSyncState
	Resources   []Resource
	Incomplete  bool
}

// Validate checks that the snapshot can be applied atomically.
func (r InventoryReport) Validate(maxResources int) error {
	if r.BatchID == "" {
		return errors.New("inventory batch id is required")
	}
	if r.NodeID == "" || r.AgentID == "" {
		return errors.New("inventory report requires node and agent identity")
	}
	if r.CollectedAt.IsZero() {
		return errZeroTimestamp
	}
	if maxResources > 0 && len(r.Resources) > maxResources {
		return fmt.Errorf("inventory report has %d resources, limit is %d", len(r.Resources), maxResources)
	}
	seen := make(map[ResourceID]struct{}, len(r.Resources))
	for index, resource := range r.Resources {
		if resource.ID == "" {
			return fmt.Errorf("resource %d: id is required", index)
		}
		if _, duplicate := seen[resource.ID]; duplicate {
			return fmt.Errorf("resource %d: duplicate resource id %q", index, resource.ID)
		}
		seen[resource.ID] = struct{}{}
	}
	return nil
}

// InventoryAck acknowledges an applied snapshot.
type InventoryAck struct {
	BatchID    BatchID
	Accepted   bool
	Duplicate  bool
	ServerTime Timestamp
}

// Resource is one stable Resource Graph identity.
type Resource struct {
	ID          ResourceID
	Kind        ResourceKind
	NodeID      *NodeID
	DisplayName string
	Visibility  ResourceVisibility
	Provenance  ResourceProvenance
}

// ResourceProvenance records where current values came from and when they were observed.
type ResourceProvenance struct {
	Source     RelationshipSource
	ObservedAt Timestamp
	Confidence float64
}

// CollectionPolicyScope is the policy precedence level.
type CollectionPolicyScope = contract.CollectionPolicyScope

// SamplingPolicy is the per-tier sampling interval in seconds.
type SamplingPolicy struct {
	NormalSeconds        Seconds
	AnomalySeconds       Seconds
	SevereAnomalySeconds Seconds
}

// UploadPolicy is the per-tier upload interval in seconds.
type UploadPolicy struct {
	NormalSeconds               Seconds
	AnomalySeconds              Seconds
	SevereAnomalyInitialSeconds Seconds
	CriticalEventsImmediate     bool
}

// AnomalyPolicy configures the rolling median + MAD baseline.
type AnomalyPolicy struct {
	Enabled                        bool
	WindowSamples                  int
	LearningPausedDuringAnomaly    bool
	MADMultiplierWarning           float64
	MADMultiplierCritical          float64
	ConsecutiveConfirmationSamples int
	RecoveryThresholdRatio         float64
}

// DefaultAnomalyPolicy returns the baseline policy documented in the project baseline:
// learning pauses during anomalies and a new severe anomaly raises density again.
func DefaultAnomalyPolicy() AnomalyPolicy {
	return AnomalyPolicy{
		Enabled:                        true,
		WindowSamples:                  1440,
		LearningPausedDuringAnomaly:    true,
		MADMultiplierWarning:           3,
		MADMultiplierCritical:          6,
		ConsecutiveConfirmationSamples: 3,
		RecoveryThresholdRatio:         0.6,
	}
}

// CollectionPolicy is one immutable revision of a scoped policy.
type CollectionPolicy struct {
	ID         string
	Name       string
	Scope      CollectionPolicyScope
	ScopeID    *string
	Revision   int64
	RevisionID string
	Categories []MetricCategory
	Sampling   SamplingPolicy
	Upload     UploadPolicy
	Anomaly    AnomalyPolicy
	CreatedAt  Timestamp
	UpdatedAt  Timestamp
	CreatedBy  Principal
}

// Validate checks that a policy revision is coherent before it becomes active.
//
// The tier ordering is enforced because a policy where "severe" samples more slowly than
// "normal" would silently reduce observability during an incident.
func (p CollectionPolicy) Validate() error {
	if p.Name == "" {
		return errors.New("policy name is required")
	}
	if !isKnownPolicyScope(p.Scope) {
		return fmt.Errorf("undeclared policy scope %q", p.Scope)
	}
	if p.Scope == contract.CollectionPolicyScopeGlobal && p.ScopeID != nil {
		return errors.New("global policy must not carry a scope id")
	}
	if p.Scope != contract.CollectionPolicyScopeGlobal && (p.ScopeID == nil || *p.ScopeID == "") {
		return fmt.Errorf("%s policy requires a scope id", p.Scope)
	}
	if len(p.Categories) == 0 {
		return errors.New("policy must enable at least one metric category")
	}
	if p.Sampling.AnomalySeconds > p.Sampling.NormalSeconds {
		return errors.New("anomaly sampling must not be slower than normal sampling")
	}
	if p.Sampling.SevereAnomalySeconds > p.Sampling.AnomalySeconds {
		return errors.New("severe anomaly sampling must not be slower than anomaly sampling")
	}
	if p.Upload.AnomalySeconds > p.Upload.NormalSeconds {
		return errors.New("anomaly upload must not be slower than normal upload")
	}
	if p.Upload.SevereAnomalyInitialSeconds > p.Upload.AnomalySeconds {
		return errors.New("severe anomaly upload must not be slower than anomaly upload")
	}
	return nil
}

func isKnownPolicyScope(scope CollectionPolicyScope) bool {
	for _, candidate := range contract.CollectionPolicyScopeValues {
		if candidate == scope {
			return true
		}
	}
	return false
}

// EffectiveCollectionPolicy is the merged policy for one node, resolved with
// node > group > global precedence.
type EffectiveCollectionPolicy struct {
	ResolvedFrom CollectionPolicyScope
	PolicyID     string
	Revision     int64
	RevisionID   string
	Categories   []MetricCategory
	Sampling     SamplingPolicy
	Upload       UploadPolicy
	Anomaly      AnomalyPolicy
	CurrentTier  SamplingTier
}

// ResolveEffectivePolicy merges policies by precedence.
//
// Precedence is applied field-by-field from the narrowest scope that defines it, so an
// operator can set one category on a single node without copying the whole group policy.
// The function is pure: the same inputs always produce the same effective policy, which is
// what lets the Control Plane and the Agent agree after a reconnect.
func ResolveEffectivePolicy(global *CollectionPolicy, group *CollectionPolicy, node *CollectionPolicy, currentTier SamplingTier) (EffectiveCollectionPolicy, error) {
	if global == nil && group == nil && node == nil {
		return EffectiveCollectionPolicy{}, errors.New("no policy is defined for this node")
	}
	if global != nil && global.Scope != contract.CollectionPolicyScopeGlobal {
		return EffectiveCollectionPolicy{}, errors.New("expected a global policy at global precedence")
	}
	if group != nil && group.Scope != contract.CollectionPolicyScopeNodeGroup {
		return EffectiveCollectionPolicy{}, errors.New("expected a node group policy at group precedence")
	}
	if node != nil && node.Scope != contract.CollectionPolicyScopeNode {
		return EffectiveCollectionPolicy{}, errors.New("expected a node policy at node precedence")
	}

	out := EffectiveCollectionPolicy{CurrentTier: currentTier}
	apply := func(policy *CollectionPolicy, scope CollectionPolicyScope) {
		if policy == nil {
			return
		}
		out.ResolvedFrom = scope
		out.PolicyID = policy.ID
		out.Revision = policy.Revision
		out.RevisionID = policy.RevisionID
		out.Categories = append([]MetricCategory(nil), policy.Categories...)
		out.Sampling = policy.Sampling
		out.Upload = policy.Upload
		out.Anomaly = policy.Anomaly
	}
	// Widest first so narrower scopes overwrite what they define.
	apply(global, contract.CollectionPolicyScopeGlobal)
	apply(group, contract.CollectionPolicyScopeNodeGroup)
	apply(node, contract.CollectionPolicyScopeNode)
	if out.Categories == nil {
		out.Categories = []MetricCategory{}
	}
	return out, nil
}
