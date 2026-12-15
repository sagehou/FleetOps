package domain

import (
	"errors"
	"fmt"
	"sort"
	"strings"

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
	Aggregates     []MetricAggregate
}

// MetricAggregate is one series rollup over an upload window.
//
// Aggregation semantics are part of the wire contract: a gauge carries min/max/avg/last, a
// counter carries delta and rate, and a state metric carries the last state and the number of
// transitions. The Agent computes the rollup locally; the Control Plane stores it as evidence
// rather than re-deriving it from raw samples that normal mode does not send.
type MetricAggregate struct {
	SeriesKey string
	Kind      MetricKind
	Unit      MetricUnit
	// Labels are the low-cardinality dimensions of the rollup. An aggregate's identity is
	// (series key, labels, window); nil and an empty map mean the same unlabelled series.
	Labels        map[string]string
	WindowStart   Timestamp
	WindowEnd     Timestamp
	SampleCount   int
	Min           *float64
	Max           *float64
	Avg           *float64
	Last          *float64
	Delta         *float64
	RatePerSecond *float64
	StateValue    string
	Transitions   int64
}

// MaxMetricAggregates is the contract's MetricBatch.aggregates maximum.
const MaxMetricAggregates = 2000

// Metric label bounds shared by raw samples and aggregate rollups. They are contract values:
// high-cardinality or over-long dimensions are rejected rather than stored or aggregated.
const (
	// MaxMetricLabels bounds one label map.
	MaxMetricLabels = 32
	// MaxMetricLabelLength bounds one label key or value.
	MaxMetricLabelLength = 128
)

// ValidateMetricLabels enforces the contract's label bounds. Empty and nil maps are valid and
// mean the series has no dimensions.
func ValidateMetricLabels(labels map[string]string) error {
	if len(labels) > MaxMetricLabels {
		return fmt.Errorf("%d labels, limit is %d", len(labels), MaxMetricLabels)
	}
	for key, value := range labels {
		if key == "" || strings.ContainsRune(key, '\x00') || strings.ContainsRune(value, '\x00') {
			return fmt.Errorf("label %q is empty or contains an unsupported control byte", key)
		}
		if len(key) > MaxMetricLabelLength || len(value) > MaxMetricLabelLength {
			return fmt.Errorf("label %q or its value exceeds %d characters", key, MaxMetricLabelLength)
		}
	}
	return nil
}

// MetricDimensionKey returns the canonical identity of one series dimension. The encoding is
// length-prefixed and sorted, so two different label sets cannot collide and map iteration order
// never changes the key. A series without labels returns its series key unchanged.
func MetricDimensionKey(seriesKey string, labels map[string]string) string {
	if len(labels) == 0 {
		return seriesKey
	}
	names := make([]string, 0, len(labels))
	for name := range labels {
		names = append(names, name)
	}
	sort.Strings(names)
	var builder strings.Builder
	builder.WriteString(seriesKey)
	for _, name := range names {
		value := labels[name]
		fmt.Fprintf(&builder, "\x00%d:%s=%d:%s", len(name), name, len(value), value)
	}
	return builder.String()
}

// Validate checks the kind-specific aggregate shape.
func (a MetricAggregate) Validate() error {
	if a.SeriesKey == "" {
		return errors.New("aggregate series key is required")
	}
	if err := ValidateMetricLabels(a.Labels); err != nil {
		return fmt.Errorf("aggregate %q labels: %w", a.SeriesKey, err)
	}
	if a.Kind == "" || a.Unit == "" {
		return errors.New("aggregate kind and unit are required")
	}
	if a.WindowStart.IsZero() || a.WindowEnd.IsZero() {
		return errZeroTimestamp
	}
	if a.WindowEnd.Before(a.WindowStart) {
		return fmt.Errorf("aggregate window ends before it starts")
	}
	if a.SampleCount < 1 {
		return fmt.Errorf("aggregate %q has no samples", a.SeriesKey)
	}
	switch a.Kind {
	case contract.MetricKindGauge:
		if a.Min == nil || a.Max == nil || a.Avg == nil || a.Last == nil {
			return fmt.Errorf("gauge aggregate %q requires min, max, avg and last", a.SeriesKey)
		}
	case contract.MetricKindCounter:
		if a.Delta == nil || a.RatePerSecond == nil {
			return fmt.Errorf("counter aggregate %q requires delta and rate", a.SeriesKey)
		}
	case contract.MetricKindState:
		if a.StateValue == "" {
			return fmt.Errorf("state aggregate %q requires a state value", a.SeriesKey)
		}
		if a.Transitions < 0 {
			return fmt.Errorf("state aggregate %q has a negative transition count", a.SeriesKey)
		}
	default:
		return fmt.Errorf("aggregate %q has an undeclared kind %q", a.SeriesKey, a.Kind)
	}
	return nil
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
	if len(b.Aggregates) > MaxMetricAggregates {
		return fmt.Errorf("metric batch has %d aggregates, limit is %d",
			len(b.Aggregates), MaxMetricAggregates)
	}
	seenAggregates := make(map[string]struct{}, len(b.Aggregates))
	for index, aggregate := range b.Aggregates {
		if err := aggregate.Validate(); err != nil {
			return fmt.Errorf("aggregate %d: %w", index, err)
		}
		key := MetricDimensionKey(aggregate.SeriesKey, aggregate.Labels) + "\x00" +
			aggregate.WindowStart.String() + "\x00" + aggregate.WindowEnd.String()
		if _, duplicate := seenAggregates[key]; duplicate {
			return fmt.Errorf("aggregate %d: duplicate series window %q", index, aggregate.SeriesKey)
		}
		seenAggregates[key] = struct{}{}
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

// MaxInventoryRelationships is the contract's maximum relationships in one inventory snapshot.
const MaxInventoryRelationships = 20000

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
	// Relationships are the typed directed edges the Agent observed in this snapshot. They are
	// untrusted observations: ingestion reconciles them against source precedence and never
	// lets an Agent confirm an edge or overwrite an administrator's correction.
	Relationships []RelationshipObservation
	// Collectors reports every attempted collector's availability, including the ones that
	// read nothing. Without it an unreadable host and an empty host look identical.
	Collectors []CollectorStatus
	Incomplete bool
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
	if len(r.Relationships) > MaxInventoryRelationships {
		return fmt.Errorf("inventory report has %d relationships, limit is %d",
			len(r.Relationships), MaxInventoryRelationships)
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
	// A relationship may only connect resources this snapshot observed, plus the node itself.
	// Without this an Agent could assert an edge to another node's identity, which would leak
	// that identity into its own graph.
	seen[r.NodeID] = struct{}{}
	edges := make(map[RelationshipKey]struct{}, len(r.Relationships))
	for index, relationship := range r.Relationships {
		if err := relationship.Validate(); err != nil {
			return fmt.Errorf("relationship %d: %w", index, err)
		}
		if _, found := seen[relationship.FromResourceID]; !found {
			return fmt.Errorf("relationship %d: source endpoint was not observed in this snapshot", index)
		}
		if _, found := seen[relationship.ToResourceID]; !found {
			return fmt.Errorf("relationship %d: target endpoint was not observed in this snapshot", index)
		}
		key := RelationshipKey{From: relationship.FromResourceID,
			To: relationship.ToResourceID, Type: relationship.Type}
		if _, duplicate := edges[key]; duplicate {
			return fmt.Errorf("relationship %d: duplicate edge %s -[%s]-> %s",
				index, relationship.FromResourceID, relationship.Type, relationship.ToResourceID)
		}
		edges[key] = struct{}{}
	}
	return nil
}

// InventoryAck acknowledges an applied snapshot.
type InventoryAck struct {
	BatchID    BatchID
	Accepted   bool
	Duplicate  bool
	ServerTime Timestamp
	// DiscoveryProjects is the decided discovery state per Compose project.
	//
	// It is how a human decision reaches the node: the Agent persists it and reports it on the
	// next snapshot, so a project confirmed as managed is not reported as discovered again.
	DiscoveryProjects []ProjectDiscoveryState
}

// ProjectDiscoveryState is one decided project state carried in an acknowledgement.
type ProjectDiscoveryState struct {
	Project string
	State   DiscoveryState
}

// Resource is one stable Resource Graph identity.
type Resource struct {
	ID          ResourceID
	Kind        ResourceKind
	NodeID      *NodeID
	DisplayName string
	Visibility  ResourceVisibility
	// DiscoveryState is the discovery lifecycle the Agent reported for this resource.
	//
	// It is reported data and grants nothing: the authoritative human decision lives in
	// DiscoveryDecision. Carrying it here is what lets the Control Plane read back the state
	// the Agent observed instead of recomputing one.
	DiscoveryState DiscoveryState
	Provenance     ResourceProvenance
}

// CollectorStatus is one host collector's reported availability.
//
// The state is deliberately a typed value with distinct failure modes rather than a boolean:
// "Docker is not installed", "this account cannot read the socket" and "a proxy restricted
// the call" call for different operator action, and only `available` permits the conclusion
// that an empty inventory means an empty host.
type CollectorStatus struct {
	// Collector is a stable machine name, for example "docker".
	Collector string
	// State is the reported availability.
	State string
	// ServerVersion and APIVersion are the upstream's identity, empty when not read.
	ServerVersion string
	APIVersion    string
	OSType        string
	Architecture  string
	// ObservedAt is the Agent's collection instant.
	ObservedAt Timestamp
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

// Heartbeat is one Agent liveness report.
//
// It is idempotent per (AgentID, SentAt): a duplicate delivery is accepted and has no
// additional effect, which is what lets an Agent retry without inflating its own liveness
// history or emitting a second recovery event. A heartbeat never mutates authorization or
// approval state.
type Heartbeat struct {
	AgentID        AgentIdentityID
	SentAt         Timestamp
	AgentVersion   string
	ConfigRevision int64
	ClockSync      *ClockSyncState
	AppliedTaskIDs []TaskID
}

// Heartbeat validation bounds. They mirror the contract's HeartbeatRequest limits.
const (
	// MaxAgentVersionLength is the contract's maximum for a reported Agent version.
	MaxAgentVersionLength = 64
	// MaxAppliedTaskIDs is the contract's maximum for a reconciled task list.
	MaxAppliedTaskIDs = 200
)

// Validate checks the report before any state is written.
func (h Heartbeat) Validate() error {
	if h.AgentID == "" {
		return errors.New("heartbeat agent id is required")
	}
	if h.SentAt.IsZero() {
		return errZeroTimestamp
	}
	if len(h.AgentVersion) > MaxAgentVersionLength {
		return fmt.Errorf("agent version length %d exceeds %d", len(h.AgentVersion), MaxAgentVersionLength)
	}
	if h.ConfigRevision < 0 {
		return fmt.Errorf("config revision %d must not be negative", h.ConfigRevision)
	}
	if len(h.AppliedTaskIDs) > MaxAppliedTaskIDs {
		return fmt.Errorf("heartbeat lists %d applied tasks, limit is %d", len(h.AppliedTaskIDs), MaxAppliedTaskIDs)
	}
	for index, taskID := range h.AppliedTaskIDs {
		if taskID == "" {
			return fmt.Errorf("applied task %d has an empty id", index)
		}
	}
	return nil
}

// HeartbeatAck is the durable acknowledgement and the scheduling hints the Agent obeys.
type HeartbeatAck struct {
	// Duplicate reports that the same (agent, sent_at) pair was already recorded.
	Duplicate  bool
	ServerTime Timestamp
	// ConfigRevision is the revision the Control Plane holds for this Agent. It is
	// zero when the server holds no revision yet; it is never the Agent's claimed value.
	ConfigRevision int64
	// ConfigChanged tells the Agent to fetch the current configuration.
	ConfigChanged bool
	// NextHeartbeatAfterSeconds is the cadence the Agent must use next.
	NextHeartbeatAfterSeconds Seconds
	// OutstandingTaskIDs lists tasks the Control Plane believes are still open.
	OutstandingTaskIDs []TaskID
}

// ConnectivityState is the Control Plane's internal view of Agent liveness.
//
// It is deliberately not a wire enum: the contract exposes NodeStatus for lifecycle and
// this classification only drives "when did a heartbeat go missing" bookkeeping. Keeping
// the two separate is what stops a liveness sweep from moving a node through the Node
// lifecycle, which belongs to the node service (#9/#20), not to telemetry.
type ConnectivityState string

// Connectivity states, from freshest to stalest.
const (
	ConnectivityOnline   ConnectivityState = "online"
	ConnectivityUnstable ConnectivityState = "unstable"
	ConnectivityOffline  ConnectivityState = "offline"
)

// IsKnown reports whether the value is one of the declared states.
func (s ConnectivityState) IsKnown() bool {
	switch s {
	case ConnectivityOnline, ConnectivityUnstable, ConnectivityOffline:
		return true
	default:
		return false
	}
}

// ConnectivityTransition is one applied liveness change.
type ConnectivityTransition struct {
	NodeID NodeID
	From   ConnectivityState
	To     ConnectivityState
	At     Timestamp
	// LastHeartbeatAt is the heartbeat evidence that produced this transition. The
	// repository includes it in the compare-and-set, so a heartbeat that arrives after
	// the sweep read the evidence wins instead of being classified from a stale
	// observation.
	LastHeartbeatAt *Timestamp
}

// RecordsRecovery reports whether a heartbeat from previous records the node.recovered
// event. Only an offline Agent coming back is externally meaningful: unstable is an
// intermediate warning state with no contract event type, so leaving it is not a recovery.
func RecordsRecovery(previous ConnectivityState) bool {
	return previous == ConnectivityOffline
}

// ConnectivityPolicy configures when a silent Agent becomes unstable and then offline.
//
// The defaults are the Issue #1 baseline: 15 minutes without a heartbeat is unstable and
// 30 minutes is offline. Both are configurable; the order is enforced because a policy
// where "offline" precedes "unstable" would skip a state silently.
type ConnectivityPolicy struct {
	UnstableAfter Seconds
	OfflineAfter  Seconds
}

// Default connectivity thresholds from the project baseline.
const (
	// DefaultUnstableAfter is the default silence before an Agent is unstable.
	DefaultUnstableAfter Seconds = 15 * 60
	// DefaultOfflineAfter is the default silence before an Agent is offline.
	DefaultOfflineAfter Seconds = 30 * 60
)

// DefaultConnectivityPolicy returns the documented thresholds.
func DefaultConnectivityPolicy() ConnectivityPolicy {
	return ConnectivityPolicy{
		UnstableAfter: DefaultUnstableAfter,
		OfflineAfter:  DefaultOfflineAfter,
	}
}

// Validate checks that both thresholds are positive and ordered.
func (p ConnectivityPolicy) Validate() error {
	if p.UnstableAfter <= 0 {
		return errors.New("unstable threshold must be positive")
	}
	if p.OfflineAfter <= 0 {
		return errors.New("offline threshold must be positive")
	}
	if p.OfflineAfter <= p.UnstableAfter {
		return fmt.Errorf("offline threshold %s must be longer than unstable threshold %s",
			p.OfflineAfter.Duration(), p.UnstableAfter.Duration())
	}
	return nil
}

// StateFor classifies a silence that began at lastHeartbeat and ends at now.
func (p ConnectivityPolicy) StateFor(lastHeartbeat, now Timestamp) ConnectivityState {
	silence := now.Sub(lastHeartbeat)
	switch {
	case silence >= p.OfflineAfter.Duration():
		return ConnectivityOffline
	case silence >= p.UnstableAfter.Duration():
		return ConnectivityUnstable
	default:
		return ConnectivityOnline
	}
}
