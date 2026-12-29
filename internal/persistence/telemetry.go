package persistence

import (
	"context"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// TelemetryRepository stores the ingestion side of the telemetry tables.
//
// Issue #10 owns this repository against the schema Issue #4 created. The resource graph
// queries (#40/#41) are deliberately absent: this interface only records what an Agent
// reported, it does not interpret the graph.
//
// Every apply method is idempotent by construction, because delivery is at-least-once.
// A duplicate must return the same acknowledgement as the original instead of failing or
// double-counting: the acknowledgement is what lets the Agent delete its local copy.
type TelemetryRepository interface {
	// AgentBinding resolves the node and lifecycle state behind an Agent identity.
	// Ingestion calls it before touching any report so a valid Agent cannot write data
	// attributed to a different node.
	AgentBinding(ctx context.Context, agentID domain.AgentIdentityID) (AgentBinding, error)

	// RecordHeartbeat stores one heartbeat idempotently per (agent, sent_at).
	//
	// When the previous liveness state was offline, recovery is recorded in the same
	// transaction; it may be nil when the caller prepared no event. A heartbeat that ends
	// an unstable warning period records no recovery, because there is no contract event
	// type for that intermediate state. Returning the previous state lets the service
	// report what actually changed.
	RecordHeartbeat(ctx context.Context, heartbeat domain.Heartbeat, receivedAt domain.Timestamp, recovery *domain.Event) (HeartbeatRecord, error)

	// HeartbeatStates returns every node with liveness bookkeeping, including nodes whose
	// last heartbeat predates the first sweep.
	HeartbeatStates(ctx context.Context) ([]HeartbeatState, error)

	// ApplyConnectivityTransition applies one transition only when the stored state and
	// last-heartbeat instant still match transition.From and transition.LastHeartbeatAt, and
	// records event in the same transaction when they do. The compare-and-set is what makes
	// two overlapping sweeps produce at most one event for one real transition, and what
	// stops a sweep from classifying a node from evidence a newer heartbeat already replaced.
	// It reports whether the transition was applied.
	ApplyConnectivityTransition(ctx context.Context, transition domain.ConnectivityTransition, event *domain.Event) (bool, error)

	// ApplyMetricBatch stores a batch and its samples in one transaction. A replayed batch
	// is reported as Duplicate with the stored sample count; a sample id already stored for
	// the same Agent is ignored and counted in RejectedSamples.
	ApplyMetricBatch(ctx context.Context, batch domain.MetricBatch, receivedAt domain.Timestamp) (MetricBatchResult, error)

	// ApplyEventReport stores an event report and deduplicates events by event id. Every
	// event id in the report is acknowledged, because either this call stored it or an
	// earlier delivery did.
	ApplyEventReport(ctx context.Context, report domain.EventReport, receivedAt domain.Timestamp) (EventReportResult, error)

	// ApplyInventoryReport stores one snapshot, the resources it observed and its typed
	// relationships in one transaction. A replayed batch is a Duplicate. An older snapshot that
	// arrives after a newer one is retained as history but does not overwrite current values and
	// never ages the graph.
	//
	// A complete snapshot ages auto-discovered relationships that were not observed and
	// tombstones auto-discovered resources that disappeared. An incomplete snapshot only adds
	// evidence: a collector failure must never look like a deletion. The policy bounds the
	// repeated-miss count and the grace period.
	ApplyInventoryReport(ctx context.Context, report domain.InventoryReport,
		receivedAt domain.Timestamp, policy domain.RelationshipPolicy) (InventoryReportResult, error)

	// RecordEvent stores one system-generated event. Agent reports go through
	// ApplyEventReport; this entry point exists for events the Control Plane itself
	// produces, such as node.enrolled, which have no Agent batch.
	RecordEvent(ctx context.Context, event domain.Event, receivedAt domain.Timestamp) (bool, error)

	// ListEvents returns one cursor page of events. AllowedNodeIDs is the caller's
	// authorization set; an empty set is unrestricted only because the service produces it
	// after confirming an instance-wide scope.
	ListEvents(ctx context.Context, filter EventFilter, page Page) (EventPage, error)

	// ListMetricAggregates returns one cursor page of rollups for one node. Every returned
	// item carries its labels, and the filter includes the labels and window_end dimensions so
	// the read path keys on (node, series_key, labels, window_end) instead of guessing from
	// series_key alone. NodeID is required; a missing node is an invalid record rather than an
	// unbounded cross-node scan.
	ListMetricAggregates(ctx context.Context, filter MetricAggregateFilter, page Page) (MetricAggregatePage, error)

	// RequestBaselineReset records the opaque token an administrator released for one node.
	// Baselines live on the Agent, so the Control Plane stores the request and delivers the
	// token on the next configuration response. Replacing an older token is intentional: the
	// newest reset wins and the Agent compares the token it last applied.
	RequestBaselineReset(ctx context.Context, nodeID domain.NodeID, token string, requestedAt domain.Timestamp, requestedBy string) error

	// BaselineResetToken returns the latest reset token for one node, or "" when none exists.
	BaselineResetToken(ctx context.Context, nodeID domain.NodeID) (string, error)

	// NodeGroupID resolves a node's group for authorization scope checks. A node without a
	// group returns "" and no error.
	NodeGroupID(ctx context.Context, nodeID domain.NodeID) (domain.NodeGroupID, error)

	// DeleteMetricSamplesBefore removes raw metric samples older than cutoff. It is the
	// per-category retention entry point; metric batches and aggregates are separate classes.
	DeleteMetricSamplesBefore(ctx context.Context, cutoff domain.Timestamp) (int64, error)

	// DeleteMetricAggregatesBefore removes aggregated rollups whose window ended before cutoff.
	DeleteMetricAggregatesBefore(ctx context.Context, cutoff domain.Timestamp) (int64, error)

	// DeleteEventsBefore removes events observed before cutoff.
	DeleteEventsBefore(ctx context.Context, cutoff domain.Timestamp) (int64, error)

	// DeleteTaskResultsBefore clears the result payload of finished tasks older than cutoff.
	// The task row itself is audit evidence and is never deleted here.
	DeleteTaskResultsBefore(ctx context.Context, cutoff domain.Timestamp) (int64, error)

	// ListResources returns one cursor page of current resources.
	//
	// This is a read-back port, not the Resource Graph. Issue #40 owns graph storage,
	// provenance reconciliation and the typed relationship queries; #41 owns impact analysis.
	// Until they land, Issue #18 needs one narrow answer — "what did this node report for this
	// resource kind" — so the collected inventory is verifiable instead of write-only. The
	// method is deliberately limited to the current snapshot: no relationships, no history and
	// no cross-node traversal, so it cannot grow into a second graph API by accident.
	ListResources(ctx context.Context, filter ResourceFilter, page Page) (ResourcePage, error)

	// GetResource returns one current resource by its stable identity.
	//
	// Issue #21 needs this narrow lookup to authorize a plan target and to resolve which node an
	// operation addresses. It is the same current-snapshot row ListResources reads, not a graph
	// query, and a missing row is reported as ErrNotFound rather than as an empty resource: an
	// operation must never be planned against an object nobody observed.
	GetResource(ctx context.Context, id domain.ResourceID) (domain.Resource, error)
}

// AgentBinding is the stored link between an Agent identity and its node.
type AgentBinding struct {
	AgentID domain.AgentIdentityID
	NodeID  domain.NodeID
	Status  domain.AgentIdentityStatus
}

// HeartbeatRecord is the outcome of one heartbeat report.
type HeartbeatRecord struct {
	// Duplicate reports that this (agent, sent_at) pair was already stored.
	Duplicate bool
	// Previous and Current are the liveness states before and after the report.
	Previous domain.ConnectivityState
	Current  domain.ConnectivityState
	// Recovered reports that a recovery event was stored with this heartbeat.
	Recovered bool
}

// HeartbeatState is one node's stored liveness bookkeeping.
type HeartbeatState struct {
	NodeID domain.NodeID
	// LastHeartbeatAt is nil until the Agent's first accepted heartbeat.
	LastHeartbeatAt *domain.Timestamp
	State           domain.ConnectivityState
	// Since is when State was entered. It equals LastHeartbeatAt for an online Agent.
	Since domain.Timestamp
}

// MetricBatchResult is the durable acknowledgement of one metric batch.
type MetricBatchResult struct {
	Duplicate          bool
	AcceptedSamples    int
	RejectedSamples    int
	AcceptedAggregates int
}

// EventReportResult is the durable acknowledgement of one event report.
type EventReportResult struct {
	Duplicate        bool
	AcceptedEventIDs []domain.EventID
	Duplicates       int
}

// InventoryReportResult is the durable acknowledgement of one inventory snapshot.
type InventoryReportResult struct {
	Duplicate bool
	// Applied is false when the snapshot was older than the stored current inventory.
	Applied bool
	// Resources is how many resources the snapshot contained.
	Resources int
	// Relationships is how many effective edges the snapshot applied or refreshed.
	Relationships int
	// Conflicts is how many same-priority candidates the snapshot opened or refreshed.
	Conflicts int
	// RemovedResources is how many auto-discovered resources this complete snapshot tombstoned.
	RemovedResources int
	// RemovedRelationships is how many auto-discovered edges this complete snapshot removed.
	RemovedRelationships int
}

// EventFilter is the declared event list filter at the storage boundary.
type EventFilter struct {
	Severities []domain.Severity
	NodeID     *domain.NodeID
	From       *domain.Timestamp
	To         *domain.Timestamp
	// Unrestricted is true only for an instance-scoped caller. The remaining fields are the
	// authorization set, not a display filter, so the service never widens them after resolving
	// the caller's scopes. Group ids are resolved in SQL through the node table.
	// Scoped marks the authorization set as authoritative. An unscoped filter is the storage
	// layer's internal "no caller scope" query; the application service always sets Scoped.
	Scoped              bool
	Unrestricted        bool
	AllowedNodeIDs      []domain.NodeID
	AllowedNodeGroupIDs []domain.NodeGroupID
}

// EventPage is one page of events.
type EventPage struct {
	Items      []domain.Event
	NextCursor string
	HasMore    bool
}

// MetricAggregateFilter is the declared aggregate read filter at the storage boundary.
//
// NodeID is the required partition key. SeriesKey, Labels and WindowEnd are optional exact
// matches; a nil Labels map means any label set, while a non-nil map (including an empty one)
// matches that exact dimension set. The scope fields mirror EventFilter and are an
// authorization set rather than a display filter.
type MetricAggregateFilter struct {
	NodeID    *domain.NodeID
	SeriesKey string
	Labels    map[string]string
	WindowEnd *domain.Timestamp
	// WindowEndFrom and WindowEndTo select a closed interval instead of an exact end.
	WindowEndFrom *domain.Timestamp
	WindowEndTo   *domain.Timestamp
	// Scoped marks the authorization set as authoritative.
	Scoped              bool
	Unrestricted        bool
	AllowedNodeIDs      []domain.NodeID
	AllowedNodeGroupIDs []domain.NodeGroupID
}

// ValidWindowEnd accepts the legacy exact or unrestricted filter, or a bounded range.
func (f MetricAggregateFilter) ValidWindowEnd() bool {
	from, to := f.WindowEndFrom, f.WindowEndTo
	if from == nil && to == nil {
		return f.WindowEnd == nil || !f.WindowEnd.IsZero()
	}
	return f.WindowEnd == nil && from != nil && to != nil && !from.IsZero() && !to.IsZero() &&
		!to.Before(*from) && to.Sub(*from) <= 24*time.Hour
}

// MetricAggregatePage is one page of metric aggregations.
type MetricAggregatePage struct {
	Items      []domain.MetricAggregate
	NextCursor string
	HasMore    bool
}

// ResourceFilter is the declared resource list filter at the storage boundary.
//
// It mirrors EventFilter: the scope fields are an authorization set, not a display filter, so
// the service never widens them after resolving the caller's scopes. A resource with no node is
// only visible to an instance-scoped caller, because there is no node scope that could cover it.
type ResourceFilter struct {
	// Kinds restricts the read to declared resource kinds.
	Kinds []domain.ResourceKind
	// NodeID restricts the read to one node.
	NodeID *domain.NodeID
	// Scoped marks the authorization set as authoritative.
	Scoped              bool
	Unrestricted        bool
	AllowedNodeIDs      []domain.NodeID
	AllowedNodeGroupIDs []domain.NodeGroupID
}

// ResourcePage is one page of resources.
type ResourcePage struct {
	Items      []domain.Resource
	NextCursor string
	HasMore    bool
}
