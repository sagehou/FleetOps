// Package telemetry implements the Control Plane side of Agent telemetry ingestion.
//
// It is an application service: REST handlers, MCP and the CLI are adapters that call the
// same methods, so authorization, validation, idempotency and the liveness sweep cannot be
// reimplemented per transport. The package talks to internal/persistence and never to the
// SQLite driver.
//
// The contract owns the shapes and the retry semantics (#3). This package supplies the
// server-side rules that the contract leaves to the implementation:
//
//   - an Agent may only report for itself, and only for the node it is bound to;
//   - a duplicate batch, report or heartbeat is acknowledged, never double-counted;
//   - an acknowledged report is durably stored before the acknowledgement is produced;
//   - a missed heartbeat is classified with the configured thresholds and produces exactly
//     one event per real transition.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/drift"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/packages"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/watchtower"
)

// Errors an adapter maps to a protocol response.
var (
	// ErrForbidden reports a caller that is not the Agent it claims to be, is not active,
	// or is reporting for a node it is not bound to. It deliberately does not distinguish
	// the cases, so an unauthenticated caller cannot probe which identity exists.
	ErrForbidden = errors.New("telemetry report is not authorized")
	// ErrInvalidReport reports a report that fails contract validation.
	ErrInvalidReport = errors.New("invalid telemetry report")
)

// Limits apply the contract's array bounds server-side even if an Agent ignores them.
const (
	// MaxSamplesPerBatch is the contract's maximum samples per metric batch.
	MaxSamplesPerBatch = 5000
	// MaxEventsPerReport is the contract's maximum events per report.
	MaxEventsPerReport = 500
	// MaxInventoryResources is the contract's maximum resources per snapshot.
	MaxInventoryResources = 5000
	// maxAckProjects is the contract's maximum decided projects per acknowledgement.
	maxAckProjects = 5000
	// MaxInventoryRelationships is the contract's maximum relationships per snapshot.
	MaxInventoryRelationships = domain.MaxInventoryRelationships
	// maxLabelsPerSample bounds low-cardinality dimensions.
	maxLabelsPerSample = domain.MaxMetricLabels
	// maxLabelLength bounds one label key or value.
	maxLabelLength = domain.MaxMetricLabelLength
	// maxSeriesKeyLength is the contract's series key bound.
	maxSeriesKeyLength = 256
	// maxFutureSkew is how far ahead of the server clock a reported instant may be.
	// A larger value is rejected rather than clamped: backdating or forward-dating a
	// sample would make source-time provenance meaningless.
	maxFutureSkew = 5 * time.Minute
)

// ConfigRevisionSource reports the effective configuration token for a node.
//
// It is a narrow interface rather than a policy-service dependency so telemetry stays usable
// with the feature disabled (nil source). Issue #11 implements it; a heartbeat acknowledgement
// then carries the current token and the config-changed hint.
type ConfigRevisionSource interface {
	CurrentConfigRevision(ctx context.Context, nodeID domain.NodeID) (int64, error)
}

// Config configures the ingestion service.
type Config struct {
	// Repository is required.
	Repository persistence.TelemetryRepository
	// Connectivity contains the unstable/offline thresholds. Its zero value is replaced by
	// the documented defaults.
	Connectivity domain.ConnectivityPolicy
	// Clock supplies report instants. A nil clock uses the system clock in UTC.
	Clock domain.Clock
	// HeartbeatHintSeconds is the cadence returned to every Agent. Zero uses 300 seconds.
	HeartbeatHintSeconds domain.Seconds
	// MaxSamples and MaxResources let an operator lower the contract maxima for a smaller
	// instance. Zero means the contract maximum, not "unlimited".
	MaxSamples       int
	MaxEvents        int
	MaxResources     int
	MaxRelationships int
	// RelationshipPolicy bounds the Resource Graph presence lifecycle. Its zero value uses the
	// documented repeated-miss threshold and grace period.
	RelationshipPolicy domain.RelationshipPolicy
	// ConfigRevisions is optional. When set, a heartbeat acknowledgement reports the current
	// effective configuration revision and sets config_changed when it differs from the
	// revision the Agent durably applied.
	ConfigRevisions ConfigRevisionSource
	// Decisions is optional. When set, an inventory acknowledgement carries the decided
	// discovery state per Compose project, which is how a human confirmation reaches the node.
	Decisions DecisionSource
	// Logger receives operational lines. It never receives a relationship payload.
	Logger *slog.Logger
}

// DecisionSource reads the decided discovery state for one node.
//
// It is a narrow port rather than the whole discovery service so telemetry ingestion depends
// only on the read it needs.
type DecisionSource interface {
	ListDecisions(ctx context.Context, nodeID domain.NodeID) ([]persistence.ProjectDecision, error)
}

// Service implements the telemetry and heartbeat application surfaces.
type Service struct {
	repository         persistence.TelemetryRepository
	policy             domain.ConnectivityPolicy
	clock              domain.Clock
	hint               domain.Seconds
	maxSamples         int
	maxEvents          int
	maxRes             int
	configRevisions    ConfigRevisionSource
	decisions          DecisionSource
	maxRelationships   int
	relationshipPolicy domain.RelationshipPolicy
	logger             *slog.Logger
	metricCursors      metricCursorStore
}

var (
	_ app.TelemetryService = (*Service)(nil)
	_ app.HeartbeatService = (*Service)(nil)
)

// New validates the configuration and returns an ingestion service.
func New(config Config) (*Service, error) {
	if config.Repository == nil {
		return nil, errors.New("telemetry repository is required")
	}
	policy := config.Connectivity
	if policy.UnstableAfter == 0 && policy.OfflineAfter == 0 {
		policy = domain.DefaultConnectivityPolicy()
	}
	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("connectivity policy: %w", err)
	}
	clock := config.Clock
	if clock == nil {
		clock = domain.SystemClock{}
	}
	hint := config.HeartbeatHintSeconds
	if hint == 0 {
		hint = 300
	}
	// The response schema bounds the hint to [15, 3600] seconds. Rejecting an invalid
	// configuration at construction is clearer than a response every Agent must ignore.
	if hint < 15 || hint > 3600 {
		return nil, fmt.Errorf("heartbeat hint %d is outside [15, 3600] seconds", hint)
	}
	service := &Service{
		repository:         config.Repository,
		policy:             policy,
		clock:              clock,
		hint:               hint,
		maxSamples:         config.MaxSamples,
		maxEvents:          config.MaxEvents,
		maxRes:             config.MaxResources,
		configRevisions:    config.ConfigRevisions,
		decisions:          config.Decisions,
		maxRelationships:   config.MaxRelationships,
		relationshipPolicy: config.RelationshipPolicy,
		logger:             config.Logger,
	}
	if service.logger == nil {
		service.logger = slog.New(slog.DiscardHandler)
	}
	relationshipPolicy, policyErr := service.relationshipPolicy.Normalized()
	if policyErr != nil {
		return nil, fmt.Errorf("relationship policy: %w", policyErr)
	}
	service.relationshipPolicy = relationshipPolicy
	if service.maxSamples <= 0 || service.maxSamples > MaxSamplesPerBatch {
		service.maxSamples = MaxSamplesPerBatch
	}
	if service.maxEvents <= 0 || service.maxEvents > MaxEventsPerReport {
		service.maxEvents = MaxEventsPerReport
	}
	if service.maxRes <= 0 || service.maxRes > MaxInventoryResources {
		service.maxRes = MaxInventoryResources
	}
	if service.maxRelationships <= 0 || service.maxRelationships > MaxInventoryRelationships {
		service.maxRelationships = MaxInventoryRelationships
	}
	return service, nil
}

// SubmitHeartbeat records one liveness report.
func (s *Service) SubmitHeartbeat(ctx context.Context, actor app.Actor, heartbeat domain.Heartbeat) (domain.HeartbeatAck, error) {
	binding, err := s.authorizeAgent(ctx, actor, heartbeat.AgentID)
	if err != nil {
		return domain.HeartbeatAck{}, err
	}
	if err := heartbeat.Validate(); err != nil {
		return domain.HeartbeatAck{}, fmt.Errorf("%w: %w", ErrInvalidReport, err)
	}
	now := s.now()
	if heartbeat.SentAt.After(now.Add(maxFutureSkew)) {
		return domain.HeartbeatAck{}, fmt.Errorf("%w: sent_at is more than %s in the future",
			ErrInvalidReport, maxFutureSkew)
	}

	// Resolve the current configuration token before the heartbeat is recorded. A failure
	// here means the request is retried without a partial success; the reported token is
	// never substituted for a server truth we could not read. Without a source the server
	// holds no revision, so the ack reports zero instead of echoing the Agent's claim.
	configRevision := int64(0)
	configChanged := false
	if s.configRevisions != nil {
		current, err := s.configRevisions.CurrentConfigRevision(ctx, binding.NodeID)
		if err != nil {
			return domain.HeartbeatAck{}, fmt.Errorf("read current configuration revision: %w", err)
		}
		configRevision = current
		configChanged = current != heartbeat.ConfigRevision
	}

	// The recovery event is prepared up front because only the repository, inside the same
	// transaction as the heartbeat, knows the previous state. It is discarded when the
	// heartbeat is a duplicate or the Agent was already online.
	recovery, err := s.connectivityEvent(binding.NodeID, contract.EventTypeNodeRecovered,
		contract.SeverityInfo, now, map[string]any{"reason": "heartbeat_received"})
	if err != nil {
		return domain.HeartbeatAck{}, err
	}
	record, err := s.repository.RecordHeartbeat(ctx, heartbeat, now, recovery)
	if err != nil {
		return domain.HeartbeatAck{}, fmt.Errorf("record heartbeat: %w", err)
	}

	return domain.HeartbeatAck{
		Duplicate:                 record.Duplicate,
		ServerTime:                now,
		ConfigRevision:            configRevision,
		ConfigChanged:             configChanged,
		NextHeartbeatAfterSeconds: s.hint,
	}, nil
}

// SubmitMetricBatch stores one metric batch and acknowledges it durably.
func (s *Service) SubmitMetricBatch(ctx context.Context, actor app.Actor, batch domain.MetricBatch) (domain.MetricBatchAck, error) {
	binding, err := s.authorizeAgent(ctx, actor, batch.AgentID)
	if err != nil {
		return domain.MetricBatchAck{}, err
	}
	allowed, capErr := actor.HasCapability(contract.AgentCapabilityKindMetrics)
	if capErr != nil {
		return domain.MetricBatchAck{}, fmt.Errorf("%w: %w", ErrForbidden, capErr)
	}
	if !allowed {
		return domain.MetricBatchAck{}, ErrForbidden
	}
	if batch.NodeID != binding.NodeID {
		return domain.MetricBatchAck{}, fmt.Errorf("%w: batch node %s is not the Agent's node",
			ErrForbidden, batch.NodeID)
	}
	now := s.now()
	if err := validateMetricBatch(batch, s.maxSamples, now); err != nil {
		return domain.MetricBatchAck{}, fmt.Errorf("%w: %w", ErrInvalidReport, err)
	}
	result, err := s.repository.ApplyMetricBatch(ctx, batch, now)
	if err != nil {
		return domain.MetricBatchAck{}, fmt.Errorf("apply metric batch: %w", err)
	}
	return domain.MetricBatchAck{
		BatchID:         batch.BatchID,
		Accepted:        true,
		AcceptedSamples: result.AcceptedSamples,
		RejectedSamples: result.RejectedSamples,
		ServerTime:      now,
	}, nil
}

// SubmitEvents stores one event report and acknowledges it durably.
func (s *Service) SubmitEvents(ctx context.Context, actor app.Actor, report domain.EventReport) (domain.EventReportAck, error) {
	binding, err := s.authorizeAgent(ctx, actor, report.AgentID)
	if err != nil {
		return domain.EventReportAck{}, err
	}
	allowed, capErr := actor.HasCapability(contract.AgentCapabilityKindEvents)
	if capErr != nil {
		return domain.EventReportAck{}, fmt.Errorf("%w: %w", ErrForbidden, capErr)
	}
	if !allowed {
		return domain.EventReportAck{}, ErrForbidden
	}
	if report.NodeID != binding.NodeID {
		return domain.EventReportAck{}, fmt.Errorf("%w: report node %s is not the Agent's node",
			ErrForbidden, report.NodeID)
	}
	now := s.now()
	if err := validateEventReport(report, s.maxEvents, now); err != nil {
		return domain.EventReportAck{}, fmt.Errorf("%w: %w", ErrInvalidReport, err)
	}
	// The contract reserves critical delivery for an immediate single-event report.
	// Accepting a batch containing critical events would let an adapter silently downgrade
	// them to the ordinary cadence, so it is rejected instead.
	for _, event := range report.Events {
		if event.Severity == contract.SeverityCritical && len(report.Events) != 1 {
			return domain.EventReportAck{}, fmt.Errorf("%w: critical event %s must be reported alone",
				ErrInvalidReport, event.ID)
		}
	}
	result, err := s.repository.ApplyEventReport(ctx, report, now)
	if err != nil {
		return domain.EventReportAck{}, fmt.Errorf("apply event report: %w", err)
	}
	return domain.EventReportAck{
		BatchID:          report.BatchID,
		AcceptedEventIDs: result.AcceptedEventIDs,
		Duplicates:       result.Duplicates,
		ServerTime:       now,
	}, nil
}

// SubmitInventory stores one inventory snapshot.
func (s *Service) SubmitInventory(ctx context.Context, actor app.Actor, report domain.InventoryReport) (domain.InventoryAck, error) {
	binding, err := s.authorizeAgent(ctx, actor, report.AgentID)
	if err != nil {
		return domain.InventoryAck{}, err
	}
	allowed, capErr := actor.HasCapability(contract.AgentCapabilityKindInventory)
	if capErr != nil {
		return domain.InventoryAck{}, fmt.Errorf("%w: %w", ErrForbidden, capErr)
	}
	if !allowed {
		return domain.InventoryAck{}, ErrForbidden
	}
	if report.NodeID != binding.NodeID {
		return domain.InventoryAck{}, fmt.Errorf("%w: inventory node %s is not the Agent's node",
			ErrForbidden, report.NodeID)
	}
	now := s.now()
	if err := validateInventory(report, s.maxRes, s.maxRelationships, now); err != nil {
		return domain.InventoryAck{}, fmt.Errorf("%w: %w", ErrInvalidReport, err)
	}
	result, err := s.repository.ApplyInventoryReport(ctx, report, now, s.relationshipPolicy)
	if err != nil {
		return domain.InventoryAck{}, fmt.Errorf("apply inventory report: %w", err)
	}
	if result.Conflicts > 0 {
		// The candidate is in the administrator's queue; the log line is only an operational
		// signal. It carries counts and identifiers, never relationship content.
		s.logger.Warn("relationship conflicts recorded",
			slog.String("node_id", report.NodeID),
			slog.Int("conflicts", result.Conflicts))
	}
	// The decided discovery state travels back with the acknowledgement. This is the only
	// channel that tells the node what a human decided, so a project confirmed as managed is
	// reported as managed on the next snapshot instead of staying discovered forever.
	decisions, err := s.decidedProjectStates(ctx, report.NodeID)
	if err != nil {
		return domain.InventoryAck{}, err
	}
	return domain.InventoryAck{
		BatchID:           report.BatchID,
		Accepted:          true,
		Duplicate:         result.Duplicate,
		ServerTime:        now,
		DiscoveryProjects: decisions,
	}, nil
}

// decidedProjectStates returns the decided discovery state for every project on a node.
//
// An empty result is not an error: it means no decision exists, and the Agent keeps reporting
// what it has. The list is bounded by the acknowledgement's maxItems, which the contract
// declares, so a node with more decided projects than the contract allows is truncated rather
// than producing an undeliverable response.
func (s *Service) decidedProjectStates(ctx context.Context, nodeID domain.NodeID) ([]domain.ProjectDiscoveryState, error) {
	if s.decisions == nil {
		return nil, nil
	}
	decisions, err := s.decisions.ListDecisions(ctx, nodeID)
	if err != nil {
		return nil, fmt.Errorf("read discovery decisions: %w", err)
	}
	states := make([]domain.ProjectDiscoveryState, 0, len(decisions))
	for _, decision := range decisions {
		if len(states) >= maxAckProjects {
			break
		}
		states = append(states, domain.ProjectDiscoveryState{
			Project: decision.Project,
			State:   domain.DiscoveryState(decision.State),
		})
	}
	return states, nil
}

// RequestBaselineReset records an administrator reset request for one node.
//
// Baselines are learned locally by the Agent, so the Control Plane cannot clear them by
// writing a table. It stores an opaque token instead; the Agent configuration response carries
// the latest token and the Agent resets its detector when the token changes. The method uses
// the existing nodes.write permission and node scope, not a second authorization model.
func (s *Service) RequestBaselineReset(ctx context.Context, actor app.Actor, nodeID domain.NodeID) (string, error) {
	if nodeID == "" || actor.Principal.ID == "" || actor.Principal.IsAgent() ||
		!actor.Can(domain.PermissionNodesWrite) {
		return "", ErrForbidden
	}
	groupID, err := s.repository.NodeGroupID(ctx, nodeID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return "", ErrForbidden
		}
		return "", fmt.Errorf("read node group: %w", err)
	}
	var group *domain.NodeGroupID
	if groupID != "" {
		group = &groupID
	}
	if !domain.ScopeCoversNode(actor.Scopes, nodeID, group) {
		return "", ErrForbidden
	}
	token, err := idgen.UUID()
	if err != nil {
		return "", fmt.Errorf("generate baseline reset token: %w", err)
	}
	if err := s.repository.RequestBaselineReset(ctx, nodeID, token, s.now(), actor.Principal.ID); err != nil {
		return "", fmt.Errorf("record baseline reset: %w", err)
	}
	return token, nil
}

// BaselineResetToken returns the latest reset token for the calling Agent.
//
// The token is delivered in a response header on the configuration route, including a 304:
// a conditional response is still an opportunity to tell the Agent that an administrator
// asked for a reset, and the Agent compares the token it last applied rather than assuming
// every response is new.
func (s *Service) BaselineResetToken(ctx context.Context, actor app.Actor) (string, error) {
	agentID := actor.Principal.ID
	binding, err := s.authorizeAgent(ctx, actor, agentID)
	if err != nil {
		return "", err
	}
	token, err := s.repository.BaselineResetToken(ctx, binding.NodeID)
	if err != nil {
		return "", fmt.Errorf("read baseline reset token: %w", err)
	}
	return token, nil
}

// ListEvents returns one page of events for an authorized human caller.
//
// Scope is applied in the storage query before the page is cut, so an inaccessible event can
// never consume a page slot or expose a cursor boundary. A concrete node filter outside a
// node-only scope is refused; a group-scoped caller is narrowed by the same SQL predicate.
func (s *Service) ListEvents(ctx context.Context, actor app.Actor, filter app.EventFilter, page app.PageRequest) (app.ListResult[domain.Event], error) {
	if actor.Principal.IsAgent() || actor.Principal.ID == "" {
		return app.ListResult[domain.Event]{}, ErrForbidden
	}
	if !actor.Can(domain.PermissionEventsRead) {
		return app.ListResult[domain.Event]{}, ErrForbidden
	}
	scope := actor.NodeScope()
	if scope.Empty() {
		return app.ListResult[domain.Event]{}, ErrForbidden
	}
	if filter.NodeID != nil && !scope.Unrestricted && len(scope.GroupIDs) == 0 &&
		!containsNode(scope.NodeIDs, *filter.NodeID) {
		return app.ListResult[domain.Event]{}, ErrForbidden
	}
	descending, err := sortDescending(page.Order)
	if err != nil {
		return app.ListResult[domain.Event]{}, err
	}
	storeFilter := persistence.EventFilter{
		Severities:          filter.Severities,
		NodeID:              filter.NodeID,
		From:                filter.From,
		To:                  filter.To,
		Scoped:              true,
		Unrestricted:        scope.Unrestricted,
		AllowedNodeIDs:      scope.NodeIDs,
		AllowedNodeGroupIDs: scope.GroupIDs,
	}
	result, err := s.repository.ListEvents(ctx, storeFilter, persistence.Page{
		Cursor:     page.Cursor,
		Limit:      page.Limit,
		Descending: descending,
	})
	if err != nil {
		return app.ListResult[domain.Event]{}, fmt.Errorf("list events: %w", err)
	}
	limit := page.Limit
	if limit <= 0 {
		limit = persistence.DefaultPageLimit
	}
	return app.ListResult[domain.Event]{
		Items: result.Items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      limit,
		},
	}, nil
}

// EvaluateConnectivity classifies every known Agent and records one event per real
// transition. It never moves a node through its contract lifecycle: liveness is evidence,
// and the node service owns the state machine.
func (s *Service) EvaluateConnectivity(ctx context.Context, now domain.Timestamp) ([]domain.ConnectivityTransition, error) {
	if now.IsZero() {
		return nil, fmt.Errorf("%w: evaluation instant is required", ErrInvalidReport)
	}
	states, err := s.repository.HeartbeatStates(ctx)
	if err != nil {
		return nil, fmt.Errorf("read heartbeat states: %w", err)
	}

	var applied []domain.ConnectivityTransition
	for _, state := range states {
		if state.LastHeartbeatAt == nil {
			// A node whose Agent has never reported has no baseline. Calling it offline
			// would invent an outage that never started.
			continue
		}
		target := s.policy.StateFor(*state.LastHeartbeatAt, now)
		if target == state.State {
			continue
		}
		transition := domain.ConnectivityTransition{
			NodeID:          state.NodeID,
			From:            state.State,
			To:              target,
			At:              now,
			LastHeartbeatAt: state.LastHeartbeatAt,
		}
		event, err := s.transitionEvent(transition, state.State)
		if err != nil {
			return nil, err
		}
		recorded, err := s.repository.ApplyConnectivityTransition(ctx, transition, event)
		if err != nil {
			return nil, fmt.Errorf("apply connectivity transition for %s: %w", state.NodeID, err)
		}
		if recorded {
			applied = append(applied, transition)
		}
	}
	return applied, nil
}

// transitionEvent builds the event for one transition, or nil when the transition is not
// externally meaningful (entering unstable, or leaving offline for unstable).
func (s *Service) transitionEvent(transition domain.ConnectivityTransition, previous domain.ConnectivityState) (*domain.Event, error) {
	switch transition.To {
	case domain.ConnectivityOffline:
		return s.connectivityEvent(transition.NodeID, contract.EventTypeNodeUnreachable,
			contract.SeverityError, transition.At, map[string]any{
				"previous_state": string(previous),
				"reason":         "heartbeat_missed",
			})
	case domain.ConnectivityOnline:
		if !domain.RecordsRecovery(previous) {
			return nil, nil
		}
		return s.connectivityEvent(transition.NodeID, contract.EventTypeNodeRecovered,
			contract.SeverityInfo, transition.At, map[string]any{
				"previous_state": string(previous),
				"reason":         "heartbeat_received",
			})
	case domain.ConnectivityUnstable:
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: undeclared connectivity state %q", ErrInvalidReport, transition.To)
	}
}

// connectivityEvent builds one server-generated event with a fresh id.
func (s *Service) connectivityEvent(nodeID domain.NodeID, eventType contract.EventType,
	severity contract.Severity, at domain.Timestamp, payload map[string]any) (*domain.Event, error) {
	id, err := idgen.UUID()
	if err != nil {
		return nil, fmt.Errorf("generate event id: %w", err)
	}
	return &domain.Event{
		ID:         id,
		Type:       eventType,
		Severity:   severity,
		OccurredAt: at,
		NodeID:     &nodeID,
		Source:     "controlplane.telemetry",
		Payload:    payload,
	}, nil
}

// authorizeAgent checks the caller is the Agent it claims to be and that the identity is
// still usable. A suspended, rotation-required or revoked identity is refused.
func (s *Service) authorizeAgent(ctx context.Context, actor app.Actor, agentID domain.AgentIdentityID) (persistence.AgentBinding, error) {
	if agentID == "" || !actor.Principal.IsAgent() || actor.Principal.ID != agentID {
		return persistence.AgentBinding{}, ErrForbidden
	}
	binding, err := s.repository.AgentBinding(ctx, agentID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			// Do not distinguish "unknown" from "not yours": both are a refusal.
			return persistence.AgentBinding{}, ErrForbidden
		}
		return persistence.AgentBinding{}, fmt.Errorf("read agent binding: %w", err)
	}
	if binding.Status != contract.AgentIdentityStatusActive {
		return persistence.AgentBinding{}, ErrForbidden
	}
	return binding, nil
}

// now returns the service clock in UTC.
func (s *Service) now() domain.Timestamp {
	return s.clock.Now().UTC()
}

// containsNode reports whether the set contains the node.
func containsNode(nodes []domain.NodeID, nodeID domain.NodeID) bool {
	for _, candidate := range nodes {
		if candidate == nodeID {
			return true
		}
	}
	return false
}

// sortDescending maps the declared sort order onto the storage direction.
func sortDescending(order string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(order)) {
	case "", "asc", "ascending":
		return false, nil
	case "desc", "descending":
		return true, nil
	default:
		return false, fmt.Errorf("%w: unsupported sort order %q", ErrInvalidReport, order)
	}
}

// ValidationError is a rejected report field with stable field-level InvalidParam metadata.
// It unwraps to ErrInvalidReport, so the problem code remains validation_failed while
// invalid_params carries the machine-readable name and code.
type ValidationError struct {
	Field  string
	Code   string
	Detail string
}

// Error implements error.
func (e *ValidationError) Error() string { return e.Detail }

// Unwrap keeps errors.Is(err, ErrInvalidReport) true for every validation failure.
func (e *ValidationError) Unwrap() error { return ErrInvalidReport }

// validateMetricLabelBounds enforces the contract label bounds on one sample or rollup.
func validateMetricLabelBounds(field string, labels map[string]string) error {
	if len(labels) > maxLabelsPerSample {
		return &ValidationError{
			Field:  field,
			Code:   "out_of_range",
			Detail: fmt.Sprintf("%s: %d labels, limit is %d", field, len(labels), maxLabelsPerSample),
		}
	}
	for key, value := range labels {
		if key == "" {
			return &ValidationError{
				Field:  field,
				Code:   "invalid_format",
				Detail: fmt.Sprintf("%s: label key is empty", field),
			}
		}
		if strings.ContainsRune(key, '\x00') || strings.ContainsRune(value, '\x00') {
			return &ValidationError{
				Field:  field,
				Code:   "invalid_format",
				Detail: fmt.Sprintf("%s: label %q contains an unsupported control byte", field, key),
			}
		}
		if len(key) > maxLabelLength || len(value) > maxLabelLength {
			return &ValidationError{
				Field:  field,
				Code:   "out_of_range",
				Detail: fmt.Sprintf("%s: label %q or its value exceeds %d characters", field, key, maxLabelLength),
			}
		}
	}
	return nil
}

// validateMetricBatch applies the contract bounds the domain model does not carry.
func validateMetricBatch(batch domain.MetricBatch, maxSamples int, now domain.Timestamp) error {
	if len(batch.Aggregates) > domain.MaxMetricAggregates {
		return &ValidationError{
			Field:  "aggregates",
			Code:   "out_of_range",
			Detail: fmt.Sprintf("metric batch has %d aggregates, limit is %d", len(batch.Aggregates), domain.MaxMetricAggregates),
		}
	}
	for index, aggregate := range batch.Aggregates {
		if err := validateMetricLabelBounds(fmt.Sprintf("aggregates[%d].labels", index), aggregate.Labels); err != nil {
			return err
		}
	}
	for index, sample := range batch.Samples {
		if err := validateMetricLabelBounds(fmt.Sprintf("samples[%d].labels", index), sample.Labels); err != nil {
			return err
		}
	}
	if err := batch.Validate(maxSamples); err != nil {
		return err
	}
	if _, err := contract.ParseUploadTier(string(batch.Tier)); err != nil {
		return err
	}
	for index, aggregate := range batch.Aggregates {
		if len(aggregate.SeriesKey) > maxSeriesKeyLength {
			return fmt.Errorf("aggregate %d: series key exceeds %d characters", index, maxSeriesKeyLength)
		}
		if _, err := contract.ParseMetricKind(string(aggregate.Kind)); err != nil {
			return fmt.Errorf("aggregate %d: %w", index, err)
		}
		if _, err := contract.ParseMetricUnit(string(aggregate.Unit)); err != nil {
			return fmt.Errorf("aggregate %d: %w", index, err)
		}
		if len(aggregate.StateValue) > 64 {
			return fmt.Errorf("aggregate %d: state value exceeds 64 characters", index)
		}
		if aggregate.WindowEnd.After(now.Add(maxFutureSkew)) {
			return fmt.Errorf("aggregate %d: window ends in the future", index)
		}
	}
	for index, sample := range batch.Samples {
		if len(sample.SeriesKey) > maxSeriesKeyLength {
			return fmt.Errorf("sample %d: series key exceeds %d characters", index, maxSeriesKeyLength)
		}
		if _, err := contract.ParseMetricKind(string(sample.Kind)); err != nil {
			return fmt.Errorf("sample %d: %w", index, err)
		}
		if _, err := contract.ParseMetricUnit(string(sample.Unit)); err != nil {
			return fmt.Errorf("sample %d: %w", index, err)
		}
		if sample.Category != "" {
			if _, err := contract.ParseMetricCategory(string(sample.Category)); err != nil {
				return fmt.Errorf("sample %d: %w", index, err)
			}
		}
		if len(sample.StateValue) > 64 {
			return fmt.Errorf("sample %d: state value exceeds 64 characters", index)
		}
		if sample.SampledAt.After(now.Add(maxFutureSkew)) {
			return fmt.Errorf("sample %d: sampled_at is in the future", index)
		}
	}
	return nil
}

// validateEventReport applies the contract bounds for events.
func validateEventReport(report domain.EventReport, maxEvents int, now domain.Timestamp) error {
	if err := report.Validate(); err != nil {
		return err
	}
	if len(report.Events) > maxEvents {
		return fmt.Errorf("event report has %d events, limit is %d", len(report.Events), maxEvents)
	}
	for index, event := range report.Events {
		if _, err := contract.ParseEventType(string(event.Type)); err != nil {
			return fmt.Errorf("event %d: %w", index, err)
		}
		if event.Type == contract.EventTypeConfigDriftDetected ||
			event.Type == contract.EventTypeConfigDriftCleared {
			payload, err := drift.ParsePayload(event.Payload)
			if err != nil {
				return fmt.Errorf("event %d: %w", index, err)
			}
			if event.Type == contract.EventTypeConfigDriftDetected &&
				payload.ChangeType == drift.ChangeRecovered {
				return fmt.Errorf("event %d: a detected drift cannot carry a recovered change", index)
			}
			if event.Type == contract.EventTypeConfigDriftCleared &&
				payload.ChangeType != drift.ChangeRecovered {
				return fmt.Errorf("event %d: a cleared drift must carry a recovered change", index)
			}
		}
		if _, err := contract.ParseSeverity(string(event.Severity)); err != nil {
			return fmt.Errorf("event %d: %w", index, err)
		}
		if event.Type == contract.EventTypePackageUpdatesDetected {
			payload, err := packages.ParsePayload(event.Payload)
			if err != nil {
				return fmt.Errorf("event %d: %w", index, err)
			}
			if payload.CollectedAt.After(now.Add(maxFutureSkew)) {
				return fmt.Errorf("event %d: package collected_at is in the future", index)
			}
			if event.OccurredAt.Sub(payload.CollectedAt).Abs() > maxFutureSkew {
				return fmt.Errorf("event %d: package occurred_at does not match collected_at", index)
			}
		}
		if event.Type == contract.EventTypeWatchtowerObserved {
			payload, err := watchtower.ParseObservation(event.Payload)
			if err != nil {
				return fmt.Errorf("event %d: %w", index, err)
			}
			if payload.CollectedAt.After(now.Add(maxFutureSkew)) {
				return fmt.Errorf("event %d: watchtower collected_at is in the future", index)
			}
			if event.OccurredAt.Sub(payload.CollectedAt).Abs() > maxFutureSkew {
				return fmt.Errorf("event %d: watchtower occurred_at does not match collected_at", index)
			}
		}
		if watchtower.IsUpdateEvent(string(event.Type)) {
			payload, err := watchtower.ParseUpdate(event.Payload)
			if err != nil {
				return fmt.Errorf("event %d: %w", index, err)
			}
			switch event.Type {
			case contract.EventTypeWatchtowerUpdateDetected:
				if payload.Outcome != watchtower.OutcomeSucceeded {
					return fmt.Errorf("event %d: a detected watchtower update must have succeeded", index)
				}
			case contract.EventTypeWatchtowerUpdateFailed:
				if payload.Outcome != watchtower.OutcomeFailed {
					return fmt.Errorf("event %d: a failed watchtower update must carry a failure", index)
				}
			case contract.EventTypeWatchtowerUpdateRecovered:
				if payload.Outcome != watchtower.OutcomeSucceeded {
					return fmt.Errorf("event %d: a recovered watchtower update must have succeeded", index)
				}
			default:
			}
			if payload.ObservedAt.After(now.Add(maxFutureSkew)) {
				return fmt.Errorf("event %d: watchtower observed_at is in the future", index)
			}
			if event.OccurredAt.Sub(payload.ObservedAt).Abs() > maxFutureSkew {
				return fmt.Errorf("event %d: watchtower occurred_at does not match observed_at", index)
			}
		}
		if watchtower.IsAlertEvent(string(event.Type)) {
			payload, err := watchtower.ParseAlert(event.Payload)
			if err != nil {
				return fmt.Errorf("event %d: %w", index, err)
			}
			switch event.Type {
			case contract.EventTypeWatchtowerInactive, contract.EventTypeWatchtowerInstanceExited:
				if payload.State != watchtower.AlertActive {
					return fmt.Errorf("event %d: a watchtower alert must be active", index)
				}
			case contract.EventTypeWatchtowerActivityResumed, contract.EventTypeWatchtowerInstanceRecovered:
				if payload.State != watchtower.AlertCleared {
					return fmt.Errorf("event %d: a watchtower recovery must be cleared", index)
				}
			default:
			}
			if payload.ObservedAt.After(now.Add(maxFutureSkew)) {
				return fmt.Errorf("event %d: watchtower alert observed_at is in the future", index)
			}
		}
		if len(event.Source) > 128 {
			return fmt.Errorf("event %d: source exceeds 128 characters", index)
		}
		if len(event.CorrelationID) > 128 {
			return fmt.Errorf("event %d: correlation id exceeds 128 characters", index)
		}
		if event.OccurredAt.After(now.Add(maxFutureSkew)) {
			return fmt.Errorf("event %d: occurred_at is in the future", index)
		}
		if event.NodeID != nil && *event.NodeID != report.NodeID {
			return fmt.Errorf("event %d: node does not match the report", index)
		}
	}
	return nil
}

// validateInventory applies the contract bounds for an inventory snapshot.
func validateInventory(report domain.InventoryReport, maxResources, maxRelationships int, now domain.Timestamp) error {
	if err := report.Validate(maxResources); err != nil {
		return err
	}
	if report.CollectedAt.After(now.Add(maxFutureSkew)) {
		return errors.New("collected_at is in the future")
	}
	if maxRelationships > 0 && len(report.Relationships) > maxRelationships {
		return fmt.Errorf("inventory report has %d relationships, limit is %d",
			len(report.Relationships), maxRelationships)
	}
	platform := report.Platform
	if len(platform.OS) > 64 || len(platform.OSVersion) > 128 ||
		len(platform.Kernel) > 128 || len(platform.MachineIDHash) > 128 ||
		len(platform.Virtualization) > 64 {
		return errors.New("platform field exceeds its contract length")
	}
	switch platform.Architecture {
	case "", "amd64", "arm64", "unknown":
	default:
		return fmt.Errorf("undeclared platform architecture %q", platform.Architecture)
	}
	for index, resource := range report.Resources {
		if _, err := contract.ParseResourceKind(string(resource.Kind)); err != nil {
			return fmt.Errorf("resource %d: %w", index, err)
		}
		if resource.DiscoveryState != "" {
			if _, err := contract.ParseDiscoveryState(string(resource.DiscoveryState)); err != nil {
				return fmt.Errorf("resource %d: %w", index, err)
			}
		}
		if _, err := contract.ParseResourceVisibility(string(resource.Visibility)); err != nil {
			return fmt.Errorf("resource %d: %w", index, err)
		}
		// Provenance is a trust boundary, not metadata. An Agent may report what it observed;
		// it may not claim an administrator or operation-executor origin, which would let it
		// overwrite a human correction through the resource priority rule.
		if resource.Provenance.Source != "" &&
			resource.Provenance.Source != domain.RelationshipSourceAgentDiscovery {
			return fmt.Errorf("resource %d: an Agent may only report agent_discovery provenance", index)
		}
		if len(resource.DisplayName) > 256 {
			return fmt.Errorf("resource %d: display name exceeds 256 characters", index)
		}
		if resource.NodeID != nil && *resource.NodeID != report.NodeID {
			return fmt.Errorf("resource %d: belongs to a different node", index)
		}
	}
	for index, relationship := range report.Relationships {
		// An Agent may observe an edge; it may never assert a human confirmation or an operation
		// executor's declaration. The source is part of the trust boundary, not metadata.
		if relationship.Source != domain.RelationshipSourceAgentDiscovery {
			return fmt.Errorf("relationship %d: an Agent may only report agent_discovery relationships",
				index)
		}
		if relationship.Visibility != "" &&
			relationship.Visibility != domain.RelationshipVisibilityUnverified {
			return fmt.Errorf("relationship %d: an Agent observation must be unverified", index)
		}
		if relationship.ConfirmedAt != nil || relationship.ConfirmedBy != "" {
			return fmt.Errorf("relationship %d: an Agent cannot confirm a relationship", index)
		}
	}
	// A collector report is the only way the Control Plane learns that an empty container list
	// means "Docker is not installed" rather than "this host has no containers". An undeclared
	// state would be stored as text and could never be rendered, so it is refused here.
	seenCollectors := make(map[string]struct{}, len(report.Collectors))
	for index, collector := range report.Collectors {
		if strings.TrimSpace(collector.Collector) == "" || len(collector.Collector) > 64 {
			return fmt.Errorf("collector %d: a name of 1-64 characters is required", index)
		}
		if _, duplicate := seenCollectors[collector.Collector]; duplicate {
			return fmt.Errorf("collector %d: %q is reported twice", index, collector.Collector)
		}
		seenCollectors[collector.Collector] = struct{}{}
		if _, err := contract.ParseCollectorAvailability(collector.State); err != nil {
			return fmt.Errorf("collector %d: %w", index, err)
		}
		if len(collector.ServerVersion) > 64 || len(collector.APIVersion) > 32 ||
			len(collector.OSType) > 32 || len(collector.Architecture) > 32 {
			return fmt.Errorf("collector %d: an identity field exceeds its contract length", index)
		}
		// An identity field on a collector that read nothing would report a version nobody
		// observed. The Agent already omits them; this keeps a malformed report from storing
		// one.
		if collector.State != string(contract.CollectorAvailabilityAvailable) &&
			(collector.ServerVersion != "" || collector.APIVersion != "") {
			return fmt.Errorf("collector %d: a version is reported for an unavailable collector", index)
		}
	}
	return nil
}

// ListMetricAggregates returns one page of stored rollups for an authorized human caller.
//
// The read is always node-scoped and keyed by (node, series_key, labels, window_end). Scope is
// applied in the storage query before the page is cut, and a node outside the caller's scope is
// refused rather than silently narrowed. The public REST operation calls ListNodeMetrics, which
// wraps this method with ephemeral public cursor handles so the internal keyset cursor never
// leaves the server.
func (s *Service) ListMetricAggregates(ctx context.Context, actor app.Actor, filter app.MetricAggregateFilter, page app.PageRequest) (app.ListResult[domain.MetricAggregate], error) {
	if actor.Principal.IsAgent() || actor.Principal.ID == "" {
		return app.ListResult[domain.MetricAggregate]{}, ErrForbidden
	}
	if !actor.Can(domain.PermissionNodesMetricsRead) {
		return app.ListResult[domain.MetricAggregate]{}, ErrForbidden
	}
	scope := actor.NodeScope()
	if scope.Empty() {
		return app.ListResult[domain.MetricAggregate]{}, ErrForbidden
	}
	if filter.NodeID == "" {
		return app.ListResult[domain.MetricAggregate]{}, fmt.Errorf("%w: %w", ErrInvalidReport,
			&ValidationError{Field: "node_id", Code: "missing", Detail: "node_id is required"})
	}
	if !scope.Unrestricted && len(scope.GroupIDs) == 0 && !containsNode(scope.NodeIDs, filter.NodeID) {
		return app.ListResult[domain.MetricAggregate]{}, ErrForbidden
	}
	if len(filter.SeriesKey) > maxSeriesKeyLength {
		return app.ListResult[domain.MetricAggregate]{}, fmt.Errorf("%w: %w", ErrInvalidReport,
			&ValidationError{Field: "series_key", Code: "out_of_range",
				Detail: fmt.Sprintf("series_key exceeds %d characters", maxSeriesKeyLength)})
	}
	if err := validateMetricLabelBounds("labels", filter.Labels); err != nil {
		return app.ListResult[domain.MetricAggregate]{}, fmt.Errorf("%w: %w", ErrInvalidReport, err)
	}
	if filter.WindowEnd != nil && filter.WindowEnd.IsZero() {
		return app.ListResult[domain.MetricAggregate]{}, fmt.Errorf("%w: %w", ErrInvalidReport,
			&ValidationError{Field: "window_end", Code: "invalid_format", Detail: "window_end must not be zero"})
	}
	descending, err := sortDescending(page.Order)
	if err != nil {
		return app.ListResult[domain.MetricAggregate]{}, err
	}
	nodeID := filter.NodeID
	query := persistence.MetricAggregateFilter{
		NodeID:              &nodeID,
		SeriesKey:           filter.SeriesKey,
		Labels:              filter.Labels,
		WindowEnd:           filter.WindowEnd,
		WindowEndFrom:       filter.WindowEndFrom,
		WindowEndTo:         filter.WindowEndTo,
		Scoped:              true,
		Unrestricted:        scope.Unrestricted,
		AllowedNodeIDs:      scope.NodeIDs,
		AllowedNodeGroupIDs: scope.GroupIDs,
	}
	if !query.ValidWindowEnd() {
		return app.ListResult[domain.MetricAggregate]{}, fmt.Errorf("%w: %w", ErrInvalidReport,
			&ValidationError{Field: "window_end", Code: "out_of_range", Detail: "provide one exact end or a closed interval of at most 24 hours"})
	}
	if query.WindowEndFrom != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	result, err := s.repository.ListMetricAggregates(ctx, query, persistence.Page{
		Cursor:     page.Cursor,
		Limit:      page.Limit,
		Descending: descending,
	})
	if err != nil {
		return app.ListResult[domain.MetricAggregate]{}, fmt.Errorf("list metric aggregates: %w", err)
	}
	limit := min(page.Limit, persistence.MaxPageLimit)
	if limit <= 0 {
		limit = persistence.DefaultPageLimit
	}
	return app.ListResult[domain.MetricAggregate]{
		Items: result.Items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      limit,
		},
	}, nil
}

// ListResources returns one page of the current resource inventory for an authorized caller.
//
// Issue #18 collects systemd units into the inventory snapshot; this is the read half, so the
// collected data is verifiable instead of write-only. The method is the single entry point for
// REST, MCP and the CLI, which is what keeps authorization from being reimplemented per
// transport.
//
// Scope is applied in the storage query before the page is cut, so an inaccessible resource can
// never consume a page slot or expose a cursor boundary. A node filter outside the caller's
// scope is refused rather than silently narrowed: a narrowed answer would look like an empty
// node instead of a denied read.
func (s *Service) ListResources(ctx context.Context, actor app.Actor, filter app.ResourceFilter, page app.PageRequest) (app.ListResult[domain.Resource], error) {
	if actor.Principal.IsAgent() || actor.Principal.ID == "" {
		// Discovery output is read by humans. An Agent that wants its own report back already
		// has it locally; giving it a read path would be a second, untested authorization edge.
		return app.ListResult[domain.Resource]{}, ErrForbidden
	}
	if !actor.Can(domain.PermissionResourcesRead) {
		return app.ListResult[domain.Resource]{}, ErrForbidden
	}
	scope := actor.NodeScope()
	if scope.Empty() {
		return app.ListResult[domain.Resource]{}, ErrForbidden
	}
	if filter.NodeID != nil && !scope.Unrestricted && len(scope.GroupIDs) == 0 &&
		!containsNode(scope.NodeIDs, *filter.NodeID) {
		return app.ListResult[domain.Resource]{}, ErrForbidden
	}
	for _, kind := range filter.Kinds {
		if _, err := contract.ParseResourceKind(string(kind)); err != nil {
			return app.ListResult[domain.Resource]{}, fmt.Errorf("%w: %w", ErrInvalidReport, err)
		}
	}
	descending, err := sortDescending(page.Order)
	if err != nil {
		return app.ListResult[domain.Resource]{}, err
	}
	result, err := s.repository.ListResources(ctx, persistence.ResourceFilter{
		Kinds:               filter.Kinds,
		NodeID:              filter.NodeID,
		Scoped:              true,
		Unrestricted:        scope.Unrestricted,
		AllowedNodeIDs:      scope.NodeIDs,
		AllowedNodeGroupIDs: scope.GroupIDs,
	}, persistence.Page{
		Cursor:     page.Cursor,
		Limit:      page.Limit,
		Descending: descending,
	})
	if err != nil {
		return app.ListResult[domain.Resource]{}, fmt.Errorf("list resources: %w", err)
	}
	limit := page.Limit
	if limit <= 0 {
		limit = persistence.DefaultPageLimit
	}
	return app.ListResult[domain.Resource]{
		Items: result.Items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      limit,
		},
	}, nil
}
