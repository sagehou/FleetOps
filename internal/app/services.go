// Package app defines the FleetOps application services.
//
// REST, Web, CLI and MCP are adapters. Each of them translates a protocol into a call on one
// of the interfaces in this package and nothing else: adapters do not validate business
// rules, do not touch storage and do not decide authorization outcomes. That is what makes
// "the same capability is reachable from every surface" a structural property rather than a
// convention.
//
// The layering is enforced twice: this package imports only the domain and the standard
// library, and a table test in layering_test.go fails if a forbidden import ever appears.
package app

import (
	"context"
	"errors"
	"slices"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Actor is the authenticated caller.
//
// Authorization is a service-side decision, so the actor carries only identity and scope
// inputs. Adapters must never pre-filter by permission and pass the result down: list
// filtering is not authorization.
type Actor struct {
	Principal domain.Principal
	// Role is the human preset role behind the principal. It is empty for Agent and service
	// principals. A resolved actor also carries Permissions; Role is retained for audit and
	// for the narrow compatibility path where a test constructs an actor with only a role.
	Role domain.Role
	// Permissions is the resolved effective permission set. Authentication populates it from
	// the preset role, every assigned custom role and, for an Agent, the owning user's ceiling.
	// A non-nil slice is authoritative; a nil slice falls back to the preset role only for a
	// human principal.
	Permissions []domain.Permission
	// Capabilities is the Agent capability snapshot. It is set only for Agent principals.
	Capabilities []domain.AgentCapabilityKind
	// GrantsResolved records that an Agent's permission/capability set was loaded from storage.
	// It prevents an actor assembled by an old fixture from being mistaken for a resolved grant.
	GrantsResolved bool
	// OwningUserID is set for Agent principals. An Agent's effective permissions can never
	// exceed the owning user's, so every agent call is capped by this principal.
	OwningUserID *domain.UserID
	// Scopes are the caller's effective authorization scopes. Group scopes are expanded to
	// their descendant groups before the actor reaches a service.
	Scopes []domain.ResourceScope
	// StepUpMethod records the second factor the authenticated session presented for this
	// request. It is required for approval and other sensitive decisions.
	StepUpMethod domain.StepUpMethod
	// StepUpAt is when that factor was verified. The service checks it against its own clock
	// and the contract's freshness window, so a client cannot claim a fresh step-up.
	StepUpAt        domain.Timestamp
	Transport       domain.TransportKind
	RequestID       domain.RequestID
	AcceptedLocales []string
}

// SameAgentGrants requires a new signed poll even when the new grants are broader.
func (a Actor) SameAgentGrants(fresh Actor) bool {
	return a.GrantsResolved && fresh.GrantsResolved &&
		a.Principal.Kind == domain.PrincipalKindAgent && fresh.Principal.Kind == a.Principal.Kind &&
		a.Principal.ID != "" && fresh.Principal.ID == a.Principal.ID &&
		a.OwningUserID != nil && fresh.OwningUserID != nil &&
		*a.OwningUserID != "" && *a.OwningUserID == *fresh.OwningUserID &&
		slices.Equal(a.Permissions, fresh.Permissions) &&
		slices.Equal(a.Scopes, fresh.Scopes) &&
		slices.Equal(a.Capabilities, fresh.Capabilities)
}

// Can reports whether the actor holds the permission.
//
// A resolved permission set is authoritative and fail-closed: an Agent with no resolved
// permissions, a service principal and an unknown principal kind cannot satisfy a human
// permission merely by presenting scopes. Resource-scope intersection is a separate check.
func (a Actor) Can(permission domain.Permission) bool {
	switch a.Principal.Kind {
	case domain.PrincipalKindUser:
		if a.Permissions != nil {
			return domain.HasPermission(a.Permissions, permission)
		}
		return domain.IsKnownRole(a.Role) && domain.RoleAllows(a.Role, permission)
	case domain.PrincipalKindAgent:
		return a.Permissions != nil && domain.HasPermission(a.Permissions, permission)
	default:
		return false
	}
}

// ErrGrantsUnresolved reports an Agent actor whose permission and capability set was never
// loaded. It is a fail-closed condition: an unresolved actor cannot claim a capability.
var ErrGrantsUnresolved = errors.New("authorization grants are not resolved")

// HasCapability reports whether a resolved Agent grant includes the capability.
//
// An unresolved actor is refused with ErrGrantsUnresolved. Returning false and an explicit error
// keeps a caller that forgot to resolve the actor from silently granting every capability.
func (a Actor) HasCapability(kind domain.AgentCapabilityKind) (bool, error) {
	if !a.GrantsResolved {
		return false, ErrGrantsUnresolved
	}
	for _, candidate := range a.Capabilities {
		if candidate == kind {
			return true, nil
		}
	}
	return false, nil
}

// HasInstanceScope reports whether the actor's effective scope is the whole instance.
func (a Actor) HasInstanceScope() bool {
	return domain.HasInstanceScope(a.Scopes)
}

// NodeScope returns the node-readable projection of the actor's effective scopes.
func (a Actor) NodeScope() domain.NodeScopeGrant {
	return domain.NodeScopeProjects(a.Scopes)
}

// DenialRecorder persists a redacted audit event for an authorization refusal.
//
// Services cannot import persistence, so the adapter that owns the audit store implements this
// narrow port. The detail is a stable reason and the target scope only; it never contains a
// credential, a request body or untrusted free text.
type DenialRecorder interface {
	RecordDenial(ctx context.Context, actor Actor, target []domain.ResourceScope, reason string) error
}

// PageRequest is the shared cursor pagination input.
type PageRequest struct {
	Cursor string
	Limit  int
	Order  string
}

// Page is the shared cursor pagination output.
//
// NextCursor is opaque to clients. A caller that wants a stable page across concurrent writes
// passes the returned cursor back unchanged.
type Page struct {
	NextCursor string
	HasMore    bool
	Limit      int
}

// ListResult combines items with their page metadata for every list operation.
type ListResult[T any] struct {
	Items []T
	Page  Page
}

// IdempotentResult marks a mutation that may have been replayed.
//
// Replayed is true when the stored response for the same idempotency key and body was
// returned instead of performing the mutation again. Adapters surface it as the
// Idempotency-Replayed header; the service never silently performs the work twice.
type IdempotentResult[T any] struct {
	Value    T
	Replayed bool
}

// ProfileService owns account profile and rendering preferences.
//
// Every method authorizes server-side. A user may always read and update their own profile;
// an Owner/Admin may manage accounts only within their existing scope.
type ProfileService interface {
	// GetProfile returns the caller's profile.
	GetProfile(ctx context.Context, actor Actor) (domain.Profile, error)
	// GetProfileFor returns another account's profile when the caller is authorized.
	GetProfileFor(ctx context.Context, actor Actor, userID domain.UserID) (domain.Profile, error)
	// UpdatePreferences applies a partial preference patch to the caller's profile.
	// Omitted fields are unchanged; locale and time zone are updated independently.
	UpdatePreferences(ctx context.Context, actor Actor, patch domain.PreferencePatch) (domain.Profile, error)
	// ResolveLocale returns the locale used for rendering this session, applying the
	// documented priority: explicit preference, saved preference, accepted tags, fallback.
	ResolveLocale(ctx context.Context, actor Actor) (string, error)
}

// NodeService owns node inventory and lifecycle.
type NodeService interface {
	ListNodes(ctx context.Context, actor Actor, filter NodeFilter, page PageRequest) (ListResult[domain.Node], error)
	GetNode(ctx context.Context, actor Actor, id domain.NodeID) (domain.Node, error)
	CreateNode(ctx context.Context, actor Actor, input NodeCreateInput) (IdempotentResult[domain.Node], error)
	UpdateNodeMetadata(ctx context.Context, actor Actor, id domain.NodeID, patch NodeMetadataPatch) (domain.Node, error)
	// TransitionNode applies one documented lifecycle trigger. It rejects an undocumented
	// transition with ErrStateTransition; there is no method that accepts a target state.
	TransitionNode(ctx context.Context, actor Actor, id domain.NodeID, trigger string, reason string) (domain.Node, error)
	RetireNode(ctx context.Context, actor Actor, id domain.NodeID, idempotencyKey string) error
}

// NodeFilter is the declared node list filter. Free-form query languages are intentionally
// absent so filtering cannot become an injection surface.
type NodeFilter struct {
	Statuses    []domain.NodeStatus
	NodeGroupID *domain.NodeGroupID
	Query       string
	From        *domain.Timestamp
	To          *domain.Timestamp
}

// NodeCreateInput is the node creation payload after adapter validation.
type NodeCreateInput struct {
	DisplayName    string
	Hostname       string
	NodeGroupID    *domain.NodeGroupID
	Tags           []string
	IdempotencyKey string
}

// NodeMetadataPatch is a metadata-only patch. It has no status field by construction.
type NodeMetadataPatch struct {
	DisplayName *string
	NodeGroupID **domain.NodeGroupID
	Tags        *[]string
}

// NodeGroupService owns node grouping.
type NodeGroupService interface {
	ListNodeGroups(ctx context.Context, actor Actor, page PageRequest) (ListResult[domain.NodeGroup], error)
	GetNodeGroup(ctx context.Context, actor Actor, id domain.NodeGroupID) (domain.NodeGroup, error)
	CreateNodeGroup(ctx context.Context, actor Actor, input NodeGroupCreateInput) (IdempotentResult[domain.NodeGroup], error)
	ArchiveNodeGroup(ctx context.Context, actor Actor, id domain.NodeGroupID, idempotencyKey string) error
}

// NodeGroupCreateInput is the node group creation payload.
type NodeGroupCreateInput struct {
	Name           string
	Description    string
	ParentGroupID  *domain.NodeGroupID
	IdempotencyKey string
}

// AgentService owns Agent identity, enrollment and capability lifecycle.
type AgentService interface {
	ListAgents(ctx context.Context, actor Actor, filter AgentFilter, page PageRequest) (ListResult[domain.AgentIdentity], error)
	GetAgent(ctx context.Context, actor Actor, id domain.AgentIdentityID) (domain.AgentIdentity, error)
	// CreateEnrollment issues a one-time bootstrap. The plaintext token is returned once and
	// never stored, logged or audited.
	CreateEnrollment(ctx context.Context, actor Actor, input EnrollmentInput) (IdempotentResult[EnrollmentIssued], error)
	// CompleteEnrollment consumes a one-time bootstrap token. A consumed, expired or revoked
	// token fails instead of re-enrolling.
	CompleteEnrollment(ctx context.Context, input EnrollmentCompletion) (EnrollmentIssued2, error)
	// RotateCredential replaces the Agent signing key after proof of possession. It returns
	// the accepted identity plus the old fingerprint and the end of the dual-key overlap.
	RotateCredential(ctx context.Context, actor Actor, id domain.AgentIdentityID, input CredentialRotation) (IdempotentResult[CredentialRotationResult], error)
	// RevokeAgent is immediate and terminal. Pending tasks are cancelled and running tasks
	// stop at safe checkpoints.
	RevokeAgent(ctx context.Context, actor Actor, id domain.AgentIdentityID, reasonCode string, reasonNote string) (IdempotentResult[domain.AgentIdentity], error)
	// RevokeEnrollment revokes an unused bootstrap token. A consumed or expired record is
	// rejected; an already-revoked record is returned idempotently.
	RevokeEnrollment(ctx context.Context, actor Actor, id domain.EnrollmentID) (domain.Enrollment, error)
	ListCapabilities(ctx context.Context, actor Actor, id domain.AgentIdentityID) (CapabilityView, error)
	AgentGrants(ctx context.Context, actor Actor, id domain.AgentIdentityID) (GrantSnapshot, error)
	ReplaceGrants(ctx context.Context, actor Actor, id domain.AgentIdentityID, input AgentGrantInput, expected int64) (IdempotentResult[GrantSnapshot], error)
	// SetCapabilities replaces the Agent's granted capability families. It is a separate action
	// from permission grants because a capability decides which fixed task types the Agent may
	// claim, not which human permission it holds. Mutating lifecycle capabilities are therefore
	// never granted by enrollment; an authorized operator must add them explicitly.
	SetCapabilities(ctx context.Context, actor Actor, id domain.AgentIdentityID, capabilities []domain.AgentCapability) (CapabilityView, error)
}

// UserScopeSnapshot reports stored scopes, without descendant expansion.
type UserScopeSnapshot struct {
	UserID  domain.UserID
	Version int64
	Scopes  []domain.ResourceScope
}

// GrantSnapshot contains only the stored ceilings. Never include capability
// constraints, enrollment secrets or the request key in a replay record.
type GrantSnapshot struct {
	AgentID             domain.AgentIdentityID
	Version             int64
	PermissionsExplicit bool
	ScopesExplicit      bool
	Permissions         []domain.Permission
	Scopes              []domain.ResourceScope
}

// AgentGrantInput narrows an Agent's own permission and resource scope.
// A nil slice leaves that snapshot untouched. A non-nil empty slice clears it.
//
// The values are a snapshot, not a reference to a role: a later permission increase on the
// owning account must not silently widen an existing Agent. The service intersects the requested
// values with the caller's permissions and the owning user's current grants before storing them.
type AgentGrantInput struct {
	Permissions    []domain.Permission
	Scopes         []domain.ResourceScope
	IdempotencyKey string
}

// AgentFilter is the declared agent list filter.
type AgentFilter struct {
	Statuses []domain.AgentIdentityStatus
	NodeID   *domain.NodeID
}

// EnrollmentInput is a one-time enrollment issuance request.
type EnrollmentInput struct {
	NodeID           domain.NodeID
	ExpiresInSeconds domain.Seconds
	Note             string
	IdempotencyKey   string
}

// EnrollmentIssued carries the one-time bootstrap token exactly once.
type EnrollmentIssued struct {
	Enrollment domain.Enrollment
	// BootstrapToken is secret material. It must be returned to the caller and never logged,
	// audited, cached or persisted.
	BootstrapToken string
}

// EnrollmentCompletion is the Agent-side enrollment submission.
type EnrollmentCompletion struct {
	BootstrapToken   string
	PublicKey        string
	KeyAlgorithm     domain.AgentKeyAlgorithm
	AgentVersion     string
	ReportedHostname string
	ReportedPlatform domain.PlatformInfo
}

// EnrollmentIssued2 is the enrollment result: the activated identity and its node.
type EnrollmentIssued2 struct {
	Agent domain.AgentIdentity
	Node  domain.Node
}

// CredentialRotation is a key rotation request with proof of possession.
type CredentialRotation struct {
	CurrentKeySignature string
	NewPublicKey        string
	NewKeyAlgorithm     domain.AgentKeyAlgorithm
	// RequestedRotationAt is the signed instant. It is required: the Agent signs the exact
	// value it sent, and the Control Plane rejects a proof outside its bounded freshness window.
	RequestedRotationAt domain.Timestamp
	IdempotencyKey      string
}

// CredentialRotationResult is the accepted rotation and its overlap deadline.
type CredentialRotationResult struct {
	Agent                 domain.AgentIdentity
	SupersededFingerprint string
	OverlapUntil          domain.Timestamp
}

// CapabilityView is an Agent's granted capabilities plus the effective scope after the
// owning user's ceiling applies.
type CapabilityView struct {
	AgentID              domain.AgentIdentityID
	Capabilities         []domain.AgentCapability
	EffectivePermissions []domain.Permission
	EffectiveScope       []domain.ResourceScope
	// GrantedAt is the identity's enrollment instant. The baseline capability rows do
	// not carry a per-kind grant time yet (#31 owns that history), so the UI shows the
	// identity creation time instead of a fabricated one.
	GrantedAt domain.Timestamp
}

// TelemetryService owns metric and event ingestion.
//
// Ingestion is at-least-once: a replayed batch is acknowledged idempotently and acknowledged
// data may be deleted locally by the Agent, which is the only safe deletion signal.
type TelemetryService interface {
	SubmitMetricBatch(ctx context.Context, actor Actor, batch domain.MetricBatch) (domain.MetricBatchAck, error)
	SubmitEvents(ctx context.Context, actor Actor, report domain.EventReport) (domain.EventReportAck, error)
	SubmitInventory(ctx context.Context, actor Actor, report domain.InventoryReport) (domain.InventoryAck, error)
	ListEvents(ctx context.Context, actor Actor, filter EventFilter, page PageRequest) (ListResult[domain.Event], error)
	// ListMetricAggregates reads one node's stored rollups by
	// (node, series_key, labels, window_end). It is the internal authorized read path for
	// aggregated dimensions; the public human REST route calls ListNodeMetrics instead so it
	// never exposes the internal keyset cursor. The labels filter is nil for any dimension set
	// and non-nil for an exact label map.
	ListMetricAggregates(ctx context.Context, actor Actor, filter MetricAggregateFilter, page PageRequest) (ListResult[domain.MetricAggregate], error)
	// ListNodeMetrics is the public human-only metrics query path. It resolves the first
	// request's closed UTC window (default latest hour), binds a bounded ephemeral cursor
	// handle to the caller, node, filters, order and resolved interval, and never exposes
	// the internal keyset cursor. Agent and MCP credentials are refused.
	ListNodeMetrics(ctx context.Context, actor Actor, filter MetricAggregateFilter, page PageRequest) (ListResult[domain.MetricAggregate], error)
	// ListResources reads back the current resource inventory an Agent reported.
	//
	// It is the authorized read half of discovery: REST, MCP and the CLI call this one method,
	// so a node's collected systemd units are verifiable without a second implementation per
	// transport. The scope check is a service-side predicate, never a filter an adapter applies.
	//
	// This is not the Resource Graph (#40/#41). It answers "what does the current snapshot say
	// this node has" and exposes no relationships; graph queries stay with their owner.
	ListResources(ctx context.Context, actor Actor, filter ResourceFilter, page PageRequest) (ListResult[domain.Resource], error)
	// RequestBaselineReset records an administrator request to clear one node's learned
	// anomaly baselines and returns the opaque token the Agent will observe. Authorization is
	// the existing nodes.write permission plus the node's scope.
	RequestBaselineReset(ctx context.Context, actor Actor, nodeID domain.NodeID) (string, error)
	// BaselineResetToken returns the latest reset token for the calling Agent. The Agent
	// configuration adapter places it on the response, including a conditional 304.
	BaselineResetToken(ctx context.Context, actor Actor) (string, error)
}

// ResourceFilter is the declared resource list filter.
type ResourceFilter struct {
	// Kinds restricts the read to declared resource kinds, for example systemd_unit.
	Kinds  []domain.ResourceKind
	NodeID *domain.NodeID
}

// MetricAggregateFilter is the declared aggregate read filter.
type MetricAggregateFilter struct {
	// NodeID is required: an aggregate read is always node-scoped.
	NodeID    domain.NodeID
	SeriesKey string
	// Labels nil means any label set; a non-nil map (including an empty map) matches that
	// exact dimension set.
	Labels map[string]string
	// WindowEnd exact-matches one window end when set.
	WindowEnd *domain.Timestamp
	// WindowEndFrom and WindowEndTo select a closed interval instead of an exact end.
	WindowEndFrom *domain.Timestamp
	WindowEndTo   *domain.Timestamp
}

// HeartbeatService owns Agent liveness ingestion and the missing-heartbeat sweep.
//
// The sweep is a system action rather than a caller-scoped read: it reconciles stored
// last-heartbeat instants with the configured unstable/offline thresholds and records one
// event per real transition. It is idempotent, so running it on every Control Plane tick is
// safe even when several instances would overlap.
type HeartbeatService interface {
	SubmitHeartbeat(ctx context.Context, actor Actor, heartbeat domain.Heartbeat) (domain.HeartbeatAck, error)
	// EvaluateConnectivity evaluates every known Agent and applies the transitions whose
	// thresholds have passed at now. It returns only the transitions it actually applied.
	EvaluateConnectivity(ctx context.Context, now domain.Timestamp) ([]domain.ConnectivityTransition, error)
}

// DiscoveryService owns the human decisions about discovered Compose projects (#17).
//
// Discovery itself happens on the node; this service only reads the decided state and records
// a new decision. That split is deliberate: an Agent report is untrusted data, while a decision
// belongs to a named operator and must survive every subsequent observation.
//
// Every mutating method takes a trigger, never a target state, so the lifecycle resolves the
// single legal outcome and a caller cannot write an arbitrary state.
type DiscoveryService interface {
	// ListDecisions returns the decided projects for one node. A project with no decision is
	// `discovered` and does not appear; the caller combines this list with the observed
	// resources so an unreviewed project is still visible.
	ListDecisions(ctx context.Context, actor Actor, node domain.NodeID) ([]domain.DiscoveryDecision, error)
	// GetDecision returns one project's decision, defaulting to `discovered`.
	GetDecision(ctx context.Context, actor Actor, node domain.NodeID, project string) (domain.DiscoveryDecision, error)
	// ApplyTransition applies one declared discovery trigger to a project. An Agent principal
	// is refused: only a user can decide what an observation means.
	ApplyTransition(ctx context.Context, actor Actor, node domain.NodeID, project string, trigger string) (domain.DiscoveryDecision, error)
	// ListCollectors returns the reported availability of one node's collectors.
	//
	// The distinct states are the point: an operator must be able to see that Docker is not
	// installed, that the account may not read the socket, or that a deployment restricted
	// it, instead of inferring "no containers" from an empty inventory.
	ListCollectors(ctx context.Context, actor Actor, node domain.NodeID) ([]domain.CollectorStatus, error)
}

// WatchtowerService owns the Watchtower observation read surface (#23).
//
// The Agent observes its own Watchtower instance and reports structured events; ingestion
// projects the current availability, the instance inventory and the update correlations. This
// service reads that projection under the caller's node scope. It has no method that pulls an
// image, restarts a container or changes a Watchtower setting: observation is the whole surface.
type WatchtowerService interface {
	// GetStatus returns one node's current Watchtower availability. A node that has not
	// reported returns not_found, which is different from a reported `not_installed`.
	GetStatus(ctx context.Context, actor Actor, nodeID domain.NodeID) (domain.WatchtowerStatus, error)
	// ListInstances returns the current Watchtower instance inventory of one node.
	ListInstances(ctx context.Context, actor Actor, nodeID domain.NodeID) ([]domain.WatchtowerInstance, error)
	// ListUpdates returns one page of correlated container updates.
	ListUpdates(ctx context.Context, actor Actor, filter WatchtowerFilter, page PageRequest) (ListResult[domain.WatchtowerUpdate], error)
}

// WatchtowerFilter is the declared Watchtower update list filter.
type WatchtowerFilter struct {
	NodeID              *domain.NodeID
	Outcome             string
	ContainerResourceID string
}

// DriftService owns the configuration-drift read surface (#22).
//
// The Agent detects drift and reports it as an event; this service reads the Control Plane's
// projection of those events under the caller's scope. There is no method that can create or
// resolve drift here: an expected rollout is adopted on the node, and an operator confirmation is
// a future plan/approval action (#25), not a read-side mutation.
type DriftService interface {
	// ListDrifts returns one page of current drift records.
	ListDrifts(ctx context.Context, actor Actor, filter DriftFilter, page PageRequest) (ListResult[domain.DriftRecord], error)
	// SummarizeDrifts returns counts grouped by kind, state and classification.
	SummarizeDrifts(ctx context.Context, actor Actor, filter DriftFilter) ([]domain.DriftSummary, error)
	// GetDrift returns one resource's current drift record.
	GetDrift(ctx context.Context, actor Actor, nodeID domain.NodeID, kind string, resourceKey string) (domain.DriftRecord, error)
}

// DriftFilter is the declared configuration-drift list filter.
//
// There is no free-form query language: each field is a closed set or an exact identifier, so a
// filter cannot become an injection surface.
type DriftFilter struct {
	NodeID          *domain.NodeID
	Kinds           []string
	States          []domain.DriftState
	Classifications []string
	ResourceKey     string
}

// LogService owns bounded log access (Issue #19).
//
// A query is an interactive read, never a collection stream. The service authorizes the node
// scope, enforces the line, byte, time-window, lease and concurrency bounds, redacts credential
// shapes and records an audit event. Content is held only in memory for the life of the
// request and is never written to SQLite.
type LogService interface {
	// Query returns one bounded excerpt.
	Query(ctx context.Context, actor Actor, nodeID domain.NodeID, input LogQueryInput) (domain.LogResult, error)
	// Stream opens a live bounded stream. The caller must Close it; a client disconnect is
	// what ends the underlying Agent read.
	Stream(ctx context.Context, actor Actor, nodeID domain.NodeID, input LogQueryInput) (LogStream, error)
	// ListSources returns the registered file sources of one node.
	ListSources(ctx context.Context, actor Actor, nodeID domain.NodeID) ([]domain.LogSource, error)
	// CreateSource registers a file path. Registration is a write and requires nodes.write.
	CreateSource(ctx context.Context, actor Actor, nodeID domain.NodeID, input LogSourceCreateInput) (IdempotentResult[domain.LogSource], error)
	// DeleteSource removes a registration.
	DeleteSource(ctx context.Context, actor Actor, nodeID domain.NodeID, sourceID string, idempotencyKey string) error
	// ClaimLogRequest is the Agent surface. The authenticated Agent is the only principal
	// allowed to claim work, and only work addressed to it.
	ClaimLogRequest(ctx context.Context, actor Actor) (*domain.LogRequest, error)
	// SubmitLogChunk delivers one idempotent chunk. canceled tells the Agent to stop reading.
	SubmitLogChunk(ctx context.Context, actor Actor, requestID string, input LogChunkInput) (LogChunkAck, error)
}

// LogQueryInput is one adapter request after decoding.
type LogQueryInput struct {
	Source   domain.LogSourceKind
	Target   string
	SourceID string
	Lines    int
	Since    *domain.Timestamp
	Until    *domain.Timestamp
	MaxBytes int
}

// LogSourceCreateInput registers one file path.
type LogSourceCreateInput struct {
	Kind           domain.LogSourceKind
	Target         string
	DisplayName    string
	IdempotencyKey string
}

// LogChunkInput is one Agent delivery.
type LogChunkInput struct {
	Sequence  int64
	Lines     []domain.LogLine
	Done      bool
	Truncated bool
	Reason    string
	// Failure is a stable code when the Agent could not read the source. Empty means the
	// read ended normally.
	Failure string
}

// LogChunkAck tells the Agent whether to continue.
type LogChunkAck struct {
	Accepted   bool
	Canceled   bool
	RetryAfter domain.Seconds
}

// LogStream is one live stream handle.
//
// Lines is closed when the stream ends; Err reports why after Done is closed. Close is
// idempotent and releases the per-principal slot and the Agent lease immediately, which is
// the difference between "the browser closed the tab" and "the Agent keeps reading until the
// maximum lifetime".
type LogStream interface {
	Lines() <-chan domain.LogLine
	Done() <-chan struct{}
	// Err reports why the stream ended. A nil error means it completed normally.
	Err() error
	// Truncated reports whether a line, byte or time bound ended the stream early.
	Truncated() bool
	// Reason is a stable, content-free close reason for a WebSocket error frame.
	Reason() string
	Close()
}

// EventFilter is the declared event list filter.
type EventFilter struct {
	Severities []domain.Severity
	NodeID     *domain.NodeID
	From       *domain.Timestamp
	To         *domain.Timestamp
}

// NotificationService owns durable event notification delivery.
//
// Process is a system action: it observes committed events, aggregates repeats into one alert
// episode, renders a localized message and delivers it through the configured adapter. It never
// runs inside ingestion, so a notifier outage cannot delay or fail an Agent report.
//
// The query methods are the operator surface for failure inspection. They are deny-by-default
// until #9/#30 mount a route and #31 resolves group/resource scopes; the service never widens the
// caller's scope on its own.
type NotificationService interface {
	Process(ctx context.Context, now domain.Timestamp) (domain.NotificationProcessResult, error)
	ListNotifications(ctx context.Context, actor Actor, filter domain.NotificationFilter, page PageRequest) (ListResult[domain.Notification], error)
	Status(ctx context.Context, actor Actor) (domain.NotificationStatus, error)
	DeliveryAttempts(ctx context.Context, actor Actor, notificationID string) ([]domain.NotificationAttempt, error)
}

// HealthcheckService owns Healthchecks.io bindings and task check-ins (Issue #27).
//
// Process is a system action: it reconciles disabled nodes and delivers due check-ins. A task
// transition only enqueues a local row, so an external outage cannot fail or delay the Task
// Engine. The query and mutation methods are deny-by-default until a future contract adds a route;
// the service never widens the caller's node scope on its own.
type HealthcheckService interface {
	CreateCheck(ctx context.Context, actor Actor, input domain.HealthcheckCreateInput) (domain.HealthcheckBinding, error)
	BindCheck(ctx context.Context, actor Actor, input domain.HealthcheckBindInput) (domain.HealthcheckBinding, error)
	Pause(ctx context.Context, actor Actor, bindingID string) (domain.HealthcheckBinding, error)
	Unbind(ctx context.Context, actor Actor, bindingID string) (domain.HealthcheckBinding, error)
	ListBindings(ctx context.Context, actor Actor, nodeID *domain.NodeID) ([]domain.HealthcheckBinding, error)
	ListPings(ctx context.Context, actor Actor, bindingID string, limit int) ([]domain.HealthcheckPing, error)
	Status(ctx context.Context, actor Actor) (domain.HealthcheckStatus, error)
	Process(ctx context.Context, now domain.Timestamp) (domain.HealthcheckProcessResult, error)
}

// PolicyService owns collection policy and its revision history.
type PolicyService interface {
	ListCollectionPolicies(ctx context.Context, actor Actor, scope FilterScope, page PageRequest) (ListResult[domain.CollectionPolicy], error)
	GetCollectionPolicy(ctx context.Context, actor Actor, id string) (domain.CollectionPolicy, error)
	CreateCollectionPolicy(ctx context.Context, actor Actor, input CollectionPolicyInput) (IdempotentResult[domain.CollectionPolicy], error)
	// ReviseCollectionPolicy creates a new immutable revision. Existing revisions are never
	// rewritten, which is what keeps evidence and audit references meaningful.
	ReviseCollectionPolicy(ctx context.Context, actor Actor, id string, input CollectionPolicyInput) (domain.CollectionPolicy, error)
	// EffectivePolicyForNode resolves node > group > global precedence server-side so an
	// Agent never merges policy locally.
	EffectivePolicyForNode(ctx context.Context, actor Actor, nodeID domain.NodeID) (domain.EffectiveCollectionPolicy, error)
}

// AgentConfigService owns the effective configuration revision an Agent fetches.
//
// The frozen OpenAPI defines GET /api/v1/agent/config and AgentConfigSnapshot, but no
// application-service method existed for it. This interface is additive and does not
// redefine the contract: the adapter maps it onto AgentConfigSnapshot, and the Agent
// validates the mapped revision locally before accepting it.
//
// The effective collection policy is resolved here, server-side, so an Agent never merges
// global, node-group and node policies itself.
type AgentConfigService interface {
	// GetAgentConfig returns the configuration for the calling Agent. When ifNoneMatch
	// equals the current revision's ETag, notModified is true and the caller must answer
	// 304 without a body.
	GetAgentConfig(ctx context.Context, actor Actor, ifNoneMatch string) (config AgentConfig, notModified bool, err error)
}

// AgentConfig is one effective Agent configuration revision.
//
// It carries the contract fields plus the resolved policy and the runtime limits. ETag is
// stable for a given Revision and content; GeneratedAt is provenance, not the acceptance
// instant.
type AgentConfig struct {
	Revision            int64
	ETag                string
	GeneratedAt         domain.Timestamp
	HeartbeatInterval   domain.Seconds
	TaskPollInterval    *domain.Seconds
	Policy              domain.EffectiveCollectionPolicy
	EnabledCapabilities []domain.AgentCapabilityKind
	Limits              AgentRuntimeLimits
}

// AgentRuntimeLimits are the hard caps the Agent enforces locally.
type AgentRuntimeLimits struct {
	OfflineBufferRetentionHours int
	OfflineBufferMaxBytes       int64
	MaxLogLinesPerRequest       int
}

// FilterScope narrows a policy list by scope kind.
type FilterScope struct {
	Scope   *domain.CollectionPolicyScope
	ScopeID *string
}

// CollectionPolicyInput is the policy content of one revision.
type CollectionPolicyInput struct {
	Name             string
	Scope            domain.CollectionPolicyScope
	ScopeID          *string
	Categories       []domain.MetricCategory
	Sampling         domain.SamplingPolicy
	Upload           domain.UploadPolicy
	AnomalyDetection *domain.AnomalyPolicy
	IdempotencyKey   string
}

// TaskService is the read and control surface of the durable task engine.
//
// Task creation happens through PlanService: every write path is plan-first, so no operation
// can skip Dry Run, impact analysis or approval.
type TaskService interface {
	ListTasks(ctx context.Context, actor Actor, filter TaskFilter, page PageRequest) (ListResult[domain.Task], error)
	GetTask(ctx context.Context, actor Actor, id domain.TaskID) (domain.Task, error)
	// CancelTask stops a task at a safe checkpoint. A terminal task fails with
	// ErrTaskNotCancellable instead of being silently ignored.
	CancelTask(ctx context.Context, actor Actor, id domain.TaskID, reason CancellationReason) (TaskCancellation, error)
	// ClaimTask is the Agent long poll. An expired lease returns the task to a claimable
	// state; it never marks a task failed.
	ClaimTask(ctx context.Context, actor Actor, input ClaimInput) (TaskClaim, error)
	// ReportTaskProgress persists best-effort progress so polling stays authoritative.
	ReportTaskProgress(ctx context.Context, actor Actor, report TaskProgress) (domain.Task, error)
	// ConfirmTaskStep issues one short-lived single-use write permit for a fixed step write.
	ConfirmTaskStep(ctx context.Context, actor Actor, input TaskStepConfirmationRequest) (TaskStepConfirmation, error)
	// ReportTaskResult records an idempotent result. A late or duplicate report never
	// overwrites a terminal state, and an uncertain outcome is stored as unknown.
	ReportTaskResult(ctx context.Context, actor Actor, report TaskResultReport) (domain.Task, error)
	// ReconcileUnknownIdempotent resolves an unknown outcome with a required idempotency key.
	// Repeating the same key with the same content replays the stored decision; different
	// content returns idempotency_conflict.
	ReconcileUnknownIdempotent(ctx context.Context, actor Actor, taskID domain.TaskID, resolution ReconciliationResolution) (IdempotentResult[domain.Task], error)
	// ListReconciliations returns the append-only automatic and manual reconciliation ledger
	// for one task after human read authorization and target-scope checks.
	ListReconciliations(ctx context.Context, actor Actor, taskID domain.TaskID) ([]domain.ReconciliationRecord, error)
	// ClaimUnknownObservations atomically claims bounded read-only observation requests for the
	// authenticated Agent; it never authorizes a write.
	ClaimUnknownObservations(ctx context.Context, actor Actor, agentID domain.AgentIdentityID) ([]domain.UnknownObservation, error)
	// ReportUnknownObservation stores one terminal read-only result after binding, ownership,
	// expiry and duplicate checks. Observations never change task state.
	ReportUnknownObservation(ctx context.Context, actor Actor, observationID string, result ObservationResult) (ObservationAck, error)
}

// ObservationResult is the Agent-submitted read-only observation result for one request.
type ObservationResult struct {
	RequestID       string
	TaskID          domain.TaskID
	Attempt         int
	PlanFingerprint string
	NodeID          domain.NodeID
	AgentID         domain.AgentIdentityID
	Status          string
	Findings        []domain.ObservationFinding
	ErrorCode       string
	ObservedAt      domain.Timestamp
}

// ObservationAck reports whether a result was stored or replayed as an exact duplicate.
type ObservationAck struct {
	Accepted   bool
	Duplicate  bool
	Status     string
	ServerTime domain.Timestamp
}

// OperationService owns the fixed, allowlisted lifecycle operations of Issue #21.
//
// It is a thin application-service layer over PlanService and TaskService, not a second task
// pipeline: it validates the operation catalogue, resolves the exact observed targets and then
// calls the same CreatePlan/SubmitTask methods REST uses. That is what makes an MCP operation and
// a REST plan share one approval binding and one audit chain.
type OperationService interface {
	// PlanAction creates a Dry Run plan for one controlled operation against observed resources
	// on one node. It never executes anything and never approves its own plan.
	PlanAction(ctx context.Context, actor Actor, input ActionPlanInput) (IdempotentResult[domain.Plan], error)
	// ExecuteApprovedAction binds an already approved operation plan to its single execution
	// task. It rechecks the operation catalogue and executes no plan that is not approved.
	ExecuteApprovedAction(ctx context.Context, actor Actor, planID domain.PlanID, expectedFingerprint string, idempotencyKey string) (IdempotentResult[domain.Task], error)
}

// ActionPlanInput is one controlled-operation Dry Run request.
//
// Targets are `resource` scopes for containers, Compose services or systemd units. The node is
// separate because the Agent claim has to see an explicit node target; a resource id alone cannot
// authorize execution on a node.
type ActionPlanInput struct {
	Operation      string
	NodeID         domain.NodeID
	Targets        []domain.ResourceScope
	IdempotencyKey string
}

// TaskFilter is the declared task list filter.
type TaskFilter struct {
	Statuses []domain.TaskStatus
	NodeID   *domain.NodeID
	From     *domain.Timestamp
	To       *domain.Timestamp
}

// CancellationReason is a stable code plus an optional operator note.
type CancellationReason struct {
	Code string
	Note string
}

// ClaimInput is an Agent task claim request.
type ClaimInput struct {
	AgentID               domain.AgentIdentityID
	WaitSeconds           domain.Seconds
	SupportedCapabilities []domain.AgentCapabilityKind
	ConfigRevision        int64

	// SignedPoll binds the HTTP poll to the authenticated grant snapshot.
	SignedPoll bool
}

// TaskProgress is an Agent progress report.
type TaskProgress struct {
	TaskID        domain.TaskID
	AgentID       domain.AgentIdentityID
	Attempt       int
	Progress      float64
	CurrentStepID string
	Steps         []domain.TaskStep
	ReportedAt    domain.Timestamp
}

// TaskResultReport is an Agent result report.
type TaskResultReport struct {
	TaskID     domain.TaskID
	AgentID    domain.AgentIdentityID
	Attempt    int
	Result     domain.TaskResult
	Steps      []domain.TaskStep
	ReportedAt domain.Timestamp
}

// TaskStepConfirmationRequest binds one write permit to the frozen step and resource set.
type TaskStepConfirmationRequest struct {
	TaskID            domain.TaskID
	StepID            string
	AgentID           domain.AgentIdentityID
	Attempt           int
	Operation         string
	ParametersHash    string
	PlanFingerprint   string
	PlanBindingDigest string
	SubOperation      int
	ResourceIDs       []domain.ResourceID
}

// TaskStepConfirmation is the one-time permit issued for one fixed step write.
type TaskStepConfirmation struct {
	ConfirmationID string
	BindingDigest  string
	ExpiresAt      domain.Timestamp
	AuditID        string
}

// TaskClaim is the result of one claim attempt. An empty Task with a zero ServerTime means the
// long poll elapsed. Refusals counts the candidates that were considered and refused, keyed by the
// stable claim reason, so an Agent that keeps polling against work it can never run produces a
// diagnosable log instead of silence.
type TaskClaim struct {
	Task        *domain.Task
	ServerTime  domain.Timestamp
	Attempt     int
	LeaseExpiry domain.Timestamp
	Refusals    map[string]int

	// EndPoll prevents another scan when this signed request cannot receive work.
	EndPoll bool
}

// TaskCancellation is the recorded decision for one cancellation request.
type TaskCancellation struct {
	Task            domain.Task
	StopRequestedAt *domain.Timestamp
	AlreadyInEffect bool
}

// TaskEngineService is the operational surface of the durable task engine.
//
// It is separate from TaskService on purpose: TaskService is the frozen contract's read/control
// surface, while these methods exist for the scheduler, the Agent transport and dashboards that
// need lease, attempt and bounded-log visibility without redefining task states.
type TaskEngineService interface {
	// ExpireLeases returns every task whose lease lapsed to a claimable or terminal state.
	ExpireLeases(ctx context.Context, now domain.Timestamp) ([]domain.Task, error)
	// ExpireDueTasks moves tasks past their TTL to expired.
	ExpireDueTasks(ctx context.Context, now domain.Timestamp) ([]domain.Task, error)
	// CancelOnPermissionRevocation cancels or stops every task an Agent holds.
	CancelOnPermissionRevocation(ctx context.Context, agentID domain.AgentIdentityID, reason string) (int, error)
	// StartExecution moves a claimed task to running.
	StartExecution(ctx context.Context, actor Actor, id domain.TaskID, attempt int) (domain.Task, error)
	// TaskAttempts returns the lease history of one task.
	TaskAttempts(ctx context.Context, actor Actor, id domain.TaskID) ([]TaskAttempt, error)
	// Now reports the service clock so a scheduler passes one instant to a sweep.
	Now() domain.Timestamp
}

// TaskAttempt is one stored claim record exposed to operators.
type TaskAttempt struct {
	Attempt        int
	AgentID        domain.AgentIdentityID
	ClaimedAt      domain.Timestamp
	LeaseExpiresAt domain.Timestamp
	FinishedAt     *domain.Timestamp
}

// PlanService owns Dry Run plans and approvals.
//
// All four write-path concerns live together on purpose: generating a plan, approving it,
// binding it to exactly one execution and reconciling an unknown outcome are one workflow,
// and splitting them across adapters is how approval bindings get bypassed.
type PlanService interface {
	// CreatePlan runs a side-effect-free Dry Run and returns an immutable, fingerprinted plan.
	CreatePlan(ctx context.Context, actor Actor, input PlanInput) (IdempotentResult[domain.Plan], error)
	GetPlan(ctx context.Context, actor Actor, id domain.PlanID) (domain.Plan, error)
	// DecideApproval records a decision with fresh MFA step-up and fingerprint binding.
	DecideApproval(ctx context.Context, actor Actor, planID domain.PlanID, decision domain.DecisionRequest) (domain.Approval, error)
	// SubmitTask binds an approved plan to its single execution task. A duplicate submission
	// returns the original task instead of creating a second one.
	SubmitTask(ctx context.Context, actor Actor, planID domain.PlanID, expectedFingerprint string, idempotencyKey string) (IdempotentResult[domain.Task], error)
	// ReconcileUnknown resolves an unknown outcome against observed state. Reconciling is the
	// only way out of unknown: the service never retries a non-idempotent operation blindly.
	ReconcileUnknown(ctx context.Context, actor Actor, taskID domain.TaskID, resolution ReconciliationResolution) (domain.Task, error)
	// GrantEmergencyOverride applies the one-time Owner override to a Critical plan blocked by
	// uncertain relationships, bound to the exact plan and fingerprint.
	GrantEmergencyOverride(ctx context.Context, actor Actor, planID domain.PlanID, override domain.EmergencyOverride) (domain.Approval, error)
	// RevokeApproval withdraws a granted approval before its plan is bound to an execution. The
	// plan is invalidated and the revocation is audited; a bound plan must be cancelled through
	// the task surface instead.
	RevokeApproval(ctx context.Context, actor Actor, planID domain.PlanID, reason string) (domain.Approval, error)
}

// PackageService owns package-update state and upgrade plan generation (#24).
//
// Detection happens on the Agent; this service reads the Control Plane's current projection and
// turns it into a #25 plan. It never executes a package command and never approves its own plan:
// the plan carries the normal risk/approval requirements.
type PackageService interface {
	// GetPackageUpdates returns the current package-update state for one node.
	GetPackageUpdates(ctx context.Context, actor Actor, nodeID domain.NodeID) (domain.PackageUpdateState, error)
	// CreateUpgradePlan converts the current snapshot into an immutable plan. The plan's package
	// targets resolve against the inventory snapshot and its step binds the exact package set.
	CreateUpgradePlan(ctx context.Context, actor Actor, input PackagePlanInput) (IdempotentResult[domain.Plan], error)
}

// PackagePlanInput selects the updates one upgrade plan covers.
type PackagePlanInput struct {
	// NodeID is required.
	NodeID domain.NodeID
	// SecurityOnly restricts the plan to security updates.
	SecurityOnly bool
	// PackageNames, when non-empty, restricts the plan to these exact package names.
	PackageNames []string
	// IdempotencyKey makes a retried create return the original plan.
	IdempotencyKey string
}

// PlanInput is a Dry Run request with fixed typed operations.
type PlanInput struct {
	TaskType       string
	Targets        []domain.ResourceScope
	Steps          []PlanStepInput
	Parameters     map[string]any
	IdempotencyKey string
	// Impact is a planner-owned Dry Run snapshot. Nil asks the plan service to capture the #41
	// Resource Graph analysis for the target set; a package plan supplies the package/node impact
	// it observed because a graph re-analysis cannot reconstruct that resource list. Either value
	// is content-bound by the fingerprint.
	Impact *domain.ImpactSnapshot
}

// PlanStepInput is one declarative step request.
type PlanStepInput struct {
	StepID        string
	Operation     string
	DependsOn     []string
	FailurePolicy domain.TaskStepFailurePolicy
	Parameters    map[string]any
}

// ReconciliationResolution is an evidence-backed resolution of an unknown outcome.
//
// The four confirmed outcomes map onto the contract's four declared `unknown` edges;
// `unknown` maps to the explicit `unresolved` decision, which records that a human looked and
// could not confirm and keeps the task `unknown`. `Evidence` is a frozen #44 snapshot of the task
// and `Note` is the operator's reason; both are required.
type ReconciliationResolution struct {
	Outcome        domain.TaskOutcome
	Evidence       string
	Note           string
	IdempotencyKey string
}

// AuditService is the append-only audit interface. Every other service calls it; no module
// writes audit records directly to storage.
type AuditService interface {
	// Record appends an audit event. Redaction runs before persistence, so a secret can never
	// reach the audit store.
	Record(ctx context.Context, event domain.AuditEvent) (domain.AuditEvent, error)
	ListAuditEvents(ctx context.Context, actor Actor, filter AuditFilter, page PageRequest) (ListResult[domain.AuditEvent], error)
}

// AuditIntegrityService exposes the hash-chain, signed-checkpoint and retention operations.
//
// It is separate from AuditService so a module that only appends an audit record does not have
// to implement checkpoint creation in a fake. The concrete service implements both interfaces.
type AuditIntegrityService interface {
	// CreateCheckpoint signs the current chain head. It is idempotent for an unchanged head.
	CreateCheckpoint(ctx context.Context, actor Actor) (domain.AuditCheckpoint, error)
	// VerifyChain recomputes the retained chain and every checkpoint signature.
	VerifyChain(ctx context.Context, actor Actor, options AuditVerificationOptions) (domain.AuditVerificationReport, error)
	// SweepRetention removes complete checkpointed segments whose categories have expired.
	SweepRetention(ctx context.Context, actor Actor, now domain.Timestamp) (domain.AuditRetentionResult, error)
}

// AuditVerificationOptions narrows a read-only verification run.
type AuditVerificationOptions struct {
	// VerifyAnchors asks the configured anchor to re-check every receipt.
	VerifyAnchors bool
	// MaxEvents bounds how many records a single run recomputes. Zero means the service
	// default; a request larger than the hard cap is clamped. Reaching the cap is reported
	// as truncated, never as a broken chain.
	MaxEvents int
}

// AuditFilter is the declared audit list filter.
type AuditFilter struct {
	Action  *string
	Outcome *domain.AuditOutcome
	TaskID  *domain.TaskID
	From    *domain.Timestamp
	To      *domain.Timestamp
}

// EvidenceService owns export metadata, manifests and Legal Hold.
//
// Packaging, redaction, ZIP writing and storage belong to #44–#49. This interface fixes the
// shape those Issues implement so REST, MCP and CLI adapters cannot invent parallel export
// lifecycles or describe the two ZIP formats differently.
type EvidenceService interface {
	ListExports(ctx context.Context, actor Actor, filter ExportFilter, page PageRequest) (ListResult[domain.Export], error)
	GetExport(ctx context.Context, actor Actor, id domain.ExportID) (domain.Export, error)
	// ReadManifest returns the immutable manifest of a completed package.
	ReadManifest(ctx context.Context, actor Actor, id domain.ExportID) (domain.EvidenceManifest, error)
	// ApplyLegalHold preserves a completed package. Owner/Admin only, with a reason.
	ApplyLegalHold(ctx context.Context, actor Actor, id domain.ExportID, reason string) (domain.Export, error)
	// ReleaseLegalHold clears a hold. Requires fresh MFA and a reason; the export stays expired.
	ReleaseLegalHold(ctx context.Context, actor Actor, id domain.ExportID, reason string) (domain.Export, error)
}

// EvidenceSnapshotService owns frozen evidence collection (Issue #44).
//
// It is separate from EvidenceService on purpose. That interface is the export lifecycle: a
// package, its manifest and its Legal Hold, which #46-#49 implement. This one freezes the evidence
// a package is built from. A snapshot is collected once, is immutable, and may be packaged more than
// once, so the two have different lifecycles and different owners.
//
// The frozen contract publishes no snapshot route yet (#3 owns that surface), so no adapter mounts
// this interface. The business half is complete and tested here, following the #18/#22 precedent.
type EvidenceSnapshotService interface {
	// Collect freezes one snapshot of a task's core evidence. It requires the export permission,
	// because collection reads task, approval and audit evidence and prepares it for delivery.
	Collect(ctx context.Context, actor Actor, request EvidenceCollectRequest) (domain.EvidenceSnapshot, error)
	// Get returns one frozen snapshot after authorizing every scope it covers.
	Get(ctx context.Context, actor Actor, id domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error)
	// List returns one scope-filtered page. A task filter outside the caller's scope is refused
	// rather than narrowed, so an empty page cannot be mistaken for "that task has no evidence".
	List(ctx context.Context, actor Actor, filter EvidenceSnapshotFilter,
		page PageRequest) (ListResult[domain.EvidenceSnapshot], error)
	// Verify recomputes the frozen content digest. It reports a mismatch and never repairs it.
	Verify(ctx context.Context, actor Actor, id domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error)
}

// EvidenceCollectRequest is one evidence collection request.
type EvidenceCollectRequest struct {
	// TaskID is the task the evidence documents.
	TaskID domain.TaskID
	// Scope is the coverage the caller asks for. Every identity is authorized against the caller's
	// own resource scope.
	Scope []domain.ResourceScope
	// CutoffAt freezes the evidence window. Zero uses the collection instant.
	CutoffAt domain.Timestamp
}

// EvidenceSnapshotFilter narrows an evidence snapshot list.
type EvidenceSnapshotFilter struct {
	TaskID *domain.TaskID
	From   *domain.Timestamp
	To     *domain.Timestamp
}

// EvidenceRedactionService owns two-stage redaction, attachment decisions and quarantine
// (Issue #45).
//
// It is separate from EvidenceSnapshotService because it answers a different question. That
// interface freezes what the evidence is; this one decides how it may be delivered: which redaction
// profile ran, which attachments may enter a package, which were quarantined, and why.
//
// The frozen contract publishes no redaction route yet (#3 owns that surface), so no adapter mounts
// this interface. The business half is complete and tested here, following the #18/#22/#44
// precedent.
type EvidenceRedactionService interface {
	// PrepareRedaction runs both passes over a frozen snapshot's evidence, records the run and
	// returns the derived copy for packaging. It always runs the export pass; a supplied collection
	// pass is checked as an attestation, never trusted for its counts.
	PrepareRedaction(ctx context.Context, actor Actor,
		request EvidenceRedactionRequest) (EvidenceRedactionResult, error)
	// GetRedactionRun returns one stored run after authorizing its snapshot.
	GetRedactionRun(ctx context.Context, actor Actor, id string) (domain.EvidenceRedactionRun, error)
	// PreviewRedaction returns the metadata-only Web preview of one run: profile, rule set version,
	// category counts, scan failures and per-file statuses. It never carries content.
	PreviewRedaction(ctx context.Context, actor Actor, id string) (domain.RedactionPreview, error)
	// ListQuarantine returns one scope-filtered page of active quarantine entries. Owner/Admin only.
	ListQuarantine(ctx context.Context, actor Actor, filter QuarantineFilter,
		page PageRequest) (ListResult[domain.QuarantineEntry], error)
	// ReleaseQuarantine clears a false positive. Owner only, with fresh MFA, a reason and a clean
	// rescan against an updated signature database.
	ReleaseQuarantine(ctx context.Context, actor Actor,
		request QuarantineReleaseRequest) (domain.QuarantineRelease, error)
}

// EvidenceRedactionResult is what one export preparation produces.
//
// The run is the audit record; DerivedDocuments is the redacted copy the packaging step consumes.
// Returning the copy explicitly is what makes the handoff visible: preparing without passing it on
// would produce an audited run whose redacted bytes nobody packages. The bytes are not stored here
// — the run keeps only their digests — so the packaging step owns their lifetime and retention.
type EvidenceRedactionResult struct {
	Run domain.EvidenceRedactionRun
	// DerivedDocuments are the redacted documents, in the same order as Run.Documents, whose
	// OutputDigest each document matches.
	DerivedDocuments []domain.EvidenceDocument
}

// EvidenceRedactionRequest is one export-preparation request.
type EvidenceRedactionRequest struct {
	// SnapshotID is the frozen evidence the run packages.
	SnapshotID domain.EvidenceSnapshotID
	// Format is the delivery format the decisions are derived for. The ordinary ZIP excludes an
	// ordinary unscanned file but admits a confirmed passphrase-protected archive unchanged (Q294);
	// the AES-256 ZIP admits other unscanned files only with AllowUnscanned.
	Format domain.ExportFormat
	// Profile is the redaction profile both passes must use.
	Profile domain.RedactionProfile
	// AllowUnscanned is the explicit confirmation that carries the Q294 archive exception into the
	// ordinary ZIP and admits other unscanned files into the AES-256 ZIP. It never admits a
	// quarantined attachment.
	AllowUnscanned bool
	// CollectionPass is the stage-one attestation the caller recorded while collecting. It must be
	// structurally valid and carry the current rule set version and the requested profile; the
	// service re-runs the collection rules on the copy it receives rather than trusting its counts,
	// then always runs the export pass.
	CollectionPass domain.RedactionPass
	// Documents are the evidence documents to redact. The original stays with its owner; only the
	// derived copy travels onward.
	Documents []domain.EvidenceDocument
	// Attachments are the attachment candidates. Every one is re-validated and re-detected.
	Attachments []EvidenceAttachmentInput
}

// EvidenceAttachmentInput is one attachment candidate from an adapter.
//
// Content is the bytes the adapter read. Path is the package-relative path, never a host path, so
// an absolute path or a traversal segment is refused before anything is scanned.
type EvidenceAttachmentInput struct {
	ID           string
	Path         string
	DeclaredType string
	// SizeBytes is an assertion by the adapter. The service measures Content, refuses a disagreement
	// and uses the measured length for the per-file and per-package budget.
	SizeBytes int64
	Content   []byte
	// Kind is the filesystem entry kind when the candidate came from disk. Empty means regular.
	Kind string
}

// QuarantineFilter narrows a quarantine report.
type QuarantineFilter struct {
	RunID           *string
	SnapshotID      *domain.EvidenceSnapshotID
	ActiveAt        *domain.Timestamp
	IncludeReleased bool
}

// QuarantineReleaseRequest is one false-positive release.
//
// The caller presents the quarantined bytes and a reason; it does not get to claim the rescan
// outcome. The service verifies the bytes against the stored digest and runs the configured
// scanner itself, and only its clean result — against an updated signature database — releases the
// attachment. A caller that could set the status would be able to release malware with a field.
type QuarantineReleaseRequest struct {
	RunID        string
	AttachmentID string
	Reason       string
	// Content is the quarantined bytes presented for a fresh scan. It must match the stored SHA-256
	// and size exactly; the service refuses a different payload rather than releasing it.
	Content []byte
}

// ExportFilter is the declared export list filter. Legal hold filtering is explicit rather than
// a free-form query so a hold cannot be hidden behind a display filter.
type ExportFilter struct {
	Statuses  []domain.ExportStatus
	TaskID    *domain.TaskID
	LegalHold *bool
	From      *domain.Timestamp
	To        *domain.Timestamp
}

// McpService exposes the MCP 2026-07-28 metadata surface for adapters and conformance tests.
//
// It is deliberately separate from the transport: #34 owns the stateless transport and version
// adapters, #36 owns the Tasks extension and subscription behaviour, and both consume this
// contract instead of defining their own protocol metadata or lease semantics.
type McpService interface {
	// Discover replaces the removed initialize handshake. Negotiation is per request and the
	// result carries no session identifier.
	Discover(ctx context.Context, actor Actor, request McpDiscoverRequest) (McpDiscoverResult, error)
	// ListSubscriptionLeases reports application leases, not protocol sessions.
	ListSubscriptionLeases(ctx context.Context, actor Actor, filter LeaseFilter, page PageRequest) (ListResult[domain.SubscriptionLease], error)
	// RevokeSubscriptionLease closes one stream immediately, for example after a permission
	// reduction. Revoking a lease never substitutes for re-authenticating the next request.
	RevokeSubscriptionLease(ctx context.Context, actor Actor, leaseID string, reason string) (domain.SubscriptionLease, error)
}

// McpDiscoverRequest is the adapter-side discovery input after header validation.
type McpDiscoverRequest struct {
	ClientName        string
	ClientVersion     string
	PreferredRevision string
	Capabilities      map[string]bool
}

// McpDiscoverResult is the negotiated capability set.
type McpDiscoverResult struct {
	ProtocolRevision   string
	SupportedRevisions []string
	ServerName         string
	ServerVersion      string
	Transports         []string
	TasksExtension     bool
	Mrtr               bool
	SubscriptionLeases bool
	Capabilities       map[string]bool
}

// LeaseFilter narrows a subscription lease list.
type LeaseFilter struct {
	AgentID *domain.AgentIdentityID
	Status  *domain.SubscriptionLeaseStatus
}

// HealthService reports instance readiness without leaking internals.
type HealthService interface {
	Liveness(ctx context.Context) (domain.HealthReport, error)
	Readiness(ctx context.Context) (domain.HealthReport, error)
	Capabilities(ctx context.Context) (domain.Capabilities, error)
}

// RoleCreateInput is one custom-role definition. The name is immutable after creation.
type RoleCreateInput struct {
	Name        string
	Description string
	Permissions []domain.Permission
}

// RoleService owns custom roles and their account assignments.
//
// Role definitions are instance-level configuration. Assignment is still a resource-scoped
// action: an administrator can assign a role only to an account whose scopes they cover, and a
// role manager can grant only permissions they already hold.
type RoleService interface {
	ListRoles(ctx context.Context, actx AuthContext) ([]domain.CustomRole, error)
	CreateRole(ctx context.Context, actx AuthContext, input RoleCreateInput) (domain.CustomRole, error)
	UpdateRole(ctx context.Context, actx AuthContext, id domain.CustomRoleID, input RoleCreateInput) (domain.CustomRole, error)
	ArchiveRole(ctx context.Context, actx AuthContext, id domain.CustomRoleID) error
	AssignCustomRole(ctx context.Context, actx AuthContext, userID domain.UserID, roleID domain.CustomRoleID, assigned bool) (domain.User, error)
}

// MCPClientProfile is one supported MCP client profile as an adapter may display it.
//
// It mirrors the generator's catalogue without importing it: the app package depends only on the
// domain and the standard library, and an adapter maps these values onto its own payload.
type MCPClientProfile struct {
	// ID is the stable profile identifier.
	ID string
	// DisplayName is the client name. It is a proper noun, not translated.
	DisplayName string
	// Format is `json` or `toml`.
	Format string
	// DefaultPaths maps a GOOS value to the default configuration path. It is a hint for the
	// operator's own machine; the server never writes a client file.
	DefaultPaths map[string]string
	// Notes are non-secret operator instructions.
	Notes []string
}

// MCPClientConfigStatus is the freshness of one saved configuration.
type MCPClientConfigStatus struct {
	// Freshness is `current`, `stale_version`, `stale_scopes`, `stale_endpoint` or `unknown`.
	Freshness string
	// InstalledVersion and CurrentVersion are the recorded and current contract revisions.
	InstalledVersion string
	CurrentVersion   string
	// MissingScopes and ExtraScopes describe a permission-set change.
	MissingScopes []string
	ExtraScopes   []string
	// EndpointChanged reports a different deployment endpoint.
	EndpointChanged bool
	// NeedsUpdate is true for every non-current status.
	NeedsUpdate bool
}

// MCPClientConfigView is one saved configuration plus its generated, secret-free entry.
type MCPClientConfigView struct {
	// Config is the stored record.
	Config domain.MCPClientConfig
	// Profile is the profile catalogue entry the record uses.
	Profile MCPClientProfile
	// Snippet is the paste-ready entry for this profile. It contains no secret.
	Snippet string
	// Table is the TOML table or JSON key path FleetOps owns.
	Table string
	// SecretRef is the keystore reference the snippet names.
	SecretRef string
	// TokenEnv is the environment variable the snippet interpolates.
	TokenEnv string
	// Warnings are non-secret operator instructions.
	Warnings []string
	// Status is the freshness comparison against the current contract.
	Status MCPClientConfigStatus
}

// MCPClientConfigInput writes one saved configuration.
//
// The record is metadata: the server stores no generated file and no credential. OwnerUserID must
// be the caller's own account unless a future administrative surface explicitly allows otherwise;
// the service refuses another account.
type MCPClientConfigInput struct {
	OwnerUserID   domain.UserID
	Alias         string
	Profile       string
	Endpoint      string
	AuthKind      string
	CredentialRef string
	Scopes        []string
}

// MCPClientConfigService owns the saved MCP client configuration records (Issue #39).
//
// It is the one generation path Web and CLI share: the service renders the entry from the record
// and the current contract, and the CLI renders the same entry through the same generator when it
// installs it on an operator's machine. Neither adapter owns a second template.
type MCPClientConfigService interface {
	// List returns the caller's own saved configurations.
	List(ctx context.Context, actor Actor) ([]MCPClientConfigView, error)
	// Get returns one saved configuration owned by ownerID. Another account's record is refused
	// with a permission error and an `authz.denied` audit event, never a silent empty result.
	Get(ctx context.Context, actor Actor, ownerID domain.UserID, alias string) (MCPClientConfigView, error)
	// Upsert creates or replaces one saved configuration and returns its rendered entry.
	Upsert(ctx context.Context, actor Actor, input MCPClientConfigInput) (MCPClientConfigView, error)
	// Delete removes one saved configuration.
	Delete(ctx context.Context, actor Actor, ownerID domain.UserID, alias string) error
	// Profiles returns the supported client profiles in display order.
	Profiles(ctx context.Context, actor Actor) ([]MCPClientProfile, error)
}

// Services is the complete application surface an adapter may depend on.
//
// An adapter receives this value and nothing else. Handing an adapter the storage handle or
// the router would let it reimplement rules, which is exactly what this boundary prevents.
type Services struct {
	Profile        ProfileService
	Nodes          NodeService
	NodeGroups     NodeGroupService
	Agents         AgentService
	Telemetry      TelemetryService
	Discovery      DiscoveryService
	Drift          DriftService
	Watchtower     WatchtowerService
	Logs           LogService
	Heartbeat      HeartbeatService
	Notify         NotificationService
	Healthchecks   HealthcheckService
	Policies       PolicyService
	AgentConfig    AgentConfigService
	Tasks          TaskService
	Plans          PlanService
	Packages       PackageService
	Operations     OperationService
	Audit          AuditService
	AuditIntegrity AuditIntegrityService
	Evidence       EvidenceService
	// EvidenceSnapshots is the frozen-snapshot surface owned by Issue #44. It is separate from
	// Evidence for the same reason the two interfaces are separate.
	EvidenceSnapshots EvidenceSnapshotService
	// EvidenceRedaction is the two-stage redaction, attachment and quarantine surface owned by
	// Issue #45. It consumes EvidenceSnapshots' frozen evidence.
	EvidenceRedaction EvidenceRedactionService
	// Exports is the durable export-job, temporary-storage, quota and cleanup surface owned by
	// Issue #47. It consumes the frozen snapshot and the redaction run.
	Exports ExportJobService
	// ExportMaintenance is the scheduler entry point implemented by the export service.
	ExportMaintenance ExportMaintenanceService
	// LegalHold is the Export ID hold, bulk hold and 90-day review surface owned by Issue #49.
	// It is implemented by the same service that owns the export row and the cleanup queue.
	LegalHold LegalHoldService
	// EvidenceExports is the MCP evidence-export surface owned by Issue #48. It consumes
	// EvidenceSnapshots and EvidenceRedaction, and it consumes #47's durable job service as the
	// storage seam.
	EvidenceExports EvidenceExportService
	ResourceGraph   ResourceGraphService
	// Skills is the instance-level declarative Skill core owned by Issue #38. It is optional:
	// MCP remains fully usable when no Skill service is wired.
	Skills SkillService
	MCP    McpService
	Health HealthService
	Roles  RoleService

	// MCPClientConfigs is the saved MCP client configuration surface owned by Issue #39.
	MCPClientConfigs MCPClientConfigService
}

// ResourceGraphService owns the typed Resource Graph read and adjudication surface (#40).
//
// Inventory ingestion writes observations through persistence; this service is the authorized
// entry point for reading the graph, correcting an edge and resolving a same-priority conflict.
// The frozen contract publishes no resource-graph route yet (#3/#41 own that surface), so the
// service is deliberately not mounted by an adapter; when the route lands it is a thin mapping
// over these methods rather than a second implementation.
//
// FullGraph is the Control Plane's internal view and has no actor. It must never be reachable
// from an adapter: the authorized List method is the only caller-facing read.
type ResourceGraphService interface {
	// ListRelationships returns one page of edges visible to the caller. Both endpoints must be
	// in scope; an edge whose target is outside the caller's scope is omitted, not redacted.
	ListRelationships(ctx context.Context, actor Actor, filter ResourceGraphFilter, page PageRequest) (ListResult[domain.Relationship], error)

	// ListConflicts returns the same-priority candidates awaiting an administrator.
	ListConflicts(ctx context.Context, actor Actor, filter RelationshipConflictFilter, page PageRequest) (ListResult[domain.RelationshipConflict], error)

	// ResolveConflict confirms or rejects one candidate. Confirming replaces the effective target
	// and records the administrator as the source; the state change and audit event commit
	// together.
	ResolveConflict(ctx context.Context, actor Actor, conflictID string, approve bool) (domain.RelationshipConflict, error)

	// RecordAdminRelationship creates or confirms one edge with administrator authority. The
	// source is forced to admin, so the result cannot be overwritten by a later Agent report and
	// is never auto-cleaned.
	RecordAdminRelationship(ctx context.Context, actor Actor, observation domain.RelationshipObservation) (domain.Relationship, error)

	// RecordOperationRelationships records explicit edges declared by an operation executor.
	// Only an internal service principal may call it; an Agent cannot promote its observation to
	// this authority.
	RecordOperationRelationships(ctx context.Context, actor Actor, observations []domain.RelationshipObservation) ([]domain.Relationship, error)

	// FullGraph returns the complete stored graph with no caller filtering. It exists for Control
	// Plane internals (impact analysis, plan fingerprints) and for tests that prove the authorized
	// view is narrower.
	FullGraph(ctx context.Context, filter ResourceGraphFilter, page PageRequest) (ListResult[domain.Relationship], error)

	// QueryRelationships returns a bounded, paginated multi-hop traversal. Both endpoints of every
	// returned edge must be visible to the caller; a path that would cross an invisible resource is
	// dropped rather than truncated or redacted. A concrete root outside the caller's scope is
	// refused with a redacted 403 and a denial audit.
	QueryRelationships(ctx context.Context, actor Actor, query DependencyQuery) (DependencyResult, error)

	// AnalyzeImpact computes the transitive closure of a proposed change and returns a frozen
	// ImpactSnapshot that can be passed directly to PlanService.CreatePlan. Resources outside the
	// caller's scope are omitted from the snapshot and from every path; they are never described in
	// an error message.
	AnalyzeImpact(ctx context.Context, actor Actor, request ImpactRequest) (ImpactAnalysis, error)

	// VerifyImpactComplete re-runs an impact analysis as an execution precondition. When any
	// affected resource is invisible to the caller, or the graph could not be traversed completely,
	// it refuses with a redacted 403 and records authz.denied. It grants no write authority: the
	// operation's own permission and approval checks still decide execution.
	VerifyImpactComplete(ctx context.Context, actor Actor, request ImpactRequest) (domain.ImpactSnapshot, error)
}

// ResourceGraphFilter narrows a graph read. Its fields are contract identifiers, never free text.
type ResourceGraphFilter struct {
	Types          []domain.RelationshipType
	Sources        []domain.RelationshipSource
	Visibilities   []domain.ResourceVisibility
	FromResourceID *domain.ResourceID
	ToResourceID   *domain.ResourceID
	NodeID         *domain.NodeID
	IncludeRemoved bool
}

// RelationshipConflictFilter narrows the administrator's conflict queue.
type RelationshipConflictFilter struct {
	// States defaults to open candidates when empty.
	States []domain.RelationshipConflictState
	NodeID *domain.NodeID
}
