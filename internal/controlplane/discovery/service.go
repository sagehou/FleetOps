// Package discovery implements the Control Plane side of Docker and Compose discovery (#17).
//
// The Agent observes; this package records what a human decides about an observation. The
// split matters because the two have different trust levels. An Agent report is untrusted
// data that can arrive twice, out of order or from a stale snapshot, while a decision belongs
// to a named operator and must survive every subsequent observation.
//
// Nothing here discovers anything: discovery happens on the node, and this package only reads
// the decided state and writes a new decision.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Errors returned to the adapter after mapping to stable problem codes.
var (
	// ErrForbidden reports a caller without the permission or node scope.
	ErrForbidden = errors.New("discovery operation is not authorized")
	// ErrNotFound reports a node that does not exist or is outside the caller's scope.
	ErrNotFound = errors.New("node not found")
	// ErrInvalid reports a malformed request or an illegal lifecycle transition.
	ErrInvalid = errors.New("invalid discovery request")
)

// Config configures the discovery service.
type Config struct {
	// Store is required.
	Store persistence.Store
	// Clock supplies timestamps. A nil clock uses UTC system time.
	Clock domain.Clock
	// NewID overrides identifier generation in tests.
	NewID func() (string, error)
	// Logger receives operational lines without payloads.
	Logger *slog.Logger
}

// Service implements app.DiscoveryService.
type Service struct {
	store  persistence.Store
	clock  domain.Clock
	newID  func() (string, error)
	logger *slog.Logger
}

var _ app.DiscoveryService = (*Service)(nil)

// New validates the configuration.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("discovery: store is required")
	}
	if config.Clock == nil {
		config.Clock = domain.SystemClock{}
	}
	if config.NewID == nil {
		config.NewID = idgen.UUID
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	return &Service{store: config.Store, clock: config.Clock, newID: config.NewID, logger: config.Logger}, nil
}

func (s *Service) now() domain.Timestamp { return s.clock.Now().UTC() }

// ListDecisions returns the decided projects for one node.
//
// A project with no stored decision is `discovered` and does not appear here; the caller
// combines this list with the observed resources so an unreviewed project is still visible as
// discovered. Listing only decisions keeps the query bounded by what a human actually decided.
func (s *Service) ListDecisions(ctx context.Context, actor app.Actor, nodeID domain.NodeID) ([]domain.DiscoveryDecision, error) {
	if err := requireRead(actor); err != nil {
		return nil, err
	}
	node, err := s.loadNode(ctx, actor, nodeID)
	if err != nil {
		return nil, err
	}
	decisions, err := s.store.Discovery().ListDecisions(ctx, node.ID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	byProject, err := s.reportedProjectStates(ctx, node.ID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.DiscoveryDecision, 0, len(decisions))
	for _, decision := range decisions {
		mapped := toDomainDecision(decision)
		if state, found := byProject[decision.Project]; found {
			mapped.ReportedState = string(state)
		}
		out = append(out, mapped)
	}
	return out, nil
}

// GetDecision returns one project's decision, defaulting to `discovered`.
func (s *Service) GetDecision(ctx context.Context, actor app.Actor, nodeID domain.NodeID, project string) (domain.DiscoveryDecision, error) {
	if err := requireRead(actor); err != nil {
		return domain.DiscoveryDecision{}, err
	}
	node, err := s.loadNode(ctx, actor, nodeID)
	if err != nil {
		return domain.DiscoveryDecision{}, err
	}
	trimmed, err := validProject(project)
	if err != nil {
		return domain.DiscoveryDecision{}, err
	}
	decision, err := s.store.Discovery().ProjectState(ctx, node.ID, trimmed)
	if err != nil {
		return domain.DiscoveryDecision{}, mapStoreError(err)
	}
	mapped := toDomainDecision(decision)
	byProject, err := s.reportedProjectStates(ctx, node.ID)
	if err != nil {
		return domain.DiscoveryDecision{}, err
	}
	if state, found := byProject[trimmed]; found {
		mapped.ReportedState = string(state)
	}
	return mapped, nil
}

// reportedProjectStates returns the state the Agent last reported per project name.
//
// The reported state comes from the resources the Agent uploaded. Reading it is what makes
// drift visible: a project confirmed as managed whose Agent still reports discovered has not
// received the decision yet. Compose project resources carry the project name as their display
// name, which is the same key a decision uses.
func (s *Service) reportedProjectStates(ctx context.Context, nodeID domain.NodeID) (map[string]domain.DiscoveryState, error) {
	reported, err := s.store.Discovery().ReportedResources(ctx, nodeID,
		contract.ResourceKindComposeProject)
	if err != nil {
		return nil, mapStoreError(err)
	}
	byProject := make(map[string]domain.DiscoveryState, len(reported))
	for _, resource := range reported {
		byProject[resource.DisplayName] = resource.DiscoveryState
	}
	return byProject, nil
}

// ListCollectors returns the reported availability of one node's collectors.
//
// It reads reported data and changes nothing. The permission is the same as reading a
// decision, because both answer "what does the fleet believe about this node".
func (s *Service) ListCollectors(ctx context.Context, actor app.Actor, nodeID domain.NodeID) ([]domain.CollectorStatus, error) {
	if err := requireRead(actor); err != nil {
		return nil, err
	}
	node, err := s.loadNode(ctx, actor, nodeID)
	if err != nil {
		return nil, err
	}
	statuses, err := s.store.Discovery().CollectorStatuses(ctx, node.ID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	return statuses, nil
}

// ApplyTransition applies one discovery lifecycle trigger to a project.
//
// The trigger is resolved through the state machine, so a caller requests an action and never
// submits a target state. Every trigger is an operator action: the service refuses an Agent
// principal outright, which is what makes "managed only after human confirmation" true at the
// service boundary rather than only in the Agent.
func (s *Service) ApplyTransition(ctx context.Context, actor app.Actor, nodeID domain.NodeID,
	project string, trigger string) (domain.DiscoveryDecision, error) {
	if err := requireManage(actor); err != nil {
		return domain.DiscoveryDecision{}, err
	}
	// An Agent may report observations; it may never decide what they mean.
	if actor.Principal.Kind != domain.PrincipalKindUser {
		return domain.DiscoveryDecision{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"only a user can decide a discovery state")
	}
	node, err := s.loadNode(ctx, actor, nodeID)
	if err != nil {
		return domain.DiscoveryDecision{}, err
	}
	trimmed, err := validProject(project)
	if err != nil {
		return domain.DiscoveryDecision{}, err
	}
	trimmedTrigger := strings.TrimSpace(trigger)
	if trimmedTrigger == "" {
		return domain.DiscoveryDecision{}, app.NewAuthError(app.AuthCodeValidationFailed, "a trigger is required")
	}

	current, err := s.store.Discovery().ProjectState(ctx, node.ID, trimmed)
	if err != nil {
		return domain.DiscoveryDecision{}, mapStoreError(err)
	}
	from := domain.DiscoveryState(current.State)
	if !domain.IsKnownDiscoveryState(from) {
		// A stored value outside the state machine means the row is corrupt. Fail closed
		// instead of applying a transition to an unknown state.
		return domain.DiscoveryDecision{}, app.NewAuthError(app.AuthCodeConflict,
			"the stored discovery state is not a declared value")
	}
	target, err := domain.ApplyDiscoveryTrigger(from, trimmedTrigger)
	if err != nil {
		return domain.DiscoveryDecision{}, app.NewAuthError(app.AuthCodeConflict,
			"the discovery state does not permit this trigger")
	}
	if !domain.DiscoveryTransitionRequiresOperator(from, trimmedTrigger) {
		// Defensive: every declared transition is an operator action today. If one were
		// added without that flag, this refuses it rather than letting the Agent surface
		// apply it.
		return domain.DiscoveryDecision{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"this discovery transition requires an operator decision")
	}

	now := s.now()
	recorded, err := s.store.Discovery().RecordDecision(ctx, persistence.ProjectDecision{
		NodeID:    node.ID,
		Project:   trimmed,
		State:     string(target),
		DecidedBy: actor.Principal.ID,
		DecidedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		return domain.DiscoveryDecision{}, mapStoreError(err)
	}

	s.logger.Info("discovery decision recorded",
		slog.String("node_id", node.ID),
		slog.String("trigger", trimmedTrigger),
		slog.String("from", string(from)),
		slog.String("to", string(target)))
	return toDomainDecision(recorded), nil
}

// loadNode reads the node and authorizes the caller's scope against it.
//
// A node outside the caller's scope is reported as not-found rather than forbidden: reporting
// "forbidden" would confirm that a node the caller cannot see exists.
func (s *Service) loadNode(ctx context.Context, actor app.Actor, nodeID domain.NodeID) (domain.Node, error) {
	if nodeID == "" {
		return domain.Node{}, app.NewAuthError(app.AuthCodeValidationFailed, "a node id is required")
	}
	node, err := s.store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.Node{}, app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
		}
		return domain.Node{}, mapStoreError(err)
	}
	if !domain.ScopeCoversNode(actor.Scopes, node.ID, node.NodeGroupID) {
		return domain.Node{}, app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
	}
	return node, nil
}

// requireRead checks the read permission.
//
// `resources.read` is the permission that covers discovery entities: discovery decides what a
// resource is, so reading a decision is reading the resource graph.
func requireRead(actor app.Actor) error {
	if !actor.Can(domain.PermissionResourcesRead) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot read discovered resources")
	}
	return nil
}

// requireManage checks the permission needed to decide a discovery state.
//
// Deciding is a write to the resource graph, so it requires the same permission as editing a
// node's metadata. A Viewer can read decisions and cannot make one.
func requireManage(actor app.Actor) error {
	if !actor.Can(domain.PermissionNodesWrite) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot decide discovery state")
	}
	return nil
}

// validProject validates a Compose project name.
//
// Compose project names are DNS-safe labels. A strict check keeps a project name from becoming
// a path or a query fragment when it travels in a URL, and matches what Compose itself accepts.
func validProject(project string) (string, error) {
	trimmed := strings.TrimSpace(project)
	switch {
	case trimmed == "":
		return "", app.NewAuthError(app.AuthCodeValidationFailed, "a project name is required")
	case len(trimmed) > 128:
		return "", app.NewAuthError(app.AuthCodeValidationFailed, "the project name exceeds 128 characters")
	}
	for _, char := range trimmed {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '-' || char == '_' || char == '.':
		default:
			return "", app.NewAuthError(app.AuthCodeValidationFailed,
				"the project name contains a character Compose does not allow")
		}
	}
	return trimmed, nil
}

// toDomainDecision maps a stored decision onto the domain type.
func toDomainDecision(decision persistence.ProjectDecision) domain.DiscoveryDecision {
	return domain.DiscoveryDecision{
		NodeID:     decision.NodeID,
		Project:    decision.Project,
		State:      decision.State,
		DecidedBy:  decision.DecidedBy,
		DecidedAt:  decision.DecidedAt,
		UpdatedAt:  decision.UpdatedAt,
		DecidedYet: decision.DecidedBy != "",
	}
}

// mapStoreError translates persistence failures into safe application errors.
func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the decision conflicts with existing state")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the decision is not storable")
	default:
		return fmt.Errorf("discovery: %w", err)
	}
}
