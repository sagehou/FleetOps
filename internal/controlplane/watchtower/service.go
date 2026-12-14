// Package watchtower is the Control Plane read surface for Watchtower observation (#23).
//
// The Agent observes the Watchtower instance it already runs and reports structured events;
// ingestion writes the current availability, the instance inventory and the update
// correlations in the same transaction as the event. This service reads that projection under
// the caller's node scope. It never talks to Docker, Watchtower or an image registry, and it has
// no method that could change an update policy.
//
// The frozen contract publishes no Watchtower route yet. The service is therefore the complete
// implementation; the provisional REST adapter in controlplane/httpapi is a thin mapping so the
// production binary actually serves it. When #3 publishes the route, the adapter swaps shape and
// this service does not change.
package watchtower

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Config configures the Watchtower read service.
type Config struct {
	// Store is the persistence surface. Required.
	Store persistence.Store
	// Denials records a redacted audit event when a node is outside the caller's scope. It is
	// optional so a test can exercise the read rules without the audit chain.
	Denials app.DenialRecorder
	// Logger receives operational lines without payload content.
	Logger *slog.Logger
}

// Service implements app.WatchtowerService.
type Service struct {
	store   persistence.Store
	denials app.DenialRecorder
	logger  *slog.Logger
}

var _ app.WatchtowerService = (*Service)(nil)

// New validates the configuration.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("watchtower: store is required")
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	return &Service{store: config.Store, denials: config.Denials, logger: config.Logger}, nil
}

// GetStatus returns one node's current Watchtower availability.
func (s *Service) GetStatus(ctx context.Context, actor app.Actor,
	nodeID domain.NodeID) (domain.WatchtowerStatus, error) {
	node, err := s.loadNode(ctx, actor, nodeID)
	if err != nil {
		return domain.WatchtowerStatus{}, err
	}
	status, err := s.store.Watchtower().GetStatus(ctx, node.ID)
	if err == nil {
		return status, nil
	}
	if !errors.Is(err, persistence.ErrNotFound) {
		return domain.WatchtowerStatus{}, fmt.Errorf("read watchtower status: %w", err)
	}
	// An update event can be stored even when the periodic observation event that creates the
	// status row was not delivered. The instance rows carry the same observed state; deriving
	// the status from them keeps the read-back useful without inventing a state.
	instances, listErr := s.store.Watchtower().ListInstances(ctx, node.ID)
	if listErr != nil {
		return domain.WatchtowerStatus{}, fmt.Errorf("read watchtower instances: %w", listErr)
	}
	if len(instances) == 0 {
		return domain.WatchtowerStatus{}, app.NewAuthError(app.AuthCodeNotFound,
			"the node has not reported Watchtower observation yet")
	}
	return derivedWatchtowerStatus(node.ID, instances), nil
}

// derivedWatchtowerStatus reconstructs the node status from the instance projection.
//
// The instance rows are written by the same observation event as the status row, so they are
// the same evidence. The newest observed_at wins; the state and detail are the collector values
// the observation carried for every instance in the set.
func derivedWatchtowerStatus(nodeID domain.NodeID, instances []domain.WatchtowerInstance) domain.WatchtowerStatus {
	status := domain.WatchtowerStatus{
		NodeID:        nodeID,
		State:         instances[0].State,
		Detail:        instances[0].Detail,
		ObservedAt:    instances[0].ObservedAt,
		ReceivedAt:    instances[0].ReceivedAt,
		InstanceCount: len(instances),
	}
	for _, instance := range instances[1:] {
		if instance.ObservedAt.After(status.ObservedAt) {
			status.State = instance.State
			status.Detail = instance.Detail
			status.ObservedAt = instance.ObservedAt
			status.ReceivedAt = instance.ReceivedAt
		}
	}
	return status
}

// ListInstances returns the current Watchtower instance inventory of one node.
func (s *Service) ListInstances(ctx context.Context, actor app.Actor,
	nodeID domain.NodeID) ([]domain.WatchtowerInstance, error) {
	node, err := s.loadNode(ctx, actor, nodeID)
	if err != nil {
		return nil, err
	}
	instances, err := s.store.Watchtower().ListInstances(ctx, node.ID)
	if err != nil {
		return nil, fmt.Errorf("list watchtower instances: %w", err)
	}
	return instances, nil
}

// ListUpdates returns one authorized page of correlations.
func (s *Service) ListUpdates(ctx context.Context, actor app.Actor, filter app.WatchtowerFilter,
	page app.PageRequest) (app.ListResult[domain.WatchtowerUpdate], error) {
	if filter.NodeID == nil || strings.TrimSpace(*filter.NodeID) == "" {
		return app.ListResult[domain.WatchtowerUpdate]{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a node id is required")
	}
	node, err := s.loadNode(ctx, actor, *filter.NodeID)
	if err != nil {
		return app.ListResult[domain.WatchtowerUpdate]{}, err
	}
	outcome := strings.TrimSpace(filter.Outcome)
	switch outcome {
	case "", domain.WatchtowerOutcomeSucceeded, domain.WatchtowerOutcomeFailed:
	default:
		return app.ListResult[domain.WatchtowerUpdate]{}, app.NewAuthError(
			app.AuthCodeValidationFailed, "outcome must be succeeded or failed")
	}
	storePage, err := s.store.Watchtower().ListUpdates(ctx, node.ID,
		persistence.WatchtowerUpdateFilter{
			Outcome:             outcome,
			ContainerResourceID: strings.TrimSpace(filter.ContainerResourceID),
		}, persistence.Page{
			Cursor: page.Cursor,
			Limit:  page.Limit,
		})
	if err != nil {
		if errors.Is(err, persistence.ErrEmptyPage) {
			return app.ListResult[domain.WatchtowerUpdate]{}, app.NewAuthError(
				app.AuthCodeValidationFailed, "the page cursor is invalid")
		}
		return app.ListResult[domain.WatchtowerUpdate]{}, fmt.Errorf("list watchtower updates: %w", err)
	}
	limit := page.Limit
	if limit <= 0 {
		limit = persistence.DefaultPageLimit
	}
	return app.ListResult[domain.WatchtowerUpdate]{
		Items: storePage.Items,
		Page: app.Page{
			NextCursor: storePage.NextCursor,
			HasMore:    storePage.HasMore,
			Limit:      limit,
		},
	}, nil
}

// loadNode enforces the human read permission and the caller's node scope.
//
// Observation output is read by humans. An Agent already has its own local state and a second
// read path would add an authorization edge with no consumer. A node outside the scope is
// reported as not_found rather than forbidden so the response does not disclose its existence.
func (s *Service) loadNode(ctx context.Context, actor app.Actor,
	nodeID domain.NodeID) (domain.Node, error) {
	if actor.Principal.IsAgent() || actor.Principal.ID == "" {
		return domain.Node{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"watchtower observation is read by a human principal")
	}
	if !actor.Can(domain.PermissionResourcesRead) {
		return domain.Node{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot read watchtower observation")
	}
	trimmed := strings.TrimSpace(nodeID)
	if trimmed == "" {
		return domain.Node{}, app.NewAuthError(app.AuthCodeValidationFailed, "a node id is required")
	}
	node, err := s.store.Nodes().GetNode(ctx, trimmed)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.Node{}, app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
		}
		return domain.Node{}, fmt.Errorf("read node: %w", err)
	}
	scope := actor.NodeScope()
	if scope.Empty() || !scope.AllowsNode(node.ID, node.NodeGroupID) {
		if s.denials != nil {
			if denyErr := s.denials.RecordDenial(ctx, actor,
				[]domain.ResourceScope{{
					Type: contract.ScopeTypeNode,
					ID:   node.ID,
				}}, "scope_not_granted"); denyErr != nil {
				s.logger.Warn("record watchtower scope denial", slog.String("error", denyErr.Error()))
			}
		}
		return domain.Node{}, app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
	}
	return node, nil
}
