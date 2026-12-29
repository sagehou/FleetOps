// Package drift is the Control Plane read surface for configuration drift (#22).
//
// The Agent detects a change and reports it as an event. Ingestion writes the event and the
// current-state projection in one transaction; this service reads that projection under the
// caller's authorization scope. It never decides whether a change is drift: that happened on the
// node, against a baseline the node owns.
//
// The REST adapter exposes GET /api/v1/nodes/{nodeId}/drift.
package drift

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	coredrift "github.com/sagehou/FleetOps/internal/drift"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Config configures the drift read service.
type Config struct {
	Store persistence.Store
}

// Service implements app.DriftService.
type Service struct {
	store persistence.Store
}

var _ app.DriftService = (*Service)(nil)

// New validates the configuration.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("drift: store is required")
	}
	return &Service{store: config.Store}, nil
}

// ListDrifts returns one authorized page of current drift records.
func (s *Service) ListDrifts(ctx context.Context, actor app.Actor, filter app.DriftFilter,
	page app.PageRequest) (app.ListResult[domain.DriftRecord], error) {
	scope, err := authorize(actor)
	if err != nil {
		return app.ListResult[domain.DriftRecord]{}, err
	}
	if filter.NodeID != nil {
		// A hidden or missing node must not look like a clean node. Keep the scope
		// predicate on the page query as well in case membership changes.
		node, err := s.store.Nodes().GetNode(ctx, *filter.NodeID)
		if err != nil && !errors.Is(err, persistence.ErrNotFound) {
			return app.ListResult[domain.DriftRecord]{}, fmt.Errorf("read drift node: %w", err)
		}
		if err != nil || !scope.AllowsNode(node.ID, node.NodeGroupID) {
			return app.ListResult[domain.DriftRecord]{}, app.NewAuthError(app.AuthCodeNotFound,
				"the node was not found")
		}
	}
	storeFilter, err := toStoreFilter(filter, scope)
	if err != nil {
		return app.ListResult[domain.DriftRecord]{}, err
	}
	descending, err := sortDescending(page.Order)
	if err != nil {
		return app.ListResult[domain.DriftRecord]{}, err
	}
	result, err := s.store.Drift().ListDrifts(ctx, storeFilter, persistence.Page{
		Cursor:     page.Cursor,
		Limit:      page.Limit,
		Descending: descending,
	})
	if err != nil {
		if errors.Is(err, persistence.ErrEmptyPage) {
			return app.ListResult[domain.DriftRecord]{}, app.NewAuthError(
				app.AuthCodeValidationFailed, "the page cursor is invalid")
		}
		return app.ListResult[domain.DriftRecord]{}, fmt.Errorf("list drift records: %w", err)
	}
	limit := page.Limit
	if limit <= 0 {
		limit = persistence.DefaultPageLimit
	}
	return app.ListResult[domain.DriftRecord]{
		Items: result.Items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      limit,
		},
	}, nil
}

// SummarizeDrifts returns authorized counts grouped by kind, state and classification.
func (s *Service) SummarizeDrifts(ctx context.Context, actor app.Actor,
	filter app.DriftFilter) ([]domain.DriftSummary, error) {
	scope, err := authorize(actor)
	if err != nil {
		return nil, err
	}
	if filter.NodeID != nil && outsideNodeFilter(scope, *filter.NodeID) {
		return nil, app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
	}
	storeFilter, err := toStoreFilter(filter, scope)
	if err != nil {
		return nil, err
	}
	summaries, err := s.store.Drift().SummarizeDrifts(ctx, storeFilter)
	if err != nil {
		return nil, fmt.Errorf("summarise drift records: %w", err)
	}
	return summaries, nil
}

// GetDrift returns one current record for a resource inside the caller's scope.
func (s *Service) GetDrift(ctx context.Context, actor app.Actor, nodeID domain.NodeID,
	kind string, resourceKey string) (domain.DriftRecord, error) {
	_, err := authorize(actor)
	if err != nil {
		return domain.DriftRecord{}, err
	}
	if nodeID == "" {
		return domain.DriftRecord{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a node id is required")
	}
	parsed, err := coredrift.ParseKind(kind)
	if err != nil {
		return domain.DriftRecord{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	kind = string(parsed)
	if strings.TrimSpace(resourceKey) == "" || len(resourceKey) > 512 {
		return domain.DriftRecord{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a resource key of 1-512 characters is required")
	}
	node, err := s.store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.DriftRecord{}, app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
		}
		return domain.DriftRecord{}, fmt.Errorf("read node: %w", err)
	}
	if !domain.ScopeCoversNode(actor.Scopes, node.ID, node.NodeGroupID) {
		return domain.DriftRecord{}, app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
	}
	record, err := s.store.Drift().GetDrift(ctx, node.ID, kind, resourceKey)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.DriftRecord{}, app.NewAuthError(app.AuthCodeNotFound,
				"the drift record was not found")
		}
		return domain.DriftRecord{}, fmt.Errorf("read drift record: %w", err)
	}
	return record, nil
}

// authorize enforces the human read permission and a non-empty node scope.
//
// Discovery output is read by humans. An Agent already has its local baseline and a read path
// would be a second authorization edge with no consumer.
func authorize(actor app.Actor) (domain.NodeScopeGrant, error) {
	if actor.Principal.IsAgent() || actor.Principal.ID == "" {
		return domain.NodeScopeGrant{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"configuration drift is read by a human principal")
	}
	if !actor.Can(domain.PermissionResourcesRead) {
		return domain.NodeScopeGrant{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot read configuration drift")
	}
	scope := actor.NodeScope()
	if scope.Empty() {
		return domain.NodeScopeGrant{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account has no node scope")
	}
	return scope, nil
}

// outsideNodeFilter reports whether a concrete node filter is outside a node-only scope.
func outsideNodeFilter(scope domain.NodeScopeGrant, nodeID domain.NodeID) bool {
	if scope.Unrestricted || len(scope.GroupIDs) > 0 {
		return false
	}
	for _, allowed := range scope.NodeIDs {
		if allowed == nodeID {
			return false
		}
	}
	return true
}

// toStoreFilter validates the declared filter and adds the caller's scope.
func toStoreFilter(filter app.DriftFilter, scope domain.NodeScopeGrant) (persistence.DriftFilter, error) {
	kinds := make([]string, 0, len(filter.Kinds))
	for _, kind := range filter.Kinds {
		parsed, err := coredrift.ParseKind(kind)
		if err != nil {
			return persistence.DriftFilter{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
		}
		kinds = append(kinds, string(parsed))
	}
	for _, state := range filter.States {
		if !domain.IsKnownDriftState(state) {
			return persistence.DriftFilter{}, app.NewAuthError(app.AuthCodeValidationFailed,
				"an undeclared drift state was requested")
		}
	}
	classifications := make([]string, 0, len(filter.Classifications))
	for _, classification := range filter.Classifications {
		value := coredrift.Classification(classification)
		if !value.Valid() {
			return persistence.DriftFilter{}, app.NewAuthError(app.AuthCodeValidationFailed,
				"an undeclared drift classification was requested")
		}
		classifications = append(classifications, string(value))
	}
	return persistence.DriftFilter{
		NodeID:              filter.NodeID,
		Kinds:               kinds,
		States:              append([]domain.DriftState(nil), filter.States...),
		Classifications:     classifications,
		ResourceKey:         filter.ResourceKey,
		Scoped:              true,
		Unrestricted:        scope.Unrestricted,
		AllowedNodeIDs:      scope.NodeIDs,
		AllowedNodeGroupIDs: scope.GroupIDs,
	}, nil
}

// sortDescending parses the declared order direction.
func sortDescending(order string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(order)) {
	case "", "asc":
		return false, nil
	case "desc":
		return true, nil
	default:
		return false, app.NewAuthError(app.AuthCodeValidationFailed,
			"order must be asc or desc")
	}
}
