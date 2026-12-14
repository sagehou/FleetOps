// Package resourcegraph implements the Resource Graph application surface (#40).
//
// Ingestion writes observations inside the inventory transaction; this package owns the
// authorized reads, administrator corrections and same-priority conflict adjudication. It exists
// because those are business decisions, not transport concerns: a REST, CLI or MCP adapter that
// later mounts the graph must call the same methods.
//
// The frozen contract publishes no graph route yet (#3/#41 own that surface), so no adapter is
// mounted here. The service follows the Issue #18 precedent: the business half is complete and
// tested, and the route is a thin mapping added by the Issue that owns the contract.
package resourcegraph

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

// ErrInvalid reports a graph mutation the service refused before storage.
var ErrInvalid = errors.New("invalid resource graph request")

// AuditRecorder appends an audit event inside a caller-owned transaction.
//
// It is a narrow port rather than the whole audit service so this package does not depend on
// checkpointing, retention or external anchoring. The concrete audit service implements both
// Record and RecordTx.
type AuditRecorder interface {
	RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error)
}

// Config configures the service.
type Config struct {
	// Store is required.
	Store persistence.Store
	// Audit is required for a mutation. A read-only service may omit it.
	Audit AuditRecorder
	// Denials records authz.denied for a refused concrete graph read. It is optional so a
	// read-only test can omit the audit chain, but production wires the authentication service.
	Denials app.DenialRecorder
	// Clock supplies timestamps. A nil clock uses UTC system time.
	Clock domain.Clock
	// NewID overrides audit event identifiers in tests.
	NewID func() (string, error)
	// Logger receives operational lines without relationship content.
	Logger *slog.Logger
}

// Service implements app.ResourceGraphService.
type Service struct {
	store   persistence.Store
	audit   AuditRecorder
	denials app.DenialRecorder
	clock   domain.Clock
	newID   func() (string, error)
	logger  *slog.Logger
}

var _ app.ResourceGraphService = (*Service)(nil)

// New validates the configuration.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("resourcegraph: store is required")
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
	return &Service{
		store:   config.Store,
		audit:   config.Audit,
		denials: config.Denials,
		clock:   config.Clock,
		newID:   config.NewID,
		logger:  config.Logger,
	}, nil
}

func (s *Service) now() domain.Timestamp { return s.clock.Now().UTC() }

// FullGraph returns the complete stored graph without caller filtering.
//
// It is an internal read: no adapter may mount it, because a caller with no scope would otherwise
// see every edge. Impact analysis and plan fingerprints use it; the authorized view is
// ListRelationships.
func (s *Service) FullGraph(ctx context.Context, filter app.ResourceGraphFilter,
	page app.PageRequest) (app.ListResult[domain.Relationship], error) {
	if err := validateGraphFilter(filter); err != nil {
		return app.ListResult[domain.Relationship]{}, err
	}
	descending, err := sortDescending(page.Order)
	if err != nil {
		return app.ListResult[domain.Relationship]{}, err
	}
	result, err := s.store.ResourceGraph().ListRelationships(ctx, storeFilter(filter),
		persistence.Page{
			Cursor:     page.Cursor,
			Limit:      page.Limit,
			Descending: descending,
		})
	if err != nil {
		return app.ListResult[domain.Relationship]{}, fmt.Errorf("list full resource graph: %w", err)
	}
	return app.ListResult[domain.Relationship]{
		Items: result.Items,
		Page:  app.Page{NextCursor: result.NextCursor, HasMore: result.HasMore, Limit: pageLimit(page.Limit)},
	}, nil
}

// ListRelationships returns one page of edges visible to the caller.
//
// Both endpoints must be in scope. The predicate is applied in storage before the page is cut,
// so an edge to an out-of-scope target cannot consume a page slot or leak its existence through a
// cursor. A concrete node filter outside the caller's scope is refused rather than narrowed.
func (s *Service) ListRelationships(ctx context.Context, actor app.Actor,
	filter app.ResourceGraphFilter, page app.PageRequest) (app.ListResult[domain.Relationship], error) {
	if err := requireGraphRead(actor); err != nil {
		return app.ListResult[domain.Relationship]{}, err
	}
	if err := validateGraphFilter(filter); err != nil {
		return app.ListResult[domain.Relationship]{}, err
	}
	scope := actor.NodeScope()
	if filter.NodeID != nil && !scope.Unrestricted && len(scope.GroupIDs) == 0 &&
		!containsNode(scope.NodeIDs, *filter.NodeID) {
		return app.ListResult[domain.Relationship]{}, app.NewAuthError(app.AuthCodeNotFound,
			"the node was not found")
	}
	descending, err := sortDescending(page.Order)
	if err != nil {
		return app.ListResult[domain.Relationship]{}, err
	}
	storeFilterValue := storeFilter(filter)
	storeFilterValue.Scoped = true
	storeFilterValue.Unrestricted = scope.Unrestricted
	storeFilterValue.AllowedNodeIDs = scope.NodeIDs
	storeFilterValue.AllowedNodeGroupIDs = scope.GroupIDs
	result, err := s.store.ResourceGraph().ListRelationships(ctx, storeFilterValue,
		persistence.Page{Cursor: page.Cursor, Limit: page.Limit, Descending: descending})
	if err != nil {
		return app.ListResult[domain.Relationship]{}, fmt.Errorf("list relationships: %w", err)
	}
	return app.ListResult[domain.Relationship]{
		Items: result.Items,
		Page:  app.Page{NextCursor: result.NextCursor, HasMore: result.HasMore, Limit: pageLimit(page.Limit)},
	}, nil
}

// ListConflicts returns the same-priority candidates awaiting an administrator.
//
// The default view is open candidates, newest first: that is the operator queue. A caller may
// ask for resolved history or a specific state, but never for another node's candidates outside
// its scope.
func (s *Service) ListConflicts(ctx context.Context, actor app.Actor,
	filter app.RelationshipConflictFilter, page app.PageRequest) (app.ListResult[domain.RelationshipConflict], error) {
	if err := requireGraphRead(actor); err != nil {
		return app.ListResult[domain.RelationshipConflict]{}, err
	}
	scope := actor.NodeScope()
	if filter.NodeID != nil && !scope.Unrestricted && len(scope.GroupIDs) == 0 &&
		!containsNode(scope.NodeIDs, *filter.NodeID) {
		return app.ListResult[domain.RelationshipConflict]{}, app.NewAuthError(app.AuthCodeNotFound,
			"the node was not found")
	}
	if filter.NodeID != nil && strings.TrimSpace(*filter.NodeID) == "" {
		return app.ListResult[domain.RelationshipConflict]{}, app.NewAuthError(
			app.AuthCodeValidationFailed, "a node id is required")
	}
	states := append([]domain.RelationshipConflictState(nil), filter.States...)
	if len(states) == 0 {
		states = []domain.RelationshipConflictState{domain.RelationshipConflictOpen}
	}
	for _, state := range states {
		if !domain.IsKnownRelationshipConflictState(state) {
			return app.ListResult[domain.RelationshipConflict]{}, app.NewAuthError(
				app.AuthCodeValidationFailed, "an undeclared conflict state was requested")
		}
	}
	descending, err := sortDescendingDefault(page.Order, true)
	if err != nil {
		return app.ListResult[domain.RelationshipConflict]{}, err
	}
	result, err := s.store.ResourceGraph().ListConflicts(ctx, persistence.RelationshipConflictFilter{
		States:              states,
		NodeID:              filter.NodeID,
		Scoped:              true,
		Unrestricted:        scope.Unrestricted,
		AllowedNodeIDs:      scope.NodeIDs,
		AllowedNodeGroupIDs: scope.GroupIDs,
	}, persistence.Page{Cursor: page.Cursor, Limit: page.Limit, Descending: descending})
	if err != nil {
		return app.ListResult[domain.RelationshipConflict]{}, fmt.Errorf("list relationship conflicts: %w", err)
	}
	return app.ListResult[domain.RelationshipConflict]{
		Items: result.Items,
		Page:  app.Page{NextCursor: result.NextCursor, HasMore: result.HasMore, Limit: pageLimit(page.Limit)},
	}, nil
}

// ResolveConflict confirms or rejects one candidate.
//
// Confirming installs the candidate target as an administrator-owned active edge and supersedes
// the other candidates for the same functional relation. Rejecting keeps the retained edge. Both
// outcomes require a fresh write permission, a scope covering every endpoint, and an audit event
// in the same transaction as the graph change.
func (s *Service) ResolveConflict(ctx context.Context, actor app.Actor,
	conflictID string, approve bool) (domain.RelationshipConflict, error) {
	if err := requireGraphWrite(actor); err != nil {
		return domain.RelationshipConflict{}, err
	}
	if s.audit == nil {
		return domain.RelationshipConflict{}, app.NewAuthError(app.AuthCodeDependencyUnavailable,
			"the audit chain is not configured")
	}
	trimmedID := strings.TrimSpace(conflictID)
	if trimmedID == "" {
		return domain.RelationshipConflict{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a conflict id is required")
	}
	candidate, err := s.store.ResourceGraph().GetConflict(ctx, trimmedID)
	if err != nil {
		return domain.RelationshipConflict{}, mapStoreError(err)
	}
	if candidate.State != domain.RelationshipConflictOpen {
		return domain.RelationshipConflict{}, app.NewAuthError(app.AuthCodeConflict,
			"the relationship conflict is not open")
	}
	targets, err := s.authorizeResources(ctx, actor, candidate.FromResourceID,
		candidate.ToResourceID, candidate.CurrentToResourceID)
	if err != nil {
		return domain.RelationshipConflict{}, err
	}

	now := s.now()
	action := domain.AuditActionRelationshipConflictRejected
	if approve {
		action = domain.AuditActionRelationshipConflictConfirmed
	}
	event, err := s.auditEvent(actor, action, targets, now, map[string]any{
		"conflict_id":       candidate.ID,
		"relationship_type": string(candidate.Type),
		"from_resource_id":  candidate.FromResourceID,
		"candidate_to":      candidate.ToResourceID,
		"current_to":        candidate.CurrentToResourceID,
		"candidate_source":  string(candidate.CandidateSource),
		"decision":          decisionName(approve),
	})
	if err != nil {
		return domain.RelationshipConflict{}, err
	}
	var resolved domain.RelationshipConflict
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		var resolveErr error
		resolved, resolveErr = repos.ResourceGraph().ResolveConflict(ctx, trimmedID, approve,
			actor.Principal.ID, now, event.ID)
		if resolveErr != nil {
			return resolveErr
		}
		if _, auditErr := s.audit.RecordTx(ctx, repos, event); auditErr != nil {
			return fmt.Errorf("record conflict resolution audit: %w", auditErr)
		}
		return nil
	})
	if err != nil {
		return domain.RelationshipConflict{}, mapStoreError(err)
	}
	s.logger.Info("relationship conflict resolved",
		slog.String("conflict_id", resolved.ID),
		slog.Bool("approved", approve))
	return resolved, nil
}

// RecordAdminRelationship creates or confirms one administrator-owned edge.
//
// A confirmation of an existing discovery edge uses the same path: the target is unchanged, the
// source becomes admin and the confirmation is recorded. An administrator correction of a
// different target for a functional relation takes effect immediately, because the human
// decision is the adjudication authority; it is not queued as a conflict for another human.
func (s *Service) RecordAdminRelationship(ctx context.Context, actor app.Actor,
	observation domain.RelationshipObservation) (domain.Relationship, error) {
	if err := requireGraphWrite(actor); err != nil {
		return domain.Relationship{}, err
	}
	if s.audit == nil {
		return domain.Relationship{}, app.NewAuthError(app.AuthCodeDependencyUnavailable,
			"the audit chain is not configured")
	}
	now := s.now()
	observation.Source = domain.RelationshipSourceAdmin
	observation.Visibility = domain.RelationshipVisibilityActive
	observation.ConfirmedAt = &now
	observation.ConfirmedBy = actor.Principal.ID
	observation.ObservedAt = now
	if err := observation.Validate(); err != nil {
		return domain.Relationship{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	targets, err := s.authorizeResources(ctx, actor, observation.FromResourceID,
		observation.ToResourceID)
	if err != nil {
		return domain.Relationship{}, err
	}
	event, err := s.auditEvent(actor, domain.AuditActionRelationshipRecorded, targets, now,
		map[string]any{
			"from_resource_id":  observation.FromResourceID,
			"to_resource_id":    observation.ToResourceID,
			"relationship_type": string(observation.Type),
			"source":            string(domain.RelationshipSourceAdmin),
		})
	if err != nil {
		return domain.Relationship{}, err
	}

	var stored domain.Relationship
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		result, applyErr := repos.ResourceGraph().ApplyRelationships(ctx,
			[]domain.RelationshipObservation{observation}, now)
		if applyErr != nil {
			return applyErr
		}
		if len(result.Relationships) != 1 {
			return fmt.Errorf("%w: the administrator relationship was not applied", ErrInvalid)
		}
		stored = result.Relationships[0]
		if _, auditErr := s.audit.RecordTx(ctx, repos, event); auditErr != nil {
			return fmt.Errorf("record relationship audit: %w", auditErr)
		}
		return nil
	})
	if err != nil {
		return domain.Relationship{}, mapStoreError(err)
	}
	s.logger.Info("administrator relationship recorded",
		slog.String("relationship_type", string(stored.Type)),
		slog.String("from_resource_id", stored.FromResourceID),
		slog.String("to_resource_id", stored.ToResourceID))
	return stored, nil
}

// RecordOperationRelationships records explicit edges declared by an operation executor.
//
// It accepts only an internal service principal. Those edges outrank Agent discovery but cannot
// overwrite an administrator correction, and they are never aged by a missing observation: an
// explicit operation did not "stop being seen".
func (s *Service) RecordOperationRelationships(ctx context.Context, actor app.Actor,
	observations []domain.RelationshipObservation) ([]domain.Relationship, error) {
	if actor.Principal.Kind != domain.PrincipalKindService || actor.Principal.ID == "" {
		return nil, app.NewAuthError(app.AuthCodePermissionDenied,
			"only an internal operation executor may declare this relationship")
	}
	if len(observations) == 0 {
		return nil, app.NewAuthError(app.AuthCodeValidationFailed,
			"at least one relationship is required")
	}
	now := s.now()
	observations = append([]domain.RelationshipObservation(nil), observations...)
	for index := range observations {
		observations[index].Source = domain.RelationshipSourceOperationExecutor
		if observations[index].Visibility == "" {
			observations[index].Visibility = domain.RelationshipVisibilityActive
		}
		observations[index].ConfirmedAt = nil
		observations[index].ConfirmedBy = ""
		if observations[index].ObservedAt.IsZero() {
			observations[index].ObservedAt = now
		}
		if err := observations[index].Validate(); err != nil {
			return nil, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
		}
	}
	var stored []domain.Relationship
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		result, applyErr := repos.ResourceGraph().ApplyRelationships(ctx, observations, now)
		if applyErr != nil {
			return applyErr
		}
		// A conflict is a valid outcome: the effective edge is retained and the challenger is
		// queued for an administrator. It is not an operation failure, and rolling it back would
		// lose the evidence that two executors disagreed.
		stored = result.Relationships
		return nil
	})
	if err != nil {
		return nil, mapStoreError(err)
	}
	return stored, nil
}

// authorizeResources verifies the caller's scope covers every endpoint and returns the audit
// target scopes.
func (s *Service) authorizeResources(ctx context.Context, actor app.Actor,
	resourceIDs ...domain.ResourceID) ([]domain.ResourceScope, error) {
	unique := make([]domain.ResourceID, 0, len(resourceIDs))
	seen := make(map[domain.ResourceID]struct{}, len(resourceIDs))
	for _, id := range resourceIDs {
		if id == "" {
			continue
		}
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	owners, err := s.store.ResourceGraph().ResourceOwners(ctx, unique)
	if err != nil {
		return nil, fmt.Errorf("read resource scope: %w", err)
	}
	if len(owners) != len(unique) {
		return nil, app.NewAuthError(app.AuthCodeNotFound, "a relationship endpoint was not found")
	}
	targets := make([]domain.ResourceScope, 0, len(owners))
	targetSeen := make(map[domain.ResourceScope]struct{}, len(owners))
	for _, owner := range owners {
		if owner.NodeID == nil {
			if !actor.HasInstanceScope() {
				return nil, app.NewAuthError(app.AuthCodeNotFound, "a relationship endpoint was not found")
			}
			scope := domain.InstanceScope()
			if _, found := targetSeen[scope]; !found {
				targetSeen[scope] = struct{}{}
				targets = append(targets, scope)
			}
			continue
		}
		if !domain.ScopeCoversNode(actor.Scopes, *owner.NodeID, owner.NodeGroupID) {
			// Not-found rather than forbidden: a forbidden answer would confirm that the
			// out-of-scope identity exists.
			return nil, app.NewAuthError(app.AuthCodeNotFound, "a relationship endpoint was not found")
		}
		scope, scopeErr := domain.NewResourceScope(contract.ScopeTypeNode, *owner.NodeID)
		if scopeErr != nil {
			return nil, fmt.Errorf("build audit target scope: %w", scopeErr)
		}
		if _, found := targetSeen[scope]; !found {
			targetSeen[scope] = struct{}{}
			targets = append(targets, scope)
		}
	}
	return targets, nil
}

// auditEvent builds one successful audit event for a graph mutation.
func (s *Service) auditEvent(actor app.Actor, action string, targets []domain.ResourceScope,
	now domain.Timestamp, detail map[string]any) (domain.AuditEvent, error) {
	eventID, err := s.newID()
	if err != nil {
		return domain.AuditEvent{}, fmt.Errorf("generate audit event id: %w", err)
	}
	transport := actor.Transport
	if transport == "" {
		transport = domain.TransportInternal
	}
	return domain.AuditEvent{
		ID:         eventID,
		OccurredAt: now,
		RecordedAt: now,
		Action:     action,
		Outcome:    contract.AuditOutcomeSuccess,
		Actor: domain.AuditActor{
			Principal:     actor.Principal,
			PrincipalKind: actor.Principal.Kind,
			OwningUserID:  actor.OwningUserID,
		},
		Target:      targets,
		Transport:   transport,
		Sensitivity: contract.SensitivityInternal,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: detail,
	}, nil
}

// validateGraphFilter rejects an undeclared enum or an empty identifier before it reaches
// storage. A filter is untrusted input even when it comes through the service surface.
func validateGraphFilter(filter app.ResourceGraphFilter) error {
	for _, kind := range filter.Types {
		if !domain.IsKnownRelationshipType(kind) {
			return app.NewAuthError(app.AuthCodeValidationFailed,
				"an undeclared relationship type was requested")
		}
	}
	for _, source := range filter.Sources {
		if !domain.IsKnownRelationshipSource(source) {
			return app.NewAuthError(app.AuthCodeValidationFailed,
				"an undeclared relationship source was requested")
		}
	}
	for _, visibility := range filter.Visibilities {
		if !domain.IsKnownRelationshipVisibility(visibility) {
			return app.NewAuthError(app.AuthCodeValidationFailed,
				"an undeclared relationship visibility was requested")
		}
	}
	if filter.FromResourceID != nil && strings.TrimSpace(*filter.FromResourceID) == "" {
		return app.NewAuthError(app.AuthCodeValidationFailed, "a source resource id is required")
	}
	if filter.ToResourceID != nil && strings.TrimSpace(*filter.ToResourceID) == "" {
		return app.NewAuthError(app.AuthCodeValidationFailed, "a target resource id is required")
	}
	if filter.NodeID != nil && strings.TrimSpace(*filter.NodeID) == "" {
		return app.NewAuthError(app.AuthCodeValidationFailed, "a node id is required")
	}
	return nil
}

// storeFilter maps the application filter onto the persistence filter.
func storeFilter(filter app.ResourceGraphFilter) persistence.RelationshipFilter {
	return persistence.RelationshipFilter{
		Types:          filter.Types,
		Sources:        filter.Sources,
		Visibilities:   filter.Visibilities,
		FromResourceID: filter.FromResourceID,
		ToResourceID:   filter.ToResourceID,
		NodeID:         filter.NodeID,
		IncludeRemoved: filter.IncludeRemoved,
	}
}

// requireGraphRead checks the two permissions and the human-only rule.
func requireGraphRead(actor app.Actor) error {
	if actor.Principal.IsAgent() || actor.Principal.ID == "" {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot read the resource graph")
	}
	if !actor.Can(domain.PermissionGraphRead) || !actor.Can(domain.PermissionResourcesRead) {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot read the resource graph")
	}
	if actor.NodeScope().Empty() {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot read the resource graph")
	}
	return nil
}

// requireGraphWrite checks the graph write permission. Graph corrections are node metadata
// changes, so they use the same permission as editing a node; a Viewer may read and cannot decide.
func requireGraphWrite(actor app.Actor) error {
	// A writer must also be able to read what it changes. Without this, a custom role holding
	// nodes.write but not graph.read could resolve a candidate it cannot inspect.
	if err := requireGraphRead(actor); err != nil {
		return err
	}
	if !actor.Can(domain.PermissionNodesWrite) {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot change the resource graph")
	}
	if actor.NodeScope().Empty() {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot change the resource graph")
	}
	return nil
}

// containsNode reports whether a direct node allowlist contains the id.
func containsNode(nodes []domain.NodeID, id domain.NodeID) bool {
	for _, candidate := range nodes {
		if candidate == id {
			return true
		}
	}
	return false
}

// sortDescending validates the contract's order value.
func sortDescending(order string) (bool, error) {
	return sortDescendingDefault(order, false)
}

// sortDescendingDefault validates the order value and applies a default when it is empty.
func sortDescendingDefault(order string, defaultDescending bool) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(order)) {
	case "":
		return defaultDescending, nil
	case "asc", "ascending":
		return false, nil
	case "desc", "descending":
		return true, nil
	default:
		return false, app.NewAuthError(app.AuthCodeValidationFailed,
			"the requested sort order is not supported")
	}
}

// pageLimit reports the effective page size for the response metadata.
func pageLimit(requested int) int {
	if requested <= 0 || requested > persistence.MaxPageLimit {
		return persistence.DefaultPageLimit
	}
	return requested
}

// decisionName is the stable audit detail value.
func decisionName(approve bool) string {
	if approve {
		return "confirmed"
	}
	return "rejected"
}

// mapStoreError translates persistence failures into safe application errors.
func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "the resource graph record was not found")
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the resource graph record conflicts with existing state")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the resource graph record is not storable")
	default:
		return fmt.Errorf("resource graph: %w", err)
	}
}
