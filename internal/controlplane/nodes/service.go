// Package nodes implements the node inventory application surface used by enrollment.
//
// Issue #9 needs the smallest honest node surface that the Web flow already consumes:
// create a pending draft, list/read it, and never let a caller write a lifecycle state
// directly. The Node domain type owns the state machine; this package maps an adapter
// request to one repository call inside one transaction and authorizes it server-side.
package nodes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

// Errors returned to the HTTP adapter after mapping to stable problem codes.
var (
	// ErrForbidden reports a caller without the necessary role or resource scope.
	ErrForbidden = errors.New("node operation is not authorized")
	// ErrInvalid reports a malformed node payload.
	ErrInvalid = errors.New("invalid node")
	// ErrNotFound reports a missing node or group.
	ErrNotFound = errors.New("node not found")
	// ErrConflict reports an idempotency conflict or an illegal lifecycle transition.
	ErrConflict = errors.New("node state conflicts with the request")
	// ErrIdempotencyConflict reports the same key reused with a different body.
	ErrIdempotencyConflict = errors.New("idempotency key was reused with a different request")
)

// Config configures the node service.
type Config struct {
	// Store is required.
	Store persistence.Store
	// Clock supplies timestamps. A nil clock uses UTC system time.
	Clock domain.Clock
	// NewID overrides identifier generation in tests. It must return a canonical UUID.
	NewID func() (string, error)
	// Audit binds group changes to the transaction-aware audit service.
	Audit AuditRecorder
	// Logger receives operational lines without payloads.
	Logger *slog.Logger
}

// Service implements app.NodeService.
type Service struct {
	audit AuditRecorder
	store persistence.Store
	clock domain.Clock
	newID func() (string, error)
}

var _ app.NodeService = (*Service)(nil)

// New validates the configuration.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("nodes: store is required")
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
	return &Service{audit: config.Audit, store: config.Store, clock: config.Clock, newID: config.NewID}, nil
}

func (s *Service) now() domain.Timestamp { return s.clock.Now().UTC() }

// ListNodes returns one page of nodes, filtered by the caller's resource scope.
func (s *Service) ListNodes(ctx context.Context, actor app.Actor, filter app.NodeFilter, page app.PageRequest) (app.ListResult[domain.Node], error) {
	if err := requireRead(actor); err != nil {
		return app.ListResult[domain.Node]{}, err
	}
	for _, status := range filter.Statuses {
		if !contract.NodeLifecycleIsKnown(status) {
			return app.ListResult[domain.Node]{}, app.NewAuthError(app.AuthCodeValidationFailed, "the status filter contains an undeclared value")
		}
	}
	scope := actor.NodeScope()
	result, err := s.store.Nodes().ListNodes(ctx, persistence.NodeFilter{
		Statuses:        filter.Statuses,
		NodeGroupID:     filter.NodeGroupID,
		Query:           filter.Query,
		Scoped:          true,
		Unrestricted:    scope.Unrestricted,
		AllowedNodeIDs:  scope.NodeIDs,
		AllowedGroupIDs: scope.GroupIDs,
	}, toPersistencePage(page))
	if err != nil {
		return app.ListResult[domain.Node]{}, mapStoreError(err)
	}
	items := make([]domain.Node, 0, len(result.Items))
	items = append(items, result.Items...)
	return app.ListResult[domain.Node]{
		Items: items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      clampLimit(page.Limit),
		},
	}, nil
}

// GetNode returns one node after per-object authorization.
func (s *Service) GetNode(ctx context.Context, actor app.Actor, id domain.NodeID) (domain.Node, error) {
	if err := requireRead(actor); err != nil {
		return domain.Node{}, err
	}
	node, err := s.store.Nodes().GetNode(ctx, id)
	if err != nil {
		return domain.Node{}, mapStoreError(err)
	}
	if !canAccessNode(actor, node) {
		return domain.Node{}, app.NewAuthError(app.AuthCodePermissionDenied, "the node is outside the caller's resource scope")
	}
	return node, nil
}

// CreateNode creates a pending draft, idempotently per caller and key.
func (s *Service) CreateNode(ctx context.Context, actor app.Actor, input app.NodeCreateInput) (app.IdempotentResult[domain.Node], error) {
	if err := requireWrite(actor); err != nil {
		return app.IdempotentResult[domain.Node]{}, err
	}
	if err := validateIdempotencyKey(input.IdempotencyKey); err != nil {
		return app.IdempotentResult[domain.Node]{}, err
	}
	displayName := strings.TrimSpace(input.DisplayName)
	if displayName == "" || len(displayName) > 128 {
		return app.IdempotentResult[domain.Node]{}, validationError("display_name", "display name must be between 1 and 128 characters")
	}
	if len(input.Hostname) > 253 {
		return app.IdempotentResult[domain.Node]{}, validationError("hostname", "hostname must be at most 253 characters")
	}
	if len(input.Tags) > 64 {
		return app.IdempotentResult[domain.Node]{}, validationError("tags", "at most 64 tags are allowed")
	}
	seen := make(map[string]struct{}, len(input.Tags))
	for _, tag := range input.Tags {
		trimmed := strings.TrimSpace(tag)
		if trimmed == "" || len(trimmed) > 64 {
			return app.IdempotentResult[domain.Node]{}, validationError("tags", "each tag must be between 1 and 64 characters")
		}
		if _, duplicate := seen[trimmed]; duplicate {
			return app.IdempotentResult[domain.Node]{}, validationError("tags", "tags must not contain duplicates")
		}
		seen[trimmed] = struct{}{}
	}
	requestHash, err := nodeRequestHash(displayName, input.Hostname, input.NodeGroupID, input.Tags)
	if err != nil {
		return app.IdempotentResult[domain.Node]{}, err
	}
	id, err := s.newID()
	if err != nil {
		return app.IdempotentResult[domain.Node]{}, fmt.Errorf("generate node id: %w", err)
	}
	now := s.now()
	node, err := domain.NewNode(id, displayName, now)
	if err != nil {
		return app.IdempotentResult[domain.Node]{}, validationError("display_name", err.Error())
	}
	node.Hostname = input.Hostname
	node.NodeGroupID = input.NodeGroupID
	node.Tags = append([]string(nil), input.Tags...)

	replayed := false
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		record, findErr := repos.Nodes().FindNodeCreateIdempotency(ctx, actor.Principal.ID, input.IdempotencyKey)
		if findErr == nil {
			stored, getErr := repos.Nodes().GetNode(ctx, record.NodeID)
			if getErr != nil {
				return getErr
			}
			// The original group in the request hash may no longer own this node.
			if !canAccessNode(actor, stored) {
				return app.NewAuthError(app.AuthCodePermissionDenied, "the node is outside the caller's resource scope")
			}
			if record.RequestHash != requestHash {
				return ErrIdempotencyConflict
			}
			if err := requireRead(actor); err != nil {
				return err
			}
			*node = stored
			replayed = true
			return nil
		}
		if !errors.Is(findErr, persistence.ErrNotFound) {
			return findErr
		}
		if err := requireDestination(actor, node.NodeGroupID); err != nil {
			return err
		}
		if err := requireActiveGroup(ctx, repos, node.NodeGroupID); err != nil {
			return err
		}
		if err := repos.Nodes().CreateNode(ctx, *node); err != nil {
			return err
		}
		return repos.Nodes().RecordNodeCreateIdempotency(ctx, persistence.NodeCreateIdempotency{
			UserID:      actor.Principal.ID,
			Key:         input.IdempotencyKey,
			RequestHash: requestHash,
			NodeID:      node.ID,
			CreatedAt:   now,
		})
	})
	if err != nil {
		return app.IdempotentResult[domain.Node]{}, mapStoreError(err)
	}
	return app.IdempotentResult[domain.Node]{Value: *node, Replayed: replayed}, nil
}

// A node-specific grant does not grant access to a destination group. Ungrouped
// placement follows the same instance-scope rule as creating an ungrouped node.
func requireDestination(actor app.Actor, groupID *domain.NodeGroupID) error {
	scope := actor.NodeScope()
	if scope.Unrestricted || (groupID != nil && scope.AllowsNode("", groupID)) {
		return nil
	}
	return app.NewAuthError(app.AuthCodePermissionDenied, "the destination is outside the caller's resource scope")
}

func requireActiveGroup(ctx context.Context, repos persistence.Repositories, id *domain.NodeGroupID) error {
	if id == nil {
		return nil
	}
	if *id == "" {
		return validationError("node_group_id", "a node group id is required")
	}
	group, err := repos.NodeGroups().GetNodeGroup(ctx, *id)
	if errors.Is(err, persistence.ErrNotFound) {
		return validationError("node_group_id", "the node group does not exist")
	}
	if err != nil {
		return err
	}
	if group.Status() != contract.NodeGroupStatusActive {
		return app.NewAuthError(app.AuthCodeConflict, "the node group is not active")
	}
	return nil
}

// UpdateNodeMetadata updates only operator-editable fields.
func (s *Service) UpdateNodeMetadata(ctx context.Context, actor app.Actor, id domain.NodeID, patch app.NodeMetadataPatch) (domain.Node, error) {
	if err := requireWrite(actor); err != nil {
		return domain.Node{}, err
	}
	if err := requireRead(actor); err != nil {
		return domain.Node{}, err
	}
	var updated domain.Node
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		node, err := repos.Nodes().GetNode(ctx, id)
		if err != nil {
			return err
		}
		if !canAccessNode(actor, node) {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the node is outside the caller's resource scope")
		}
		if patch.DisplayName != nil {
			name := strings.TrimSpace(*patch.DisplayName)
			if name == "" || len(name) > 128 {
				return validationError("display_name", "display name must be between 1 and 128 characters")
			}
			node.DisplayName = name
		}
		if patch.NodeGroupID != nil {
			target := *patch.NodeGroupID
			current := node.NodeGroupID
			if (target == nil) != (current == nil) || (target != nil && current != nil && *target != *current) {
				if err := requireDestination(actor, target); err != nil {
					return err
				}
				if err := requireActiveGroup(ctx, repos, target); err != nil {
					return err
				}
				node.NodeGroupID = target
			}
		}
		if patch.Tags != nil {
			if len(*patch.Tags) > 64 {
				return validationError("tags", "at most 64 tags are allowed")
			}
			node.Tags = append([]string(nil), *patch.Tags...)
		}
		node.UpdatedAt = s.now()
		if err := repos.Nodes().UpdateNode(ctx, node); err != nil {
			return err
		}
		updated = node
		return nil
	})
	if err != nil {
		return domain.Node{}, mapStoreError(err)
	}
	return updated, nil
}

// TransitionNode applies one documented trigger, never an arbitrary target state.
func (s *Service) TransitionNode(ctx context.Context, actor app.Actor, id domain.NodeID, trigger string, reason string) (domain.Node, error) {
	if err := requireOperate(actor); err != nil {
		return domain.Node{}, err
	}
	if trigger == "enrollment_completed" {
		return domain.Node{}, app.NewAuthError(app.AuthCodeConflict, "a node becomes active only through Agent enrollment")
	}
	node, err := s.GetNode(ctx, actor, id)
	if err != nil {
		return domain.Node{}, err
	}
	_ = reason
	if err := node.ApplyTrigger(trigger, s.now()); err != nil {
		return domain.Node{}, app.NewAuthError(app.AuthCodeConflict, "the requested lifecycle transition is not permitted from the current state")
	}
	if err := s.store.Nodes().UpdateNodeStatus(ctx, node); err != nil {
		return domain.Node{}, mapStoreError(err)
	}
	return node, nil
}

// RetireNode retires a node. The operation is idempotent.
func (s *Service) RetireNode(ctx context.Context, actor app.Actor, id domain.NodeID, idempotencyKey string) error {
	if err := requireOperate(actor); err != nil {
		return err
	}
	if err := validateIdempotencyKey(idempotencyKey); err != nil {
		return err
	}
	node, err := s.GetNode(ctx, actor, id)
	if err != nil {
		return err
	}
	if node.IsRetired() {
		return nil
	}
	trigger := "retired"
	if node.Status() == contract.NodeStatusPending {
		trigger = "registration_cancelled"
	}
	if err := node.ApplyTrigger(trigger, s.now()); err != nil {
		return app.NewAuthError(app.AuthCodeConflict, "the node cannot be retired from its current state")
	}
	return mapStoreError(s.store.Nodes().UpdateNodeStatus(ctx, node))
}

func requireRead(actor app.Actor) error {
	if !actor.Can(domain.PermissionNodesRead) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot read fleet resources")
	}
	return nil
}

func requireOperate(actor app.Actor) error {
	if !actor.Can(domain.PermissionNodesOperate) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot operate fleet resources")
	}
	return nil
}

func requireWrite(actor app.Actor) error {
	if !actor.Can(domain.PermissionNodesWrite) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot change fleet resources")
	}
	return nil
}

func canAccessNode(actor app.Actor, node domain.Node) bool {
	return domain.ScopeCoversNode(actor.Scopes, node.ID, node.NodeGroupID)
}

func toPersistencePage(page app.PageRequest) persistence.Page {
	return persistence.Page{
		Cursor:     page.Cursor,
		Limit:      clampLimit(page.Limit),
		Descending: strings.EqualFold(strings.TrimSpace(page.Order), "desc"),
	}
}

func clampLimit(limit int) int {
	if limit <= 0 {
		return persistence.DefaultPageLimit
	}
	if limit > persistence.MaxPageLimit {
		return persistence.MaxPageLimit
	}
	return limit
}

func validateIdempotencyKey(key string) error {
	if key == "" {
		return app.NewAuthError(app.AuthCodeIdempotencyKeyRequired, "an Idempotency-Key header is required")
	}
	if len(key) < 8 || len(key) > 128 {
		return validationError("Idempotency-Key", "idempotency key must be between 8 and 128 characters")
	}
	for _, char := range key {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '.', char == '_', char == ':', char == '-':
		default:
			return validationError("Idempotency-Key", "idempotency key contains an unsupported character")
		}
	}
	return nil
}

func validationError(field, detail string) *app.AuthError {
	err := app.NewAuthError(app.AuthCodeValidationFailed, detail)
	err.Field = field
	return err
}

func nodeRequestHash(displayName, hostname string, groupID *domain.NodeGroupID, tags []string) (string, error) {
	payload := struct {
		DisplayName string   `json:"display_name"`
		Hostname    string   `json:"hostname"`
		NodeGroupID *string  `json:"node_group_id"`
		Tags        []string `json:"tags"`
	}{DisplayName: displayName, Hostname: hostname, Tags: append([]string(nil), tags...)}
	if groupID != nil {
		value := *groupID
		payload.NodeGroupID = &value
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode node create request: %w", err)
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrIdempotencyConflict):
		return app.NewAuthError(app.AuthCodeIdempotencyConflict, "the Idempotency-Key was reused with a different request")
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the node conflicts with existing state")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the node payload is not storable")
	default:
		return err
	}
}
