package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

var _ app.NodeGroupService = (*Service)(nil)

// AuditRecorder appends an event inside the group mutation's transaction.
type AuditRecorder interface {
	RecordTx(context.Context, persistence.Repositories, domain.AuditEvent) (domain.AuditEvent, error)
}

func groupDenied() error {
	return app.NewAuthError(app.AuthCodePermissionDenied, "node group access denied")
}

func groupScope(actor app.Actor, permission domain.Permission) (domain.NodeScopeGrant, error) {
	if actor.Principal.Kind != domain.PrincipalKindUser || actor.Principal.ID == "" || !actor.Can(permission) {
		return domain.NodeScopeGrant{}, groupDenied()
	}
	return actor.NodeScope(), nil
}

func coversGroup(scope domain.NodeScopeGrant, id string) bool {
	return scope.Unrestricted || slices.Contains(scope.GroupIDs, id)
}

func visibleGroup(scope domain.NodeScopeGrant, group domain.NodeGroup) domain.NodeGroup {
	if group.ParentGroupID != nil && !coversGroup(scope, *group.ParentGroupID) {
		group.ParentGroupID = nil
	}
	return group
}

func groupError(err error) error {
	switch {
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "node group not found")
	case errors.Is(err, persistence.ErrEmptyPage):
		return validationError("cursor", "invalid group cursor")
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "node group conflict")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "invalid node group payload")
	case err == nil, errors.Is(err, ErrIdempotencyConflict):
		return mapStoreError(err)
	default:
		var typed *app.AuthError
		if errors.As(err, &typed) {
			return typed
		}
		failure := app.NewAuthError(app.AuthCodeInternal, "node group operation failed")
		failure.Cause = err
		return failure
	}
}

// ListNodeGroups cuts the page only after applying the effective group grants.
func (s *Service) ListNodeGroups(ctx context.Context, actor app.Actor, page app.PageRequest) (app.ListResult[domain.NodeGroup], error) {
	scope, err := groupScope(actor, domain.PermissionNodeGroupsRead)
	if err != nil {
		return app.ListResult[domain.NodeGroup]{}, err
	}
	filter := persistence.NodeGroupFilter{Scoped: true, Unrestricted: scope.Unrestricted, AllowedGroupIDs: scope.GroupIDs}
	result, err := s.store.NodeGroups().ListNodeGroups(ctx, filter, toPersistencePage(page))
	if err != nil {
		return app.ListResult[domain.NodeGroup]{}, groupError(err)
	}
	for i, group := range result.Items {
		if !coversGroup(scope, group.ID) {
			return app.ListResult[domain.NodeGroup]{}, groupDenied()
		}
		result.Items[i] = visibleGroup(scope, group)
	}
	return app.ListResult[domain.NodeGroup]{
		Items: result.Items,
		Page:  app.Page{NextCursor: result.NextCursor, HasMore: result.HasMore, Limit: clampLimit(page.Limit)},
	}, nil
}

// GetNodeGroup reads the group and its direct membership count in a single snapshot.
func (s *Service) GetNodeGroup(ctx context.Context, actor app.Actor, id domain.NodeGroupID) (domain.NodeGroup, error) {
	scope, err := groupScope(actor, domain.PermissionNodeGroupsRead)
	if err != nil || !coversGroup(scope, id) {
		return domain.NodeGroup{}, groupDenied()
	}
	var result domain.NodeGroup
	err = s.store.ReadTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		group, err := repos.NodeGroups().GetNodeGroup(ctx, id)
		if err != nil {
			return err
		}
		group.MemberCount, err = repos.NodeGroups().CountMembers(ctx, id)
		if err != nil {
			return err
		}
		result = visibleGroup(scope, group)
		return nil
	})
	if err != nil {
		return domain.NodeGroup{}, groupError(err)
	}
	return result, nil
}

// CreateNodeGroup creates a root under instance scope or a child under an active parent.
func (s *Service) CreateNodeGroup(ctx context.Context, actor app.Actor, input app.NodeGroupCreateInput) (app.IdempotentResult[domain.NodeGroup], error) {
	var result app.IdempotentResult[domain.NodeGroup]
	scope, err := groupScope(actor, domain.PermissionNodeGroupsManage)
	if err != nil {
		return result, err
	}
	parent := input.ParentGroupID
	if !scope.Unrestricted && (parent == nil || !coversGroup(scope, *parent)) {
		return result, groupDenied()
	}
	if err := validateIdempotencyKey(input.IdempotencyKey); err != nil {
		return result, err
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || strings.ContainsRune(name, 0) || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 128 {
		return result, validationError("name", "invalid group name")
	}
	if !utf8.ValidString(input.Description) || utf8.RuneCountInString(input.Description) > 512 {
		return result, validationError("description", "invalid group description")
	}
	body, err := json.Marshal([]any{name, input.Description, parent})
	if err != nil {
		return result, err
	}
	record := persistence.IdempotencyRecord{
		UserID: actor.Principal.ID, Endpoint: "POST /api/v1/node-groups",
		KeyHash: auth.Digest(input.IdempotencyKey), BodyHash: auth.Digest(string(body)), StatusCode: 201,
	}
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		old, err := repos.Auth().GetIdempotency(ctx, record.UserID, record.Endpoint, record.KeyHash)
		if err == nil {
			if old.BodyHash != record.BodyHash {
				return ErrIdempotencyConflict
			}
			if !actor.Can(domain.PermissionNodeGroupsRead) {
				return groupDenied()
			}
			var ref struct {
				ID string `json:"id"`
			}
			if json.Unmarshal([]byte(old.Response), &ref) != nil || ref.ID == "" {
				return persistence.ErrCorrupt
			}
			current, err := repos.NodeGroups().GetNodeGroup(ctx, ref.ID)
			if err != nil {
				return err
			}
			if !scope.Unrestricted && (current.ParentGroupID == nil || *current.ParentGroupID != *parent) {
				return groupDenied()
			}
			// Replay the original create response, even if the group was later archived.
			group, err := domain.NewNodeGroup(ref.ID, name, old.CreatedAt)
			if err != nil {
				return err
			}
			group.Description, group.ParentGroupID = input.Description, parent
			result.Value, result.Replayed = *group, true
			return nil
		}
		if !errors.Is(err, persistence.ErrNotFound) {
			return err
		}
		if parent != nil {
			if *parent == "" {
				return validationError("parent_group_id", "a parent group id is required")
			}
			group, err := repos.NodeGroups().GetNodeGroup(ctx, *parent)
			if err != nil {
				return err
			}
			if group.Status() != contract.NodeGroupStatusActive {
				return app.NewAuthError(app.AuthCodeConflict, "the parent group is not active")
			}
		}
		id, err := s.newID()
		if err != nil {
			return err
		}
		record.CreatedAt = s.now()
		group, err := domain.NewNodeGroup(id, name, record.CreatedAt)
		if err != nil {
			return err
		}
		group.Description, group.ParentGroupID = input.Description, parent
		if err := repos.NodeGroups().CreateNodeGroup(ctx, *group); err != nil {
			return err
		}
		response, err := json.Marshal(map[string]string{"id": id})
		if err != nil {
			return err
		}
		record.Response = string(response)
		if err := repos.Auth().PutIdempotency(ctx, record); err != nil {
			return err
		}
		result.Value = *group
		return s.recordGroup(ctx, repos, actor, id, "node_group.created")
	})
	if err != nil {
		return app.IdempotentResult[domain.NodeGroup]{}, groupError(err)
	}
	return result, nil
}

// ArchiveNodeGroup retains members and history. Only a state change emits an audit event.
func (s *Service) ArchiveNodeGroup(ctx context.Context, actor app.Actor, id domain.NodeGroupID, key string) error {
	scope, err := groupScope(actor, domain.PermissionNodeGroupsManage)
	if err != nil || !coversGroup(scope, id) {
		return groupDenied()
	}
	if err := validateIdempotencyKey(key); err != nil {
		return err
	}
	return groupError(s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		record := persistence.IdempotencyRecord{
			UserID: actor.Principal.ID, Endpoint: "DELETE /api/v1/node-groups/{id}",
			KeyHash: auth.Digest(key), BodyHash: auth.Digest(id), StatusCode: 204, Response: "{}", CreatedAt: s.now(),
		}
		old, err := repos.Auth().GetIdempotency(ctx, record.UserID, record.Endpoint, record.KeyHash)
		if err == nil {
			if old.BodyHash != record.BodyHash {
				return ErrIdempotencyConflict
			}
			return nil
		}
		if !errors.Is(err, persistence.ErrNotFound) {
			return err
		}
		group, err := repos.NodeGroups().GetNodeGroup(ctx, id)
		if err != nil {
			return err
		}
		if err := repos.Auth().PutIdempotency(ctx, record); err != nil {
			return err
		}
		if group.Status() == contract.NodeGroupStatusArchived {
			return nil
		}
		if err := group.ApplyTrigger("archived", s.now()); err != nil {
			return app.NewAuthError(app.AuthCodeConflict, "the group cannot be archived")
		}
		if err := repos.NodeGroups().UpdateNodeGroup(ctx, group); err != nil {
			return err
		}
		return s.recordGroup(ctx, repos, actor, id, "node_group.archived")
	}))
}

func (s *Service) recordGroup(ctx context.Context, repos persistence.Repositories, actor app.Actor, id, action string) error {
	eventID, err := s.newID()
	if err != nil {
		return err
	}
	now := s.now()
	event := domain.AuditEvent{
		ID: eventID, OccurredAt: now, RecordedAt: now, Action: action, Outcome: domain.AuditOutcomeSuccess,
		Actor: domain.AuditActor{
			Principal:     domain.Principal{Kind: actor.Principal.Kind, ID: actor.Principal.ID},
			PrincipalKind: actor.Principal.Kind,
		},
		Target:    []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: id}},
		RequestID: actor.RequestID, Transport: actor.Transport, Sensitivity: contract.SensitivityInternal,
	}
	if s.audit != nil {
		_, err = s.audit.RecordTx(ctx, repos, event)
	} else {
		_, err = repos.Audit().AppendAuditEvent(ctx, event)
	}
	return err
}
