package authsvc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

const idempotencyCreateUser = "POST /api/v1/users"

// userReplay is the only part of a create response stored for a replay. The temporary password is
// deliberately absent: it is returned once and must never be persisted in plaintext.
type userReplay struct {
	UserID string `json:"user_id"`
}

// ListUsers returns accounts within the administrator's scope.
func (s *Service) ListUsers(ctx context.Context, actx app.AuthContext, page app.PageRequest) (app.ListResult[domain.User], error) {
	if err := app.RequirePermission(actx, domain.PermissionUsersRead); err != nil {
		return app.ListResult[domain.User]{}, err
	}
	var users []domain.User
	err := s.store.ReadTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		accounts, err := repos.Users().ListUsers(ctx)
		if err != nil {
			return err
		}
		for _, account := range accounts {
			user, loadErr := s.loadUser(ctx, repos, account.ID)
			if loadErr != nil {
				if errors.Is(loadErr, persistence.ErrNotFound) {
					continue
				}
				return loadErr
			}
			covered, coverErr := scopeCoversTarget(ctx, repos, actx.Scopes(), user.Scopes)
			if coverErr != nil {
				return coverErr
			}
			if !covered {
				continue
			}
			users = append(users, user)
		}
		return nil
	})
	if err != nil {
		return app.ListResult[domain.User]{}, mapStoreError(err)
	}
	result, pageErr := paginateUsers(users, page)
	if pageErr != nil {
		return app.ListResult[domain.User]{}, pageErr
	}
	return result, nil
}

// CreateUser creates an account with a one-time temporary credential.
func (s *Service) CreateUser(ctx context.Context, actx app.AuthContext, input app.UserCreateInput) (app.CreatedUser, error) {
	if err := app.RequirePermission(actx, domain.PermissionUsersManage); err != nil {
		return app.CreatedUser{}, err
	}
	if err := validateRoleGrant(actx.User.Role, input.Role); err != nil {
		return app.CreatedUser{}, err
	}
	if err := domain.ValidateUsername(input.Username); err != nil {
		return app.CreatedUser{}, fieldError("username", err)
	}
	input.Email = domain.CanonicalEmail(input.Email)
	if err := domain.ValidateEmail(input.Email); err != nil {
		return app.CreatedUser{}, fieldError("email", err)
	}
	if strings.TrimSpace(input.DisplayName) == "" {
		input.DisplayName = input.Username
	}
	if len(input.DisplayName) > 128 {
		return app.CreatedUser{}, fieldError("display_name", errors.New("display name is too long"))
	}
	scopes := input.Scopes
	if len(scopes) == 0 {
		scopes = []domain.ResourceScope{domain.InstanceScope()}
	}
	for _, scope := range scopes {
		if _, err := domain.NewResourceScope(scope.Type, scope.ID); err != nil {
			return app.CreatedUser{}, fieldError("scopes", err)
		}
	}
	covered, err := scopeCoversTarget(ctx, s.store.Repositories(), actx.Scopes(), scopes)
	if err != nil {
		return app.CreatedUser{}, mapStoreError(err)
	}
	if !covered {
		return app.CreatedUser{}, app.NewAuthError(app.AuthCodePermissionDenied, "the scopes exceed the administrator's own scope")
	}

	var keyHash string
	if strings.TrimSpace(input.IdempotencyKey) != "" {
		if len(input.RequestHash) != 64 {
			return app.CreatedUser{}, app.NewAuthError(app.AuthCodeValidationFailed, "an idempotent create requires a request digest")
		}
		keyHash = auth.Digest(input.IdempotencyKey)
		record, err := s.store.Auth().GetIdempotency(ctx, actx.User.ID, idempotencyCreateUser, keyHash)
		if err == nil {
			if record.BodyHash != input.RequestHash {
				return app.CreatedUser{}, app.NewAuthError(app.AuthCodeConflict, "the idempotency key was used with a different body")
			}
			var replay userReplay
			if err := json.Unmarshal([]byte(record.Response), &replay); err != nil {
				return app.CreatedUser{}, mapStoreError(err)
			}
			user, err := s.userByID(ctx, replay.UserID)
			if err != nil {
				return app.CreatedUser{}, err
			}
			return app.CreatedUser{User: user, Replayed: true}, nil
		}
		if !errors.Is(err, persistence.ErrNotFound) {
			return app.CreatedUser{}, mapStoreError(err)
		}
	}

	temporary := input.TemporaryPassword
	generated := false
	if temporary == "" {
		token, err := auth.NewToken(24)
		if err != nil {
			return app.CreatedUser{}, mapStoreError(err)
		}
		temporary = token
		generated = true
	}
	if err := domain.ValidatePassword(temporary, input.Username); err != nil {
		return app.CreatedUser{}, fieldError("temporary_password", err)
	}
	hash, err := s.hasher.Hash(temporary)
	if err != nil {
		return app.CreatedUser{}, mapStoreError(err)
	}

	now := s.now()
	userID := newID()
	var created domain.User
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		account := persistence.UserAccount{
			ID:          userID,
			Username:    input.Username,
			DisplayName: input.DisplayName,
			Email:       input.Email,
			Status:      persistence.UserStatusActive,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := repos.Auth().CreateAccount(ctx, persistence.AccountRecord{
			User:       account,
			Credential: persistence.Credential{UserID: userID, Hash: hash, ChangedAt: now},
			Role:       input.Role,
			Scopes:     scopes,
		}); err != nil {
			return err
		}
		user, err := s.loadUser(ctx, repos, userID)
		if err != nil {
			return err
		}
		created = user
		if err := s.appendAudit(ctx, repos, &actx, domain.AuditActionUserCreated,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{"user_id": userID, "username": user.Username, "role": string(user.Role)}); err != nil {
			return err
		}
		if keyHash != "" {
			payload, marshalErr := json.Marshal(userReplay{UserID: userID})
			if marshalErr != nil {
				return marshalErr
			}
			if putErr := repos.Auth().PutIdempotency(ctx, persistence.IdempotencyRecord{
				UserID:     actx.User.ID,
				Endpoint:   idempotencyCreateUser,
				KeyHash:    keyHash,
				BodyHash:   input.RequestHash,
				CreatedAt:  now,
				StatusCode: 201,
				Response:   string(payload),
			}); putErr != nil {
				return putErr
			}
		}
		return nil
	})
	if err != nil {
		return app.CreatedUser{}, mapStoreError(err)
	}
	if !generated {
		temporary = ""
	}
	return app.CreatedUser{User: created, TemporaryPassword: temporary}, nil
}

// UpdateUser changes an account's role or lifecycle state.
func (s *Service) UpdateUser(ctx context.Context, actx app.AuthContext, userID domain.UserID, patch app.UserPatchInput) (domain.User, error) {
	if err := app.RequirePermission(actx, domain.PermissionUsersManage); err != nil {
		return domain.User{}, err
	}
	if patch.Role == nil && patch.Status == nil {
		return domain.User{}, app.NewAuthError(app.AuthCodeValidationFailed, "no update was requested")
	}
	if userID == actx.User.ID {
		return domain.User{}, app.NewAuthError(app.AuthCodeConflict, "an account cannot change its own role or status")
	}
	target, err := s.userByID(ctx, userID)
	if err != nil {
		return domain.User{}, err
	}
	covered, err := scopeCoversTarget(ctx, s.store.Repositories(), actx.Scopes(), target.Scopes)
	if err != nil {
		return domain.User{}, mapStoreError(err)
	}
	if !covered {
		return domain.User{}, app.NewAuthError(app.AuthCodePermissionDenied, "the account is outside the administrator's resource scope")
	}
	if target.Role == domain.RoleOwner && actx.User.Role != domain.RoleOwner {
		return domain.User{}, app.NewAuthError(app.AuthCodePermissionDenied, "only an owner can change an owner account")
	}
	if target.Role == domain.RoleAdmin && actx.User.Role != domain.RoleOwner {
		return domain.User{}, app.NewAuthError(app.AuthCodePermissionDenied, "only an owner can change an administrator account")
	}
	if patch.Role != nil {
		if !domain.IsKnownRole(*patch.Role) {
			return domain.User{}, fieldError("role", fmt.Errorf("unknown role %q", *patch.Role))
		}
		if (*patch.Role == domain.RoleOwner || *patch.Role == domain.RoleAdmin) && actx.User.Role != domain.RoleOwner {
			return domain.User{}, app.NewAuthError(app.AuthCodePermissionDenied, "only an owner can grant an owner or admin role")
		}
		if target.Role == domain.RoleOwner && *patch.Role != domain.RoleOwner {
			if err := s.ensureAnotherActiveOwner(ctx); err != nil {
				return domain.User{}, err
			}
		}
	}
	if patch.Status != nil {
		if _, err := contract.ParseUserStatus(string(*patch.Status)); err != nil {
			return domain.User{}, fieldError("status", err)
		}
		if target.Role == domain.RoleOwner && *patch.Status != domain.UserStatusActive {
			if err := s.ensureAnotherActiveOwner(ctx); err != nil {
				return domain.User{}, err
			}
		}
	}

	now := s.now()
	var notifyTasks func()
	write := s.store.WriteTx
	if patch.Role != nil && (patch.Status == nil || *patch.Status != domain.UserStatusDisabled) {
		// Account disable already drains all affected tasks, including work
		// without a usable executor, through RevokeUserTasksTx below.
		write = func(ctx context.Context, mutate func(context.Context, persistence.Repositories) error) error {
			return s.cfg.ChangeGrantsTx.Write(ctx, s.store, mutate)
		}
	}
	err = write(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		notifyTasks = nil
		var revokedSessions, revokedAgents, revokedEnrollments, revokedTasks int
		if patch.Status != nil {
			status := persistence.UserStatusActive
			if *patch.Status == domain.UserStatusDisabled {
				status = persistence.UserStatusDisabled
			}
			if err := repos.Users().UpdateUserStatus(ctx, userID, status); err != nil {
				return err
			}
			if status != persistence.UserStatusActive {
				count, err := repos.Auth().RevokeUserSessions(ctx, userID, "account_disabled", now)
				if err != nil {
					return err
				}
				revokedSessions = count
				// Select the identities being revoked while their old state is
				// visible. A historical identity may already have a replacement.
				if s.cfg.RevokeUserTasksTx == nil {
					return app.NewAuthError(app.AuthCodeDependencyUnavailable, "task revocation is unavailable")
				}
				revokedTasks, notifyTasks, err = s.cfg.RevokeUserTasksTx(ctx, repos, userID, now)
				if err != nil {
					return err
				}
				// Account deactivation is an authorization reduction, not a pause. Agent
				// identities are revoked immediately, and the custom-role bindings and resource
				// scopes are removed so re-enabling the account cannot silently restore the old
				// authority. An administrator must review and reauthorize explicitly.
				count, err = repos.Agents().RevokeAgentsForOwner(ctx, userID, "owner_disabled", now)
				if err != nil {
					return err
				}
				revokedAgents = count
				count, err = repos.Enrollments().RevokeIssuedByCreator(ctx, userID)
				if err != nil {
					return err
				}
				revokedEnrollments = count
				if err := repos.RBAC().SetUserCustomRoles(ctx, userID, nil, actx.User.ID, now); err != nil {
					return err
				}
				if err := repos.Auth().SetScopes(ctx, userID, nil); err != nil {
					return err
				}
			}
		}
		if patch.Role != nil {
			if err := repos.Auth().SetRole(ctx, userID, *patch.Role, actx.User.ID, now); err != nil {
				return err
			}
		}
		detail := map[string]any{"user_id": userID}
		if patch.Role != nil {
			detail["role"] = string(*patch.Role)
		}
		if patch.Status != nil {
			detail["status"] = string(*patch.Status)
			if *patch.Status == domain.UserStatusDisabled {
				detail["revoked_sessions"] = revokedSessions
				detail["revoked_agents"] = revokedAgents
				detail["revoked_tasks"] = revokedTasks
				detail["revoked_enrollments"] = revokedEnrollments
				detail["reauthorization_required"] = true
			}
		}
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionUserUpdated,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent, detail)
	})
	if err != nil {
		return domain.User{}, mapStoreError(err)
	}
	if notifyTasks != nil {
		notifyTasks()
	}
	return s.userByID(ctx, userID)
}

// ResetUserCredentials replaces an ordinary account's credential and removes its factors.
func (s *Service) ResetUserCredentials(
	ctx context.Context,
	actx app.AuthContext,
	userID domain.UserID,
	temporaryPassword, reason string,
) (app.ResetCredentialsResult, error) {
	if err := app.RequirePermission(actx, domain.PermissionUsersManage); err != nil {
		return app.ResetCredentialsResult{}, err
	}
	if err := app.RequireFreshMFA(actx, s.now()); err != nil {
		return app.ResetCredentialsResult{}, err
	}
	if len(strings.TrimSpace(reason)) < 4 {
		return app.ResetCredentialsResult{}, fieldError("reason", errors.New("a reason of at least four characters is required"))
	}
	target, err := s.userByID(ctx, userID)
	if err != nil {
		return app.ResetCredentialsResult{}, err
	}
	covered, err := scopeCoversTarget(ctx, s.store.Repositories(), actx.Scopes(), target.Scopes)
	if err != nil {
		return app.ResetCredentialsResult{}, mapStoreError(err)
	}
	if !covered {
		return app.ResetCredentialsResult{}, app.NewAuthError(app.AuthCodePermissionDenied, "the account is outside the administrator's resource scope")
	}
	if target.Role == domain.RoleOwner {
		return app.ResetCredentialsResult{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"an owner account is recovered with the local CLI, not an administrator reset")
	}
	if target.Role == domain.RoleAdmin && actx.User.Role != domain.RoleOwner {
		return app.ResetCredentialsResult{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"only an owner can reset an administrator account")
	}
	if err := domain.ValidatePassword(temporaryPassword, target.Username); err != nil {
		return app.ResetCredentialsResult{}, fieldError("temporary_password", err)
	}
	hash, err := s.hasher.Hash(temporaryPassword)
	if err != nil {
		return app.ResetCredentialsResult{}, mapStoreError(err)
	}
	now := s.now()
	revoked := 0
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Auth().UpsertCredential(ctx, persistence.Credential{
			UserID: userID, Hash: hash, ChangedAt: now,
		}); err != nil {
			return err
		}
		if err := repos.Auth().DeleteTOTP(ctx, userID); err != nil {
			return err
		}
		if err := repos.Auth().DeleteRecoveryCodes(ctx, userID); err != nil {
			return err
		}
		count, err := repos.Auth().RevokeUserSessions(ctx, userID, "credential_reset", now)
		if err != nil {
			return err
		}
		revoked = count
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionPasswordReset,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{"user_id": userID, "revoked_sessions": count, "reason": strings.TrimSpace(reason)})
	})
	if err != nil {
		return app.ResetCredentialsResult{}, mapStoreError(err)
	}
	updated, err := s.userByID(ctx, userID)
	if err != nil {
		return app.ResetCredentialsResult{}, err
	}
	return app.ResetCredentialsResult{User: updated, RevokedSessions: revoked}, nil
}

// scopeCoversTarget reports whether the actor's resolved scopes cover every stored target
// scope. A node target is checked against its direct group so a parent-group grant covers users
// scoped to a node inside a descendant group.
func scopeCoversTarget(ctx context.Context, repos persistence.Repositories, actor, target []domain.ResourceScope) (bool, error) {
	if len(target) == 0 {
		return true, nil
	}
	if domain.HasInstanceScope(actor) {
		return true, nil
	}
	for _, want := range target {
		switch want.Type {
		case contract.ScopeTypeInstance:
			return false, nil
		case contract.ScopeTypeNode:
			node, err := repos.Nodes().GetNode(ctx, want.ID)
			if err != nil {
				if errors.Is(err, persistence.ErrNotFound) {
					return false, nil
				}
				return false, err
			}
			if !domain.ScopeCoversNode(actor, node.ID, node.NodeGroupID) {
				return false, nil
			}
		case contract.ScopeTypeNodeGroup, contract.ScopeTypeResource:
			matched := false
			for _, allowed := range actor {
				if allowed.Type == want.Type && allowed.ID == want.ID {
					matched = true
					break
				}
			}
			if !matched {
				return false, nil
			}
		default:
			return false, nil
		}
	}
	return true, nil
}

func (s *Service) userByID(ctx context.Context, userID string) (domain.User, error) {
	var user domain.User
	err := s.store.ReadTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		loaded, err := s.loadUser(ctx, repos, userID)
		if err != nil {
			return err
		}
		user = loaded
		return nil
	})
	if err != nil {
		return domain.User{}, mapStoreError(err)
	}
	return user, nil
}

func (s *Service) ensureAnotherActiveOwner(ctx context.Context) error {
	count, err := s.store.Auth().CountActiveOwners(ctx)
	if err != nil {
		return mapStoreError(err)
	}
	if count <= 1 {
		return app.NewAuthError(app.AuthCodeConflict, "the last active owner cannot be demoted or disabled")
	}
	return nil
}

func validateRoleGrant(actorRole, target domain.Role) error {
	if !domain.IsKnownRole(target) {
		return fieldError("role", fmt.Errorf("unknown role %q", target))
	}
	if target == domain.RoleOwner || target == domain.RoleAdmin {
		if actorRole != domain.RoleOwner {
			return app.NewAuthError(app.AuthCodePermissionDenied, "only an owner can grant an owner or admin role")
		}
	}
	return nil
}
