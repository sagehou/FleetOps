package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

type waitClaimDenialCase struct {
	key       string
	prepare   func(context.Context, *taskRouteServer, *sqlitestore.Store, app.Actor) error
	change    func(context.Context, *taskRouteServer, *sqlitestore.Store, app.Actor) error
	submitter func(app.Actor) app.Actor
}

type waitClaimDenialResult struct {
	status int
	body   string
	err    error
}

type waitClaimOutcome struct {
	store    *sqlitestore.Store
	task     domain.Task
	response waitClaimDenialResult
}

// runWaitClaimDenial waits until AgentRefresh proves the signed claim entered the
// wait loop, changes real SQLite state and submits claimable work while the refresh
// is gated, then checks the poll is denied without creating a lease or attempt.
func runWaitClaimDenial(t *testing.T, tc waitClaimDenialCase) waitClaimOutcome {
	t.Helper()
	waiting := make(chan struct{})
	release := make(chan struct{})
	var waitOnce sync.Once
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()

	server, store, operator := newTaskRouteServer(t, func(cfg *httpapi.Config) {
		refresh := cfg.AgentRefresh
		if refresh == nil {
			t.Fatal("task route fixture has no AgentRefresh")
		}
		cfg.AgentRefresh = func(ctx context.Context, id string) (app.Actor, error) {
			if id != routeAgentID {
				return app.Actor{}, fmt.Errorf("unexpected refresh id %q", id)
			}
			waitOnce.Do(func() { close(waiting) })
			select {
			case <-ctx.Done():
				return app.Actor{}, ctx.Err()
			case <-release:
			}
			return refresh(ctx, id)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if tc.prepare != nil {
		if err := tc.prepare(ctx, server, store, operator); err != nil {
			t.Fatalf("prepare wait-time case: %v", err)
		}
	}

	const path = "/api/v1/agent/tasks/claim"
	body := `{"agent_id":"` + routeAgentID + `","wait_seconds":25,"supported_capabilities":["systemd_lifecycle"]}`
	request := signedTaskRequest(ctx, t, server, path, body)
	done := make(chan waitClaimDenialResult, 1)
	go func() {
		response, err := server.Client().Do(request)
		if err != nil {
			done <- waitClaimDenialResult{err: err}
			return
		}
		defer func() { _ = response.Body.Close() }()
		raw, err := io.ReadAll(response.Body)
		if err != nil {
			done <- waitClaimDenialResult{err: err}
			return
		}
		done <- waitClaimDenialResult{status: response.StatusCode, body: string(raw)}
	}()

	select {
	case <-waiting:
	case got := <-done:
		t.Fatalf("claim returned before entering wait: status=%d err=%v", got.status, got.err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for the claim to enter wait")
	}
	select {
	case got := <-done:
		t.Fatalf("claim returned while the refresh gate was held: status=%d err=%v", got.status, got.err)
	default:
	}

	if err := tc.change(ctx, server, store, operator); err != nil {
		t.Fatalf("apply wait-time change: %v", err)
	}
	submitter := operator
	if tc.submitter != nil {
		submitter = tc.submitter(operator)
	}
	submitted, err := tasksEngine(t, store).SubmitTask(ctx, submitter, routePlanID, "", tc.key)
	if err != nil {
		t.Fatalf("submit claimable task: %v", err)
	}
	if submitted.Value.Status() != contract.TaskStatusApproved {
		t.Fatalf("submitted task status = %q, want approved", submitted.Value.Status())
	}
	unblock()

	var got waitClaimDenialResult
	select {
	case got = <-done:
	case <-ctx.Done():
		t.Fatal("timed out waiting for the denied claim response")
	}
	if got.err != nil {
		t.Fatalf("claim request failed: %v", got.err)
	}
	// Issue #197 may still choose 401 or 403 for an invalid identity or changed
	// capability snapshot. Both are denials; neither may grant a lease.
	if got.status != http.StatusUnauthorized && got.status != http.StatusForbidden {
		t.Fatalf("claim status = %d, want 401 or 403", got.status)
	}
	if strings.Contains(got.body, submitted.Value.ID) {
		t.Fatal("denied claim response exposed the submitted task")
	}
	task, err := store.Tasks().GetTask(ctx, submitted.Value.ID)
	if err != nil {
		t.Fatalf("read submitted task: %v", err)
	}
	if task.Status() != contract.TaskStatusApproved || task.ClaimedByAgentID != nil || task.LeaseExpiresAt != nil {
		t.Fatalf("denied claim changed task: status=%s claimed_by=%v lease=%v",
			task.Status(), task.ClaimedByAgentID, task.LeaseExpiresAt)
	}
	attempts, err := store.Tasks().ListTaskAttempts(ctx, submitted.Value.ID)
	if err != nil {
		t.Fatalf("list task attempts: %v", err)
	}
	if len(attempts) != 0 {
		t.Fatalf("denied claim created %d attempts, want 0", len(attempts))
	}
	if _, err := store.Tasks().TaskForAgent(ctx, routeAgentID, routeNow); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("expected no held lease, got error %v", err)
	}
	return waitClaimOutcome{store: store, task: task, response: got}
}

// Snapshot permissions explicitly so a change to capabilities or scopes cannot
// indirectly change the legacy capability-derived permission set.
func setWaitGrants(ctx context.Context, server *taskRouteServer, operator app.Actor, scope domain.ResourceScope) error {
	operator.Role = domain.RoleOwner
	view, err := server.agents.SetGrants(ctx, operator, routeAgentID, app.AgentGrantInput{
		Permissions: []domain.Permission{
			domain.PermissionResourcesRead,
			domain.PermissionTasksOperate,
			domain.PermissionNodesOperate,
		},
		Scopes: []domain.ResourceScope{scope},
	})
	if err != nil {
		return err
	}
	if len(view.EffectiveScope) != 1 || view.EffectiveScope[0] != scope {
		return fmt.Errorf("effective scope = %v, want %v", view.EffectiveScope, scope)
	}
	return nil
}

func setWaitUnitWriteGrants(ctx context.Context, server *taskRouteServer, operator app.Actor, scope domain.ResourceScope, write bool) error {
	operator.Role = domain.RoleOwner
	permissions := []domain.Permission{
		domain.PermissionResourcesRead,
		domain.PermissionTasksOperate,
		domain.PermissionNodesOperate,
	}
	if write {
		permissions = append(permissions, domain.PermissionSystemdUnitWrite)
	}
	view, err := server.agents.SetGrants(ctx, operator, routeAgentID, app.AgentGrantInput{
		Permissions: permissions,
		Scopes:      []domain.ResourceScope{scope},
	})
	if err != nil {
		return err
	}
	if len(view.EffectiveScope) != 1 || view.EffectiveScope[0] != scope {
		return fmt.Errorf("unit-write update changed the node scope: %v", view.EffectiveScope)
	}
	if len(view.EffectivePermissions) != len(permissions) {
		return fmt.Errorf("effective permissions = %v, want %d entries", view.EffectivePermissions, len(permissions))
	}
	for _, permission := range permissions {
		if !slices.Contains(view.EffectivePermissions, permission) {
			return fmt.Errorf("unit-write update dropped %q", permission)
		}
	}
	keptCapability := false
	for _, capability := range view.Capabilities {
		if capability.Kind == contract.AgentCapabilityKindSystemdLifecycle {
			keptCapability = true
			break
		}
	}
	if !keptCapability {
		return fmt.Errorf("unit-write update dropped systemd_lifecycle capability")
	}
	return nil
}

func TestClaimWaitUnitWriteRemovalDeniesWithoutLease(t *testing.T) {
	t.Parallel()
	local := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: routeNodeID}
	outcome := runWaitClaimDenial(t, waitClaimDenialCase{
		key: "wait-unit-write-removed",
		prepare: func(ctx context.Context, server *taskRouteServer, _ *sqlitestore.Store, operator app.Actor) error {
			return setWaitUnitWriteGrants(ctx, server, operator, local, true)
		},
		change: func(ctx context.Context, server *taskRouteServer, _ *sqlitestore.Store, operator app.Actor) error {
			return setWaitUnitWriteGrants(ctx, server, operator, local, false)
		},
	})
	if outcome.response.status != http.StatusForbidden {
		t.Fatalf("wait claim after unit-write removal = %d, want 403 (body %s)",
			outcome.response.status, outcome.response.body)
	}
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal([]byte(outcome.response.body), &problem); err != nil ||
		problem.Code != app.AuthCodePermissionDenied {
		t.Fatalf("wait claim problem code = %q err=%v, want %s", problem.Code, err, app.AuthCodePermissionDenied)
	}
	assertSingleRedactedAgentDenial(t, t.Context(), outcome.store, outcome.response.body,
		[]domain.ResourceScope{local}, outcome.task.ID)
}

func TestClaimWaitGrantRevocationDeniesWithoutLease(t *testing.T) {
	t.Parallel()
	const otherNodeID = "55555555-6666-4777-8888-999999999999"
	remote := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: otherNodeID}
	runWaitClaimDenial(t, waitClaimDenialCase{
		key: "wait-revocation",
		prepare: func(ctx context.Context, server *taskRouteServer, store *sqlitestore.Store, operator app.Actor) error {
			other, err := domain.NewNode(otherNodeID, "other-node", routeNow)
			if err != nil {
				return err
			}
			if err := other.ApplyTrigger("enrollment_completed", routeNow); err != nil {
				return err
			}
			if err := store.Nodes().CreateNode(ctx, *other); err != nil {
				return err
			}
			return setWaitGrants(ctx, server, operator, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: routeNodeID})
		},
		change: func(ctx context.Context, server *taskRouteServer, _ *sqlitestore.Store, operator app.Actor) error {
			return setWaitGrants(ctx, server, operator, remote)
		},
	})
}

func TestClaimWaitPermissionRemovalDeniesWithoutLease(t *testing.T) {
	t.Parallel()
	local := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: routeNodeID}
	runWaitClaimDenial(t, waitClaimDenialCase{
		key: "wait-permission-removed",
		prepare: func(ctx context.Context, server *taskRouteServer, _ *sqlitestore.Store, operator app.Actor) error {
			return setWaitGrants(ctx, server, operator, local)
		},
		change: func(ctx context.Context, server *taskRouteServer, _ *sqlitestore.Store, operator app.Actor) error {
			operator.Role = domain.RoleOwner
			view, err := server.agents.SetGrants(ctx, operator, routeAgentID, app.AgentGrantInput{
				Permissions: []domain.Permission{domain.PermissionResourcesRead, domain.PermissionNodesOperate},
				Scopes:      []domain.ResourceScope{local},
			})
			if err != nil {
				return err
			}
			if len(view.EffectiveScope) != 1 || view.EffectiveScope[0] != local {
				return fmt.Errorf("permission update changed the node scope")
			}
			if len(view.EffectivePermissions) != 2 {
				return fmt.Errorf("expected two remaining permissions, got %d", len(view.EffectivePermissions))
			}
			return nil
		},
	})
}

func TestClaimWaitDisabledIdentityDeniesWithoutLease(t *testing.T) {
	t.Parallel()
	t.Run("agent_revoked", func(t *testing.T) {
		t.Parallel()
		runWaitClaimDenial(t, waitClaimDenialCase{
			key: "wait-agent-revoked",
			change: func(ctx context.Context, server *taskRouteServer, _ *sqlitestore.Store, operator app.Actor) error {
				owner := operator
				owner.Role = domain.RoleOwner
				result, err := server.agents.RevokeAgent(ctx, owner, routeAgentID, "wait_test", "")
				if err != nil {
					return err
				}
				if result.Value.Status() != contract.AgentIdentityStatusRevoked {
					return fmt.Errorf("Agent status after revocation = %q, want revoked", result.Value.Status())
				}
				return nil
			},
		})
	})
	t.Run("owner_disabled", func(t *testing.T) { checkWaitingOwnerDisabled(t, true) })
	t.Run("owner_disabled_agent_active", func(t *testing.T) { checkWaitingOwnerDisabled(t, false) })
}

func checkWaitingOwnerDisabled(t *testing.T, cascade bool) {
	t.Helper()
	t.Parallel()
	const adminID = "77777777-8888-4999-8aaa-bbbbbbbbbbbb"
	var admin app.Actor
	runWaitClaimDenial(t, waitClaimDenialCase{
		key: "wait-owner-disabled",
		prepare: func(ctx context.Context, _ *taskRouteServer, store *sqlitestore.Store, _ app.Actor) error {
			if err := store.Users().CreateUser(ctx, persistence.UserAccount{
				ID: adminID, Username: "wait-admin", Status: persistence.UserStatusActive,
				CreatedAt: routeNow, UpdatedAt: routeNow,
			}); err != nil {
				return err
			}
			if err := store.Auth().SetRole(ctx, adminID, domain.RoleOwner, routeUserID, routeNow); err != nil {
				return err
			}
			if err := store.Auth().SetScopes(ctx, adminID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
				return err
			}
			admin = app.Actor{
				Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: adminID},
				Role:      domain.RoleOwner,
				Scopes:    []domain.ResourceScope{domain.InstanceScope()},
			}
			return nil
		},
		change: func(ctx context.Context, _ *taskRouteServer, store *sqlitestore.Store, _ app.Actor) error {
			if !cascade {
				// Model an active identity with a disabled owner so rejecting
				// the identity alone cannot satisfy the owner-state assertion.
				if err := store.Users().UpdateUserStatus(ctx, routeUserID, persistence.UserStatusDisabled); err != nil {
					return err
				}
				agent, err := store.Agents().GetAgentIdentity(ctx, routeAgentID)
				if err != nil {
					return err
				}
				if !agent.IsActive() {
					return fmt.Errorf("Agent should still be active")
				}
				return nil
			}
			auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store})
			if err != nil {
				return err
			}
			engine := tasksEngine(t, store)
			service, err := authsvc.New(store, authsvc.Config{
				Audit:             auditService,
				Clock:             routeClock{now: routeNow},
				RevokeUserTasksTx: engine.RevokeUserTasksTx,
			})
			if err != nil {
				return err
			}
			adminCtx := app.AuthContext{
				User: domain.User{
					ID: adminID, Username: "wait-admin", Role: domain.RoleOwner,
					Status: domain.UserStatusActive, Scopes: admin.Scopes,
				},
				EffectiveScopes: admin.Scopes,
			}
			disabled := domain.UserStatusDisabled
			if _, err := service.UpdateUser(ctx, adminCtx, routeUserID, app.UserPatchInput{Status: &disabled}); err != nil {
				return err
			}
			agent, err := store.Agents().GetAgentIdentity(ctx, routeAgentID)
			if err != nil {
				return err
			}
			if agent.Status() != contract.AgentIdentityStatusRevoked {
				return fmt.Errorf("Agent status after owner disable = %q, want revoked", agent.Status())
			}
			return nil
		},
		submitter: func(app.Actor) app.Actor { return admin },
	})
}

func TestClaimWaitCapabilityRemovalDeniesWithoutLease(t *testing.T) {
	t.Parallel()
	runWaitClaimDenial(t, waitClaimDenialCase{
		key: "wait-capability-removed",
		prepare: func(ctx context.Context, server *taskRouteServer, _ *sqlitestore.Store, operator app.Actor) error {
			return setWaitGrants(ctx, server, operator, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: routeNodeID})
		},
		change: func(ctx context.Context, server *taskRouteServer, _ *sqlitestore.Store, operator app.Actor) error {
			owner := operator
			owner.Role = domain.RoleOwner
			view, err := server.agents.SetCapabilities(ctx, owner, routeAgentID, []domain.AgentCapability{})
			if err != nil {
				return err
			}
			if len(view.Capabilities) != 0 {
				return fmt.Errorf("capabilities after removal = %v, want none", view.Capabilities)
			}
			return nil
		},
	})
}
