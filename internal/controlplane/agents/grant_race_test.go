package agents_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Commit a competing change after the service's request checks and before it
// acquires the SQLite writer. No sleeps or assumptions about scheduling.
type grantBarrier struct {
	persistence.Store
	before func() error
}

func (b *grantBarrier) WriteTx(ctx context.Context, fn func(context.Context, persistence.Repositories) error) error {
	if err := b.before(); err != nil {
		return err
	}
	return b.Store.WriteTx(ctx, fn)
}

func TestAgentGrantRaceRechecksCurrentAuthority(t *testing.T) {
	for _, change := range []string{"caller", "owner", "caller_scope", "owner_scope", "capabilities", "capability_scope"} {
		t.Run(change, func(t *testing.T) {
			f := newFixture(t)
			agent := hostWriteEnrollAgent(t, f)
			ctx, now := f.ctx, f.clock.Now()
			caller := f.actor
			caller.Principal.ID = "29700002-0000-4000-8000-000000000001"
			caller.Role = domain.RoleAdmin
			id := caller.Principal.ID
			if err := f.store.Users().CreateUser(ctx, persistence.UserAccount{
				ID: id, Username: "grant-admin", DisplayName: "Grant Admin",
				Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := f.store.Auth().SetRole(ctx, id, caller.Role, f.actor.Principal.ID, now); err != nil {
				t.Fatal(err)
			}
			if err := f.store.Auth().SetScopes(ctx, id, caller.Scopes); err != nil {
				t.Fatal(err)
			}
			before, err := f.store.Agents().GetAgentIdentity(ctx, agent.ID)
			if err != nil {
				t.Fatal(err)
			}
			grants, err := f.store.RBAC().ListAgentPermissionGrants(ctx, agent.ID)
			if err != nil {
				t.Fatal(err)
			}
			entered := false
			barrier := &grantBarrier{Store: f.store, before: func() error {
				entered = true
				target := id
				if change == "owner" || change == "owner_scope" {
					target = before.OwningUserID
				}
				switch change {
				case "caller_scope", "owner_scope":
					return f.store.Auth().SetScopes(ctx, target, []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: f.other}})
				case "capability_scope":
					return f.store.Auth().SetScopes(ctx, target, []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: agent.NodeID}})
				default:
					return f.store.Auth().SetRole(ctx, target, domain.RoleViewer, f.actor.Principal.ID, now)
				}
			}}
			service, err := agents.New(agents.Config{Store: barrier, Clock: f.clock, TaskRevoker: f.tasks})
			if err != nil {
				t.Fatal(err)
			}
			if change == "capabilities" || change == "capability_scope" {
				caps := hostWriteAllCapabilities()
				caps[0].Scope = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: f.other}}
				_, err = service.SetCapabilities(ctx, caller, agent.ID, caps)
			} else {
				_, err = service.SetGrants(ctx, caller, agent.ID, app.AgentGrantInput{
					Permissions: []domain.Permission{domain.PermissionSystemdUnitWrite},
				})
			}
			if !entered || !isAuthCode(err, app.AuthCodePermissionDenied) {
				t.Fatalf("entered writer = %v, want transactional denial, got %v", entered, err)
			}
			after, err := f.store.Agents().GetAgentIdentity(ctx, agent.ID)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("rejected update changed identity or capabilities: %v", err)
			}
			got, err := f.store.RBAC().ListAgentPermissionGrants(ctx, agent.ID)
			if err != nil || !slices.Equal(got, grants) {
				t.Fatalf("rejected update changed grants to %v: %v", got, err)
			}
		})
	}
}

func TestGrantRevisionRaceAndAuthorizedReplay(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	agent := hostWriteEnrollAgent(t, f)
	ctx := f.ctx
	base, _, err := f.store.RBAC().AgentGrantVersion(ctx, agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	local := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: agent.NodeID}
	other := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: f.other}
	input := app.AgentGrantInput{
		Permissions: []domain.Permission{domain.PermissionResourcesRead, domain.PermissionNodesRead},
		Scopes:      []domain.ResourceScope{other, local},
	}
	keys := []string{"grant-race-a", "grant-race-b"}
	type outcome struct {
		request app.AgentGrantInput
		result  app.IdempotentResult[app.GrantSnapshot]
		err     error
	}
	start := make(chan struct{})
	outcomes := make(chan outcome, len(keys))
	for _, key := range keys {
		go func() {
			req := input
			req.IdempotencyKey = key
			<-start
			result, err := f.agents.ReplaceGrants(ctx, f.actor, agent.ID, req, base)
			outcomes <- outcome{req, result, err}
		}()
	}
	close(start)
	winner, loser := <-outcomes, <-outcomes
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || winner.result.Replayed || !isAuthCode(loser.err, app.AuthCodeConflict) {
		t.Fatalf("expected one successful writer and one version conflict: %v, %v", winner.err, loser.err)
	}
	first := winner.result.Value
	if first.Version <= base || !first.PermissionsExplicit || !first.ScopesExplicit {
		t.Fatalf("invalid grant receipt: %+v", first)
	}
	retry := winner.request
	retry.Scopes = []domain.ResourceScope{local, other}
	retry.Permissions = []domain.Permission{domain.PermissionNodesRead, domain.PermissionResourcesRead}
	got, err := f.agents.ReplaceGrants(ctx, f.actor, agent.ID, retry, base)
	if err != nil || !got.Replayed || !reflect.DeepEqual(got.Value, first) {
		t.Fatalf("reordered replay did not return original snapshot: %v", err)
	}
	changed := retry
	changed.Scopes = nil
	if _, err := f.agents.ReplaceGrants(ctx, f.actor, agent.ID, changed, base); !isAuthCode(err, app.AuthCodeIdempotencyConflict) {
		t.Fatalf("same key with omitted scope: %v", err)
	}
	if _, err := f.agents.ReplaceGrants(ctx, f.actor, agent.ID, retry, first.Version); !isAuthCode(err, app.AuthCodeIdempotencyConflict) {
		t.Fatalf("same key with new version: %v", err)
	}
	clearRequest := app.AgentGrantInput{Scopes: []domain.ResourceScope{}, IdempotencyKey: "grant-clear"}
	cleared, err := f.agents.ReplaceGrants(ctx, f.actor, agent.ID, clearRequest, first.Version)
	if err != nil || cleared.Value.Version <= first.Version || len(cleared.Value.Scopes) != 0 {
		t.Fatalf("clear after conflict: %v", err)
	}
	got, err = f.agents.ReplaceGrants(ctx, f.actor, agent.ID, retry, base)
	if err != nil || !got.Replayed || !reflect.DeepEqual(got.Value, first) {
		t.Fatalf("replay lost original response after newer grant: %v", err)
	}
	if v, _, err := f.store.RBAC().AgentGrantVersion(ctx, agent.ID); err != nil || v != cleared.Value.Version {
		t.Fatalf("replay rewrote the grant: %v", err)
	}
	if err := f.store.Auth().SetScopes(ctx, f.actor.Principal.ID, []domain.ResourceScope{local}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.agents.ReplaceGrants(ctx, f.actor, agent.ID, retry, base); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("replay returned now-invisible scope: %v", err)
	}
	if err := f.store.Auth().SetRole(ctx, f.actor.Principal.ID, domain.RoleViewer, f.actor.Principal.ID, f.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.agents.ReplaceGrants(ctx, f.actor, agent.ID, clearRequest, first.Version); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("former manager replayed grant: %v", err)
	}
}

func TestGrantOwnerDisabledBeforeWrite(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	agent := hostWriteEnrollAgent(t, f)
	ctx := f.ctx
	initial, err := f.agents.AgentGrants(ctx, f.actor, agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	head, err := f.store.Audit().AuditHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	entered := false
	barrier := &grantBarrier{Store: f.store, before: func() error {
		if entered {
			return nil
		}
		entered = true
		// Simulate the account becoming unavailable while the identity is
		// still active. Normal account deactivation also revokes the identity.
		return f.store.Users().UpdateUserStatus(ctx, f.actor.Principal.ID, persistence.UserStatusDisabled)
	}}
	service, err := agents.New(agents.Config{Store: barrier, Clock: f.clock, TaskRevoker: f.tasks})
	if err != nil {
		t.Fatal(err)
	}
	input := app.AgentGrantInput{Scopes: []domain.ResourceScope{}, IdempotencyKey: "scope-07"}
	for range 2 {
		_, err := service.ReplaceGrants(ctx, f.actor, agent.ID, input, initial.Version)
		if !entered || !isAuthCode(err, app.AuthCodePermissionDenied) {
			t.Fatalf("disabled owner was not refused: %v", err)
		}
	}
	version, explicit, err := f.store.RBAC().AgentGrantVersion(ctx, agent.ID)
	if err != nil || version != initial.Version || explicit != initial.ScopesExplicit {
		t.Fatalf("denial changed version or marker: %v", err)
	}
	stored, err := f.store.RBAC().ListAgentPermissionGrants(ctx, agent.ID)
	if err != nil || !slices.Equal(stored, initial.Permissions) {
		t.Fatalf("denial changed permission snapshot: %v", err)
	}
	scopes, err := f.store.RBAC().ListAgentScopeGrants(ctx, agent.ID)
	if err != nil || !slices.Equal(scopes, initial.Scopes) {
		t.Fatalf("denial changed scope snapshot: %v", err)
	}
	got, err := f.store.Audit().AuditHead(ctx)
	if err != nil || got != head {
		t.Fatalf("denial left a committed change audit: %v", err)
	}
	_, err = f.store.Auth().GetIdempotency(ctx, f.actor.Principal.ID, "agent.grants/"+agent.ID, auth.Digest(input.IdempotencyKey))
	if !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("denial left a replay record: %v", err)
	}
}
