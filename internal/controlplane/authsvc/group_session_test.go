package authsvc_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/nodes"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Exercise the same persisted session across a hierarchy edit and a scope revocation.
func TestNodeGroupSessionScopeRefresh(t *testing.T) {
	ctx := context.Background()
	auth, store, clock := newService(t)
	_, secret := setupOwner(t, auth, clock)
	owner := contextFor(loginWithTOTP(t, auth, clock, secret))
	service, err := nodes.New(nodes.Config{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	root, err := service.CreateNodeGroup(ctx, owner.Actor(domain.TransportInternal), app.NodeGroupCreateInput{
		Name: "parent", IdempotencyKey: "scope-parent",
	})
	if err != nil {
		t.Fatal(err)
	}
	created, err := auth.CreateUser(ctx, owner, app.UserCreateInput{
		Username: "group-admin", DisplayName: "Group Admin", Role: domain.RoleAdmin,
		Scopes: []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: root.Value.ID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	session := loginAndEnroll(t, auth, clock, "group-admin", created.TemporaryPassword)
	current := func() app.Actor {
		t.Helper()
		principal, err := auth.Authenticate(ctx, session.SessionToken, testOrigin)
		if err != nil {
			t.Fatal(err)
		}
		return principal.Actor(domain.TransportInternal)
	}
	input := app.NodeGroupCreateInput{Name: "child", ParentGroupID: &root.Value.ID, IdempotencyKey: "scope-child"}
	child, err := service.CreateNodeGroup(ctx, current(), input)
	if err != nil {
		t.Fatal(err)
	}
	id := child.Value.ID
	visible, err := service.GetNodeGroup(ctx, current(), id)
	if err != nil || visible.ParentGroupID == nil || *visible.ParentGroupID != root.Value.ID {
		t.Fatalf("new child missing from expanded scope: %v", err)
	}
	node := app.NodeCreateInput{DisplayName: "member", NodeGroupID: &id, IdempotencyKey: "scope-node"}
	member, err := service.CreateNode(ctx, current(), node)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := service.CreateNode(ctx, current(), node); err != nil || !replay.Replayed || replay.Value.ID != member.Value.ID {
		t.Fatalf("authorized replay failed: %v", err)
	}

	// Scope assignment is a repository operation until the administrative API exists.
	if err := store.Auth().SetScopes(ctx, created.User.ID, nil); err != nil {
		t.Fatal(err)
	}
	denied := func(err error, returnedID string) {
		t.Helper()
		var failure *app.AuthError
		if !errors.As(err, &failure) || failure.Code != app.AuthCodePermissionDenied || returnedID != "" {
			t.Fatalf("expected denial without a resource: %v", err)
		}
	}
	actor := current()
	if !actor.Can(domain.PermissionNodeGroupsManage) || !actor.Can(domain.PermissionNodesWrite) || !actor.NodeScope().Empty() {
		t.Fatal("scope removal must preserve role permissions and remove all group grants")
	}
	page, err := service.ListNodeGroups(ctx, actor, app.PageRequest{})
	if err != nil || len(page.Items) != 0 || page.Page.HasMore {
		t.Fatalf("group list after scope removal: %v", err)
	}
	group, err := service.GetNodeGroup(ctx, current(), id)
	denied(err, group.ID)
	replayed, err := service.CreateNodeGroup(ctx, current(), input)
	denied(err, replayed.Value.ID)
	replayedNode, err := service.CreateNode(ctx, current(), node)
	denied(err, replayedNode.Value.ID)
	denied(service.ArchiveNodeGroup(ctx, current(), id, "scope-archive"), "")
	original, err := service.GetNodeGroup(ctx, owner.Actor(domain.TransportInternal), id)
	if err != nil || original.Status() != contract.NodeGroupStatusActive || original.MemberCount != 1 {
		t.Fatalf("denied requests changed the original group: %v", err)
	}
	saved, err := service.GetNode(ctx, owner.Actor(domain.TransportInternal), member.Value.ID)
	if err != nil || saved.NodeGroupID == nil || *saved.NodeGroupID != id {
		t.Fatalf("member changed after scope removal: %v", err)
	}
}
