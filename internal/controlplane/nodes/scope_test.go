package nodes_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestListNodesFiltersByScopeBeforePagination proves a group-scoped caller cannot have an
// inaccessible node consume the page boundary. The inaccessible node is alphabetically first,
// which is exactly the case a fetch-then-filter implementation would get wrong.
func TestListNodesFiltersByScopeBeforePagination(t *testing.T) {
	t.Parallel()
	service, store, owner := newService(t)
	ctx := context.Background()
	groupA := createGroup(t, store, "11111111-1111-4111-8111-111111111111", "group-a", nil)
	groupB := createGroup(t, store, "22222222-2222-4222-8222-222222222222", "group-b", nil)
	createNode(t, store, "33333333-3333-4333-8333-333333333331", "zzz-a1", &groupA)
	createNode(t, store, "33333333-3333-4333-8333-333333333332", "zzz-a2", &groupA)
	createNode(t, store, "33333333-3333-4333-8333-333333333333", "aaa-b1", &groupB)

	scoped := app.Actor{
		Principal: owner.Principal,
		Role:      domain.RoleViewer,
		Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: groupA}},
	}
	result, err := service.ListNodes(ctx, scoped, app.NodeFilter{}, app.PageRequest{Limit: 1})
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if len(result.Items) != 1 {
		t.Fatalf("items = %d, want one accessible node", len(result.Items))
	}
	if result.Items[0].NodeGroupID == nil || *result.Items[0].NodeGroupID != groupA {
		t.Errorf("returned node group = %v, want %s", result.Items[0].NodeGroupID, groupA)
	}
	if !result.Page.HasMore {
		t.Error("page must report the second accessible node, not hide it behind an inaccessible row")
	}
	if _, err := service.GetNode(ctx, scoped, "33333333-3333-4333-8333-333333333333"); err == nil {
		t.Error("a node in another group must not be readable")
	} else {
		var authErr *app.AuthError
		if !errors.As(err, &authErr) || authErr.Code != app.AuthCodePermissionDenied {
			t.Errorf("cross-group read error = %v, want permission_denied", err)
		}
	}
	all, err := service.ListNodes(ctx, owner, app.NodeFilter{}, app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("instance ListNodes: %v", err)
	}
	if len(all.Items) != 3 {
		t.Errorf("instance-wide list items = %d, want 3", len(all.Items))
	}
}

func createGroup(t *testing.T, store *sqlitestore.Store, id, name string, parent *domain.NodeGroupID) domain.NodeGroupID {
	t.Helper()
	group, err := domain.NewNodeGroup(domain.NodeGroupID(id), name, time.Date(2026, 7, 8, 9, 10, 11, 0, time.UTC))
	if err != nil {
		t.Fatalf("build node group: %v", err)
	}
	group.ParentGroupID = parent
	if err := store.NodeGroups().CreateNodeGroup(context.Background(), *group); err != nil {
		t.Fatalf("create node group: %v", err)
	}
	return group.ID
}

func createNode(t *testing.T, store *sqlitestore.Store, id, name string, group *domain.NodeGroupID) domain.NodeID {
	t.Helper()
	node, err := domain.NewNode(domain.NodeID(id), name, time.Date(2026, 7, 8, 9, 10, 11, 0, time.UTC))
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	node.NodeGroupID = group
	if err := store.Nodes().CreateNode(context.Background(), *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	return node.ID
}
