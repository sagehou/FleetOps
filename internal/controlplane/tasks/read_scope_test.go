package tasks_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

func TestTaskReadScopeMatchesEveryTarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.seedPackageResource(t)
	a := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: testNodeID}
	b := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: testOtherNodeID}
	group := domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: testNodeGroup}
	resource := domain.ResourceScope{Type: contract.ScopeTypeResource, ID: packageResourceID()}
	missing := domain.ResourceScope{Type: contract.ScopeTypeResource, ID: "missing-resource"}
	targets := [][]domain.ResourceScope{
		{a}, {b}, {a, b}, {group}, {resource}, {a, group, resource}, {b, resource},
		{a, missing}, {a, domain.InstanceScope()}, {},
	}
	ids := make([]string, len(targets))
	for i, scopes := range targets {
		ids[i] = fmt.Sprintf("aaaa0000-0000-4000-8000-%012d", i)
		task, err := domain.NewTask(ids[i], domain.OperationSystemdRestart, contract.RiskLevelHigh,
			operator().Principal, testNow.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		task.Targets = scopes
		expires := testNow.Add(time.Hour)
		task.ExpiresAt = &expires
		if err := h.store.Tasks().CreateTask(ctx, *task); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name   string
		scopes []domain.ResourceScope
		want   []int
	}{
		{"no grants", nil, nil},
		{"one node", []domain.ResourceScope{a}, []int{0, 4}},
		{"other node", []domain.ResourceScope{b}, []int{1}},
		{"both nodes", []domain.ResourceScope{a, b}, []int{0, 1, 2, 4, 6}},
		{"group", []domain.ResourceScope{group}, []int{0, 3, 4, 5}},
		{"group and node", []domain.ResourceScope{group, b}, []int{0, 1, 2, 3, 4, 5, 6}},
		{"resource does not grant a node", []domain.ResourceScope{resource}, nil},
		{"instance", []domain.ResourceScope{domain.InstanceScope()}, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actor := operator()
			actor.Scopes = tc.scopes
			page, err := h.engine.ListTasks(ctx, actor, app.TaskFilter{}, app.PageRequest{Limit: 20})
			if err != nil {
				t.Fatal(err)
			}
			if len(page.Items) != len(tc.want) || page.Page.HasMore || page.Page.NextCursor != "" {
				t.Fatalf("got %d tasks, page %+v, want indices %v", len(page.Items), page.Page, tc.want)
			}
			visible := make(map[string]bool)
			for i, index := range tc.want {
				if page.Items[i].ID != ids[index] {
					t.Fatalf("item %d = %s, want %s", i, page.Items[i].ID, ids[index])
				}
				visible[ids[index]] = true
			}
			for _, id := range ids {
				detail, err := h.engine.GetTask(ctx, actor, id)
				if visible[id] {
					if err != nil || detail.ID != id {
						t.Fatalf("listed task %s unreadable: %v", id, err)
					}
				} else if !isPermissionDenied(err) || detail.ID != "" {
					t.Fatalf("unlisted task %s should be denied, got %v", id, err)
				}
			}
		})
	}
}

func TestAgentTaskReadsRequireLiveOwnedLeaseAndScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	holder := agentActor(testAgentID)
	holder.Permissions = []domain.Permission{
		domain.PermissionResourcesRead, domain.PermissionTasksRead, domain.PermissionSystemdUnitWrite,
	}
	if err := h.store.RBAC().SetAgentPermissionGrants(ctx, testAgentID,
		[]domain.Permission{domain.PermissionResourcesRead, domain.PermissionTasksRead, domain.PermissionSystemdUnitWrite},
		testUserID, testNow); err != nil {
		t.Fatalf("seed holder grants: %v", err)
	}
	check := func(actor app.Actor, allowed bool) {
		t.Helper()
		page, err := h.engine.ListTasks(ctx, actor, app.TaskFilter{}, app.PageRequest{Limit: 1})
		if err != nil || page.Page.HasMore || page.Page.NextCursor != "" {
			t.Fatalf("unexpected list result: %+v, %v", page.Page, err)
		}
		detail, err := h.engine.GetTask(ctx, actor, task.ID)
		if allowed {
			if len(page.Items) != 1 || page.Items[0].ID != task.ID || err != nil || detail.ID != task.ID {
				t.Fatalf("expected holder access, got %d items and detail error %v", len(page.Items), err)
			}
		} else if len(page.Items) != 0 || !isPermissionDenied(err) || detail.ID != "" {
			t.Fatalf("expected no access, got %d items and detail error %v", len(page.Items), err)
		}
	}

	check(holder, false)
	claim, err := h.engine.ClaimTask(ctx, holder, systemdClaim())
	if err != nil || claim.Task == nil || claim.Task.ID != task.ID {
		t.Fatalf("expected a lease: %v", err)
	}
	check(holder, true)
	other := holder
	other.Principal.ID = testOtherAgent
	other.Scopes = []domain.ResourceScope{domain.InstanceScope()}
	check(other, false)
	narrowed := holder
	narrowed.Scopes = nil
	check(narrowed, false)
	denied := holder
	denied.Permissions = nil
	if _, err := h.engine.ListTasks(ctx, denied, app.TaskFilter{}, app.PageRequest{}); !isPermissionDenied(err) {
		t.Fatalf("list without tasks.read: %v", err)
	}
	if _, err := h.engine.GetTask(ctx, denied, task.ID); !isPermissionDenied(err) {
		t.Fatalf("detail without tasks.read: %v", err)
	}
	// The sweeper has not cleared the owner, but the lease is no longer live.
	h.clock.Advance(h.engine.LeaseDuration())
	check(holder, false)
}
