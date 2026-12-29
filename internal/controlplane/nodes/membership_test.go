package nodes_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func TestNodeMembershipAuthorization(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	service, store, owner := newService(t)
	a := createGroup(t, store, "11111111-1111-4111-8111-111111111111", "first", nil)
	b := createGroup(t, store, "22222222-2222-4222-8222-222222222222", "second", nil)
	scoped := owner
	scoped.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: a}}
	input := app.NodeCreateInput{DisplayName: "original", NodeGroupID: &a, IdempotencyKey: "create-in-first"}
	created, err := service.CreateNode(ctx, scoped, input)
	if err != nil {
		t.Fatal(err)
	}
	id := created.Value.ID
	nodeOnly := owner
	nodeOnly.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: id}}
	newInput := input
	newInput.IdempotencyKey = "direct-node-only"
	if _, err := service.CreateNode(ctx, nodeOnly, newInput); !isCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("direct node grant created a member: %v", err)
	}
	name := "unauthorized"
	for _, actor := range []app.Actor{scoped, nodeOnly} {
		for _, target := range []*domain.NodeGroupID{&b, nil} {
			got, err := service.UpdateNodeMetadata(ctx, actor, id, app.NodeMetadataPatch{DisplayName: &name, NodeGroupID: &target})
			if !isCode(err, app.AuthCodePermissionDenied) || got.ID != "" {
				t.Fatalf("unauthorized move returned data or wrong error: %v", err)
			}
		}
	}
	original, err := service.GetNode(ctx, scoped, id)
	if err != nil || original.DisplayName != input.DisplayName || original.NodeGroupID == nil || *original.NodeGroupID != a {
		t.Fatalf("denied change persisted: %v", err)
	}
	both := owner
	both.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: a}, {Type: contract.ScopeTypeNodeGroup, ID: b}}
	target := &b
	moved, err := service.UpdateNodeMetadata(ctx, both, id, app.NodeMetadataPatch{NodeGroupID: &target})
	if err != nil || moved.NodeGroupID == nil || *moved.NodeGroupID != b {
		t.Fatalf("permitted move failed: %v", err)
	}
	target = &a
	if _, err := service.UpdateNodeMetadata(ctx, scoped, id, app.NodeMetadataPatch{NodeGroupID: &target}); !isCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("inaccessible source: %v", err)
	}
	if result, err := service.CreateNode(ctx, scoped, input); !isCode(err, app.AuthCodePermissionDenied) || result.Value.ID != "" {
		t.Fatalf("replay exposed a moved node: %v", err)
	}
	result, err := service.CreateNode(ctx, both, input)
	if err != nil || !result.Replayed || result.Value.NodeGroupID == nil || *result.Value.NodeGroupID != b {
		t.Fatalf("authorized replay lost the current group: %v", err)
	}
	currentOnly := owner
	currentOnly.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: b}}
	for _, actor := range []app.Actor{currentOnly, nodeOnly} {
		replay, err := service.CreateNode(ctx, actor, input)
		if err != nil || !replay.Replayed || replay.Value.ID != id {
			t.Fatalf("current visibility should permit readback: %v", err)
		}
	}
	writeOnly := currentOnly
	writeOnly.Permissions = []domain.Permission{domain.PermissionNodesWrite}
	if _, err := service.CreateNode(ctx, writeOnly, input); !isCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("replay without read permission: %v", err)
	}
	target = nil
	if got, err := service.UpdateNodeMetadata(ctx, owner, id, app.NodeMetadataPatch{NodeGroupID: &target}); err != nil || got.NodeGroupID != nil {
		t.Fatalf("instance ungroup failed: %v", err)
	}
}

func TestNodeMembershipArchiveAndRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	service, store, actor := newService(t)
	groupID := createGroup(t, store, "33333333-3333-4333-8333-333333333333", "archive", nil)
	input := app.NodeCreateInput{DisplayName: "member", NodeGroupID: &groupID, IdempotencyKey: "before-archive"}
	created, err := service.CreateNode(ctx, actor, input)
	if err != nil {
		t.Fatal(err)
	}
	group, err := store.NodeGroups().GetNodeGroup(ctx, groupID)
	if err != nil {
		t.Fatal(err)
	}
	change := func(trigger string) {
		t.Helper()
		if err := group.ApplyTrigger(trigger, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if err := store.NodeGroups().UpdateNodeGroup(ctx, group); err != nil {
			t.Fatal(err)
		}
	}
	change("archived")
	replay, err := service.CreateNode(ctx, actor, input)
	if err != nil || !replay.Replayed || replay.Value.ID != created.Value.ID {
		t.Fatalf("original replay failed: %v", err)
	}
	input.DisplayName = "other"
	if _, err := service.CreateNode(ctx, actor, input); !isCode(err, app.AuthCodeIdempotencyConflict) {
		t.Fatalf("conflicting body: %v", err)
	}
	input.IdempotencyKey = "after-archive"
	if _, err := service.CreateNode(ctx, actor, input); !isCode(err, app.AuthCodeConflict) {
		t.Fatalf("new member in archived group: %v", err)
	}
	if _, err := store.Nodes().FindNodeCreateIdempotency(ctx, actor.Principal.ID, input.IdempotencyKey); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("failed creation consumed key: %v", err)
	}
	name := "renamed"
	target := &groupID
	patch := app.NodeMetadataPatch{DisplayName: &name, NodeGroupID: &target}
	if _, err := service.UpdateNodeMetadata(ctx, actor, created.Value.ID, patch); err != nil {
		t.Fatalf("existing member edit: %v", err)
	}
	const outside = "44444444-4444-4444-8444-444444444444"
	createNode(t, store, outside, "outside", nil)
	if _, err := service.UpdateNodeMetadata(ctx, actor, outside, patch); !isCode(err, app.AuthCodeConflict) {
		t.Fatalf("move into archived group: %v", err)
	}
	if n, err := store.NodeGroups().CountMembers(ctx, groupID); err != nil || n != 1 {
		t.Fatalf("archived members = %d, %v", n, err)
	}
	change("restored")
	if result, err := service.CreateNode(ctx, actor, input); err != nil || result.Replayed {
		t.Fatalf("retry after restore: %v", err)
	}
}

func TestNodeMembershipConcurrentEdits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	service, store, actor := newService(t)
	const id = "55555555-5555-4555-8555-555555555555"
	createNode(t, store, id, "before", nil)
	parent := createGroup(t, store, "77777777-7777-4777-8777-777777777777", "parent", nil)
	group := createGroup(t, store, "66666666-6666-4666-8666-666666666666", "target", &parent)
	target := &group
	name := "after"
	tags := []string{"edge"}
	results := make(chan error, 3)
	start := make(chan struct{})
	for _, patch := range []app.NodeMetadataPatch{{NodeGroupID: &target}, {DisplayName: &name}, {Tags: &tags}} {
		go func() {
			<-start
			_, err := service.UpdateNodeMetadata(ctx, actor, id, patch)
			results <- err
		}()
	}
	close(start)
	for range 3 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	got, err := service.GetNode(ctx, actor, id)
	if err != nil || got.NodeGroupID == nil || *got.NodeGroupID != group || got.DisplayName != name || len(got.Tags) != 1 || got.Tags[0] != tags[0] {
		t.Fatalf("concurrent edits lost metadata: %v", err)
	}
}
