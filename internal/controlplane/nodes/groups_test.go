package nodes_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/nodes"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

func TestNodeGroupScopedPagination(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	service, store, owner := newService(t)
	parent := createGroup(t, store, "11111111-1111-4111-8111-111111111111", "a", nil)
	a := createGroup(t, store, "22222222-2222-4222-8222-222222222222", "Ä", &parent)
	b := createGroup(t, store, "33333333-3333-4333-8333-333333333333", "Ä", nil)
	const node = "44444444-4444-4444-8444-444444444444"
	createNode(t, store, node, "member", &a)
	for _, tc := range []struct {
		filter persistence.NodeGroupFilter
		want   int
	}{
		{persistence.NodeGroupFilter{}, 3},
		{persistence.NodeGroupFilter{Scoped: true}, 0},
		{persistence.NodeGroupFilter{AllowedGroupIDs: []string{a}}, 1},
		{persistence.NodeGroupFilter{Scoped: true, Unrestricted: true, AllowedGroupIDs: []string{a}}, 3},
	} {
		page, err := store.NodeGroups().ListNodeGroups(ctx, tc.filter, persistence.Page{Limit: 10})
		if err != nil || len(page.Items) != tc.want || (tc.want == 1 && page.Items[0].ID != a) {
			t.Fatalf("filter %+v: %+v %v", tc.filter, page, err)
		}
	}
	scoped := owner
	scoped.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: a}, {Type: contract.ScopeTypeNodeGroup, ID: b}}
	for order, ids := range map[string][]string{"asc": {a, b}, "desc": {b, a}} {
		req := app.PageRequest{Limit: 1, Order: order}
		for i, id := range ids {
			page, err := service.ListNodeGroups(ctx, scoped, req)
			if err != nil || len(page.Items) != 1 || page.Items[0].ID != id || page.Page.HasMore != (i == 0) {
				t.Fatalf("order %s page %d: %+v %v", order, i, page, err)
			}
			got, err := service.GetNodeGroup(ctx, scoped, id)
			if err != nil || got.ParentGroupID != nil || page.Items[0].ParentGroupID != nil ||
				got.MemberCount != page.Items[0].MemberCount || (got.MemberCount == 1) != (id == a) {
				t.Fatalf("scope or count mismatch: %+v %v", got, err)
			}
			req.Cursor = page.Page.NextCursor
		}
	}
	if _, err := service.GetNodeGroup(ctx, scoped, parent); !isCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("hidden parent: %v", err)
	}
	for _, scopes := range [][]domain.ResourceScope{{}, {{Type: contract.ScopeTypeNode, ID: node}}} {
		scoped.Scopes = scopes
		page, err := service.ListNodeGroups(ctx, scoped, app.PageRequest{})
		if err != nil || len(page.Items) != 0 || page.Page.HasMore {
			t.Fatalf("unexpected groups: %+v %v", page, err)
		}
	}
	agent, denied := owner, owner
	agent.Principal.Kind = contract.PrincipalKindAgent
	denied.Permissions = []domain.Permission{}
	for _, actor := range []app.Actor{agent, denied} {
		if _, err := service.ListNodeGroups(ctx, actor, app.PageRequest{}); !isCode(err, app.AuthCodePermissionDenied) {
			t.Fatalf("list without permission: %v", err)
		}
		if _, err := service.CreateNodeGroup(ctx, actor, app.NodeGroupCreateInput{}); !isCode(err, app.AuthCodePermissionDenied) {
			t.Fatalf("create without permission: %v", err)
		}
	}
}

func TestNodeGroupLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	service, store, owner := newService(t)
	input := app.NodeGroupCreateInput{Name: "root", IdempotencyKey: "create-root"}
	root, err := service.CreateNodeGroup(ctx, owner, input)
	if err != nil {
		t.Fatal(err)
	}
	scoped := owner
	scoped.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: root.Value.ID}}
	if _, err := service.CreateNodeGroup(ctx, scoped, input); !isCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("root replay without instance grant: %v", err)
	}
	input = app.NodeGroupCreateInput{Name: "child", ParentGroupID: &root.Value.ID, IdempotencyKey: "create-child"}
	type outcome struct {
		result app.IdempotentResult[domain.NodeGroup]
		err    error
	}
	results := make(chan outcome, 2)
	for range 2 {
		go func() {
			result, err := service.CreateNodeGroup(ctx, scoped, input)
			results <- outcome{result, err}
		}()
	}
	first, second := <-results, <-results
	id := first.result.Value.ID
	if first.err != nil || second.err != nil || id == "" || second.result.Value.ID != id || first.result.Replayed == second.result.Replayed {
		t.Fatalf("duplicate delivery: %+v %+v", first, second)
	}
	manager := scoped
	manager.Permissions = []domain.Permission{domain.PermissionNodeGroupsManage}
	if got, err := service.CreateNodeGroup(ctx, manager, input); !isCode(err, app.AuthCodePermissionDenied) || got.Value.ID != "" {
		t.Fatalf("replay without read permission: %v", err)
	}
	changed := input
	changed.Name = "different"
	if _, err := service.CreateNodeGroup(ctx, scoped, changed); !isCode(err, app.AuthCodeIdempotencyConflict) {
		t.Fatalf("key conflict: %v", err)
	}
	const key = "archive-child"
	if err := service.ArchiveNodeGroup(ctx, scoped, id, key); !isCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("implicit child scope: %v", err)
	}
	createNode(t, store, "55555555-5555-4555-8555-555555555555", "existing", &id)
	for _, k := range []string{key, key, "another-key"} {
		if err := service.ArchiveNodeGroup(ctx, owner, id, k); err != nil {
			t.Fatal(err)
		}
	}
	if err := service.ArchiveNodeGroup(ctx, owner, root.Value.ID, key); !isCode(err, app.AuthCodeIdempotencyConflict) {
		t.Fatalf("changed archive target: %v", err)
	}
	head, err := store.Audit().AuditHead(ctx)
	if err != nil || head.HeadSequence != 3 {
		t.Fatalf("unexpected audit head: %+v %v", head, err)
	}
	group, err := service.GetNodeGroup(ctx, owner, id)
	if err != nil || group.Status() != contract.NodeGroupStatusArchived || group.MemberCount != 1 {
		t.Fatalf("lost archived group: %+v %v", group, err)
	}
	if _, err := service.CreateNode(ctx, owner, app.NodeCreateInput{DisplayName: "late", NodeGroupID: &id, IdempotencyKey: "late-member"}); !isCode(err, app.AuthCodeConflict) {
		t.Fatalf("new member in archived group: %v", err)
	}
	changed.ParentGroupID, changed.IdempotencyKey = &id, "late-child"
	if _, err := service.CreateNodeGroup(ctx, owner, changed); !isCode(err, app.AuthCodeConflict) {
		t.Fatalf("new child in archived group: %v", err)
	}
	if err := group.ApplyTrigger("restored", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := store.NodeGroups().UpdateNodeGroup(ctx, group); err != nil {
		t.Fatal(err)
	}
	path := store.Path()
	dir := filepath.Dir(filepath.Dir(path))
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path: path, BackupDirectory: filepath.Join(dir, "backups"), RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	recorder, err := audit.New(audit.Config{Store: reopened})
	if err != nil {
		t.Fatal(err)
	}
	again, err := nodes.New(nodes.Config{Store: reopened, Audit: recorder})
	if err != nil {
		t.Fatal(err)
	}
	replay, err := again.CreateNodeGroup(ctx, scoped, input)
	if err != nil || !replay.Replayed || replay.Value.ID != id || !replay.Value.CreatedAt.Equal(first.result.Value.CreatedAt) {
		t.Fatalf("restart replay: %+v %v", replay, err)
	}
	if err := again.ArchiveNodeGroup(ctx, owner, id, key); err != nil {
		t.Fatal(err)
	}
	current, err := again.GetNodeGroup(ctx, owner, id)
	if err != nil || current.Status() != contract.NodeGroupStatusActive {
		t.Fatalf("old request re-archived restored group: %v", err)
	}
	for range 2 {
		go func() {
			results <- outcome{err: again.ArchiveNodeGroup(ctx, owner, id, "new-archive")}
		}()
	}
	for range 2 {
		if got := <-results; got.err != nil {
			t.Fatal(got.err)
		}
	}
	after, err := reopened.Audit().AuditHead(ctx)
	if err != nil || after.HeadSequence != head.HeadSequence+1 {
		t.Fatalf("duplicate archive events: %+v %v", after, err)
	}
	event, err := reopened.Audit().GetAuditEvent(ctx, after.HeadSequence)
	if err != nil || event.Action != "node_group.archived" || len(event.Target) != 1 || event.Target[0].ID != id {
		t.Fatalf("missing archive audit target: %v", err)
	}
}

type failingGroupAudit struct {
	event domain.AuditEvent
}

var errGroupAudit = errors.New("audit failure after append")

func (a *failingGroupAudit) RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	saved, err := repos.Audit().AppendAuditEvent(ctx, event)
	if err != nil {
		return saved, err
	}
	a.event = saved
	return saved, errGroupAudit
}

func TestNodeGroupAuditRollback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	service, store, owner := newService(t)
	recorder := &failingGroupAudit{}
	broken, err := nodes.New(nodes.Config{Store: store, Audit: recorder})
	if err != nil {
		t.Fatal(err)
	}
	input := app.NodeGroupCreateInput{Name: "private-name", Description: "private-description", IdempotencyKey: "private-key"}
	if _, err := broken.CreateNodeGroup(ctx, owner, input); !errors.Is(err, errGroupAudit) {
		t.Fatalf("missing audit failure: %v", err)
	}
	data, err := json.Marshal(recorder.event)
	if err != nil || strings.Contains(string(data), "private-") || recorder.event.Action != "node_group.created" {
		t.Fatalf("invalid audit event: %v", err)
	}
	page, err := service.ListNodeGroups(ctx, owner, app.PageRequest{})
	if err != nil || len(page.Items) != 0 {
		t.Fatalf("failed creation persisted: %v", err)
	}
	created, err := service.CreateNodeGroup(ctx, owner, input)
	if err != nil || created.Replayed {
		t.Fatalf("retry failed: %v", err)
	}
	id := created.Value.ID
	if err := broken.ArchiveNodeGroup(ctx, owner, id, input.IdempotencyKey); !errors.Is(err, errGroupAudit) {
		t.Fatalf("missing archive failure: %v", err)
	}
	head, err := store.Audit().AuditHead(ctx)
	if err != nil || head.HeadSequence != 1 {
		t.Fatalf("audit rollback: %+v %v", head, err)
	}
	group, err := service.GetNodeGroup(ctx, owner, id)
	if err != nil || group.Status() != contract.NodeGroupStatusActive {
		t.Fatalf("failed archive persisted: %v", err)
	}
	if err := service.ArchiveNodeGroup(ctx, owner, id, input.IdempotencyKey); err != nil {
		t.Fatal(err)
	}
	group, err = service.GetNodeGroup(ctx, owner, id)
	if err != nil || group.Status() != contract.NodeGroupStatusArchived {
		t.Fatalf("archive retry failed: %v", err)
	}
}
