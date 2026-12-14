package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// fingerprintNodeService returns two nodes and records how often the collection was read.
type fingerprintNodeService struct {
	app.NodeService
	nodes     []domain.Node
	listCalls int
}

// ListNodes returns both nodes without filtering; the authorizer is the filter under test.
func (f *fingerprintNodeService) ListNodes(context.Context, app.Actor, app.NodeFilter, app.PageRequest) (app.ListResult[domain.Node], error) {
	f.listCalls++
	return app.ListResult[domain.Node]{
		Items: append([]domain.Node(nil), f.nodes...),
		Page:  app.Page{Limit: defaultPageLimit},
	}, nil
}

// fingerprintAuthorizer allows the collection and node n1 to everyone, but node n2 only when
// the actor still holds nodes.read. It models a permission reduction on the same principal.
type fingerprintAuthorizer struct{}

// Authorize implements Authorizer.
func (fingerprintAuthorizer) Authorize(_ context.Context, actor app.Actor, target Target) (Decision, error) {
	switch target.Action {
	case ActionListNodes:
		return Decision{Allowed: true}, nil
	case ActionReadNode:
		if target.NodeID == nil || *target.NodeID == "n1" {
			return Decision{Allowed: true}, nil
		}
		if actor.Can(domain.PermissionNodesRead) {
			return Decision{Allowed: true}, nil
		}
		return deny("permission_not_granted"), nil
	default:
		return deny("unexpected_action"), nil
	}
}

// TestGrantsFingerprintChangesWithPermissions proves a permission reduction changes the cache
// key and the filtered body. The same principal and URI must not reuse a body produced under
// wider grants: the second read has to miss the cache and re-filter node n2 away.
func TestGrantsFingerprintChangesWithPermissions(t *testing.T) {
	t.Parallel()

	nodes := &fingerprintNodeService{}
	for _, id := range []string{"n1", "n2"} {
		node, err := domain.HydrateNode(id, contract.NodeStatusActive, id)
		if err != nil {
			t.Fatalf("hydrate node %s: %v", id, err)
		}
		nodes.nodes = append(nodes.nodes, *node)
	}
	server, err := NewServer(Config{
		Services:   app.Services{Nodes: nodes},
		Authorizer: fingerprintAuthorizer{},
		Info:       ServerInfo{Name: "fleetops", Version: "test"},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	wide := app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-fingerprint"},
		Permissions: []domain.Permission{domain.PermissionMCPRead, domain.PermissionNodesRead},
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
	}
	narrow := wide
	narrow.Permissions = []domain.Permission{domain.PermissionMCPRead}
	if grantsFingerprint(wide) == grantsFingerprint(narrow) {
		t.Fatal("a permission reduction did not change the grants fingerprint")
	}

	readCollection := func(actor app.Actor) NodeListView {
		body, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "resources/read",
			"params":  map[string]any{"uri": "fleetops://nodes"},
		})
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		reply := server.Handle(context.Background(), Call{
			Actor:           actor,
			ProtocolVersion: string(Revision20260728),
			Method:          string(MethodResourcesRead),
			Name:            "fleetops://nodes",
			Body:            body,
		})
		if reply.Status != 200 || reply.Body == nil {
			t.Fatalf("resources/read = %d (%+v), want 200", reply.Status, reply.Body)
		}
		result, ok := reply.Body.Result.(readResourceResult)
		if !ok || len(result.Contents) != 1 {
			t.Fatalf("result = %#v, want one resource content block", reply.Body.Result)
		}
		var view NodeListView
		if err := json.Unmarshal([]byte(result.Contents[0].Text), &view); err != nil {
			t.Fatalf("decode node collection: %v", err)
		}
		return view
	}

	if view := readCollection(wide); len(view.Items) != 2 {
		t.Fatalf("wide read returned %d nodes, want 2", len(view.Items))
	}
	if view := readCollection(narrow); len(view.Items) != 1 || view.Items[0].ID != "n1" {
		t.Fatalf("narrow read returned %v, want only n1", view.Items)
	}
	if nodes.listCalls != 2 {
		t.Errorf("data layer calls = %d, want 2: the narrow read must miss the wide cache", nodes.listCalls)
	}
}
