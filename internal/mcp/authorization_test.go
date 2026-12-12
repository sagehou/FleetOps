package mcp_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Authorization-negative tests.
//
// The contract freezes no role enum — a profile carries `roles []string` because custom
// roles exist — so this file does not invent one. It builds the matrix the product's preset
// roles imply (Viewer, Operator, Admin, Owner, plus an Agent capped by its owning user) as a
// role → grant table, drives it through one fake Authorizer, and asserts for every
// role × tool × node triple:
//
//   - a tool appears in tools/list only when the role may use it;
//   - a call is refused with `permission_denied` when the role may not use it, including a
//     directly addressed node it holds no scope for;
//   - a refusal happens before the data layer is touched, so "filtered" can never be
//     mistaken for "authorized";
//   - a permission reduction applies to the very next request with no cache to clear.

// matrixNode is one node in the fixture fleet, with the scope a role is granted on.
type matrixNode struct {
	ID domain.NodeID
	// Group is the node group a group-scoped grant addresses.
	Group domain.NodeGroupID
	// VisibleTo lists the roles that hold a read grant on this node.
	VisibleTo []string
	// MetricsVisibleTo lists the roles that may read this node's metrics. It is a separate
	// list because telemetry visibility is independent of inventory visibility.
	MetricsVisibleTo []string
}

// matrixRole is one role's grants.
type matrixRole struct {
	// Name is a fixture label, not a contract value.
	Name string
	// Kind is the principal kind the role authenticates as.
	Kind contract.PrincipalKind
	// CanListNodes is the instance-wide list grant.
	CanListNodes bool
	// CeilingForAgent, when set on a human role, is the grant set an Agent owned by that
	// user inherits, capped by it.
	CeilingForAgent *matrixRole
}

// The fixture fleet.
var matrixNodes = []matrixNode{
	{ID: "node-shared", Group: "group-core", VisibleTo: []string{"viewer", "operator", "admin", "owner"}, MetricsVisibleTo: []string{"operator", "admin", "owner"}},
	{ID: "node-ops-only", Group: "group-core", VisibleTo: []string{"operator", "admin", "owner"}, MetricsVisibleTo: []string{"operator", "admin", "owner"}},
	{ID: "node-admin-only", Group: "group-secret", VisibleTo: []string{"admin", "owner"}, MetricsVisibleTo: []string{"admin", "owner"}},
	{ID: "node-owner-only", Group: "group-secret", VisibleTo: []string{"owner"}, MetricsVisibleTo: []string{"owner"}},
}

// The fixture roles. They mirror the presets the product documents; the names are fixtures,
// not contract values.
var (
	roleViewer   = matrixRole{Name: "viewer", Kind: contract.PrincipalKindUser, CanListNodes: true}
	roleOperator = matrixRole{Name: "operator", Kind: contract.PrincipalKindUser, CanListNodes: true}
	roleAdmin    = matrixRole{Name: "admin", Kind: contract.PrincipalKindUser, CanListNodes: true}
	roleOwner    = matrixRole{Name: "owner", Kind: contract.PrincipalKindUser, CanListNodes: true}
	// A suspended identity holds no grant at all: nothing is visible and nothing is callable.
	roleSuspended = matrixRole{Name: "suspended", Kind: contract.PrincipalKindUser}
	// An Agent is capped by its owning user: it inherits the user's grants and nothing more.
	roleAgentOfViewer = matrixRole{Name: "agent-of-viewer", Kind: contract.PrincipalKindAgent, CeilingForAgent: &roleViewer}
	roleAgentOfOwner  = matrixRole{Name: "agent-of-owner", Kind: contract.PrincipalKindAgent, CeilingForAgent: &roleOwner}
)

// allRoles is every role the matrix covers.
func allRoles() []matrixRole {
	return []matrixRole{roleViewer, roleOperator, roleAdmin, roleOwner, roleSuspended, roleAgentOfViewer, roleAgentOfOwner}
}

// effectiveRole resolves an Agent's role to the ceiling it is capped by.
func effectiveRole(role matrixRole) matrixRole {
	if role.CeilingForAgent != nil {
		return *role.CeilingForAgent
	}
	return role
}

// authorizerFor builds the Authorizer that enforces the matrix for one role.
func authorizerFor(role matrixRole) *fakeAuthorizer {
	effective := effectiveRole(role)
	allowed := map[mcp.Action][]string{}
	if effective.CanListNodes {
		allowed[mcp.ActionListNodes] = []string{"*"}
	}
	readable := []string{}
	metricReadable := []string{}
	for _, node := range matrixNodes {
		if contains(effective.Name, node.VisibleTo) {
			readable = append(readable, string(node.ID))
		}
		if contains(effective.Name, node.MetricsVisibleTo) {
			metricReadable = append(metricReadable, string(node.ID))
		}
	}
	if len(readable) > 0 {
		allowed[mcp.ActionReadNode] = readable
	}
	if len(metricReadable) > 0 {
		allowed[mcp.ActionReadNodeMetrics] = metricReadable
	}
	return &fakeAuthorizer{allowed: allowed}
}

// contains reports whether value is in list.
func contains(value string, list []string) bool {
	for _, candidate := range list {
		if candidate == value {
			return true
		}
	}
	return false
}

// matrixNodeService builds the fake data layer for the fixture fleet.
func matrixNodeService(t *testing.T) *fakeNodeService {
	t.Helper()
	nodes := make([]domain.Node, 0, len(matrixNodes))
	for _, node := range matrixNodes {
		hydrated := testNode(t, string(node.ID), contract.NodeStatusActive, string(node.ID))
		group := node.Group
		hydrated.NodeGroupID = &group
		nodes = append(nodes, hydrated)
	}
	return newFakeNodeService(t, nodes...)
}

// toolsForRole returns the tool names the matrix says a role may use.
//
// A tool is advertised when the role holds the action on at least one node. Which nodes is
// decided per call, because a tool that acts on a node cannot be pre-filtered to a node set
// without either leaking that set or advertising a tool that always fails.
func toolsForRole(role matrixRole) []string {
	grants := authorizerFor(role).allowed
	names := []string{}
	if _, ok := grants[mcp.ActionListNodes]; ok {
		names = append(names, "fleetops_list_nodes")
	}
	if len(grants[mcp.ActionReadNode]) > 0 {
		names = append(names, "fleetops_get_node_status")
	}
	if len(grants[mcp.ActionReadNodeMetrics]) > 0 {
		names = append(names, "fleetops_get_node_metrics")
	}
	return names
}

// TestToolVisibilityMatrixCoversEveryRole is the positive half of the matrix: what each role
// is offered, stated once so the negative half can be asserted against it.
func TestToolVisibilityMatrixCoversEveryRole(t *testing.T) {
	t.Parallel()

	for _, role := range allRoles() {
		t.Run(role.Name, func(t *testing.T) {
			t.Parallel()
			server := newServer(t, authorizerFor(role), matrixNodeService(t), nil)
			actor := actorFor(role.Kind, "principal-"+role.Name)
			got := sortedCopy(toolsOf(t, resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", nil)))))
			want := sortedCopy(toolsForRole(role))
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("tools/list = %v, want %v", got, want)
			}
		})
	}
}

// TestNegativeMatrixRefusesUngrantedToolAndNode is the negative half: every role × tool ×
// node triple that is not granted must be refused, and the refusal must not read the node.
func TestNegativeMatrixRefusesUngrantedToolAndNode(t *testing.T) {
	t.Parallel()

	for _, role := range allRoles() {
		for _, node := range matrixNodes {
			for _, tool := range []string{"fleetops_get_node_status", "fleetops_get_node_metrics"} {
				// The metrics tool needs the metric port to reach the denial path, so a
				// fake reader is installed; a denial must happen before it is consulted.
				t.Run(fmt.Sprintf("%s/%s/%s", role.Name, tool, node.ID), func(t *testing.T) {
					t.Parallel()

					effective := effectiveRole(role)
					visibleSet := node.VisibleTo
					if tool == "fleetops_get_node_metrics" {
						visibleSet = node.MetricsVisibleTo
					}
					wantAllowed := contains(effective.Name, visibleSet)

					metrics := &fakeMetrics{}
					nodes := matrixNodeService(t)
					server := newServer(t, authorizerFor(role), nodes, metrics)
					actor := actorFor(role.Kind, "principal-"+role.Name)

					reply := server.Handle(context.Background(), callTool(actor, tool, map[string]any{"node_id": node.ID}))
					if reply.Status != 200 {
						// The action is not granted on any node, so the tool is not visible
						// and the call is refused at the protocol layer.
						if wantAllowed {
							t.Fatalf("status = %d, want 200 for a granted call (body %+v)", reply.Status, reply.Body)
						}
						if code := int(errorOf(t, reply)["code"].(float64)); code != -32602 {
							t.Errorf("error code = %d, want -32602 for an invisible tool", code)
						}
						if len(nodes.readCalls) != 0 {
							t.Errorf("a refused call read %v", nodes.readCalls)
						}
						return
					}
					result := resultOf(t, reply)
					allowed := result["isError"] != true

					if allowed != wantAllowed {
						t.Fatalf("allowed = %t, want %t (role %s, node %s)", allowed, wantAllowed, role.Name, node.ID)
					}
					if !wantAllowed {
						problem, ok := result["fleetops_problem"].(map[string]any)
						if !ok {
							t.Fatalf("refusal carries no problem document: %+v", result)
						}
						if problem["code"] != "permission_denied" {
							t.Errorf("refusal code = %v, want permission_denied", problem["code"])
						}
						if problem["recovery"] != "request_permission" {
							t.Errorf("recovery = %v, want request_permission", problem["recovery"])
						}
						// A refused call must not have reached the data layer.
						if len(nodes.readCalls) != 0 {
							t.Errorf("a refused call read %v", nodes.readCalls)
						}
						if metrics.query.NodeID != "" {
							t.Errorf("a refused metrics call reached the metric reader")
						}
					}
				})
			}
		}
	}
}

// TestListOnlyReturnsGrantedNodes is the filter-not-authorization check: the list is
// narrowed to what the role may read, and every returned node is one the role holds.
func TestListOnlyReturnsGrantedNodes(t *testing.T) {
	t.Parallel()

	for _, role := range allRoles() {
		t.Run(role.Name, func(t *testing.T) {
			t.Parallel()

			effective := effectiveRole(role)
			server := newServer(t, authorizerFor(role), matrixNodeService(t), nil)
			actor := actorFor(role.Kind, "principal-"+role.Name)

			reply := server.Handle(context.Background(), callTool(actor, "fleetops_list_nodes", nil))
			if !effective.CanListNodes {
				// No list grant means the tool is not advertised, so the call is refused at
				// the protocol layer rather than answered with an empty page. An empty page
				// would look like "the fleet is empty", which is a different fact.
				if reply.Status == 200 {
					t.Fatalf("a role without a list grant was answered with a page")
				}
				return
			}
			result := resultOf(t, reply)
			if result["isError"] == true {
				t.Fatalf("a list-granted role was refused: %+v", result["fleetops_problem"])
			}

			structured := result["structuredContent"].(map[string]any)
			items, _ := structured["items"].([]any)
			for _, entry := range items {
				item := entry.(map[string]any)
				id := item["id"].(string)
				for _, node := range matrixNodes {
					if string(node.ID) != id {
						continue
					}
					if !contains(effective.Name, node.VisibleTo) {
						t.Errorf("list returned %s, which %s holds no grant on", id, effective.Name)
					}
				}
			}

			// A role with a list grant but no read grants on any node gets an empty page,
			// which is a materially different answer from an error and must stay so.
			if len(items) == 0 && effective.CanListNodes {
				hasReadGrant := false
				for _, node := range matrixNodes {
					if contains(effective.Name, node.VisibleTo) {
						hasReadGrant = true
					}
				}
				if hasReadGrant {
					t.Errorf("list returned no items for %s although it holds read grants", effective.Name)
				}
			}
		})
	}
}

// TestAgentCeilingNeverExceedsOwningUser is the permission-ceiling invariant: an Agent's
// visible set is the owning user's set, never wider, and a grant the user lacks stays
// invisible to the Agent even when the Agent holds it directly.
func TestAgentCeilingNeverExceedsOwningUser(t *testing.T) {
	t.Parallel()

	nodes := matrixNodeService(t)

	// The user's own view.
	userServer := newServer(t, authorizerFor(roleViewer), nodes, nil)
	userActor := actorFor(contract.PrincipalKindUser, "user-viewer")
	userTools := sortedCopy(toolsOf(t, resultOf(t, userServer.Handle(context.Background(), request(userActor, "tools/list", "", nil)))))
	userReply := resultOf(t, userServer.Handle(context.Background(), callTool(userActor, "fleetops_list_nodes", nil)))
	userItems := userReply["structuredContent"].(map[string]any)["items"].([]any)

	// The Agent owned by that user.
	agentServer := newServer(t, authorizerFor(roleAgentOfViewer), nodes, nil)
	agentActor := actorFor(contract.PrincipalKindAgent, "agent-of-viewer")
	agentTools := sortedCopy(toolsOf(t, resultOf(t, agentServer.Handle(context.Background(), request(agentActor, "tools/list", "", nil)))))
	agentReply := resultOf(t, agentServer.Handle(context.Background(), callTool(agentActor, "fleetops_list_nodes", nil)))
	agentItems := agentReply["structuredContent"].(map[string]any)["items"].([]any)

	if fmt.Sprint(agentTools) != fmt.Sprint(userTools) {
		t.Errorf("agent tools = %v, user tools = %v; the ceiling must not widen the agent's set", agentTools, userTools)
	}
	if len(agentItems) != len(userItems) {
		t.Errorf("agent sees %d node(s), owning user sees %d; the ceiling must not widen visibility", len(agentItems), len(userItems))
	}

	// The surface cannot by itself compare an Agent's grants with the owning user's — that
	// is #31's job inside the authorization service. What it must guarantee is that the
	// actor it hands downstream always carries the owning user, so the ceiling can be
	// applied at all; TestAgentActorCarriesOwningUser covers that half.
}

// TestAgentActorCarriesOwningUser proves the transport contract this surface depends on: an
// Agent actor must carry the owning user, otherwise the application service cannot apply the
// ceiling and the Agent silently gets whatever its own grants say.
func TestAgentActorCarriesOwningUser(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		actor   app.Actor
		wantErr bool
	}{
		{
			name: "agent without owning user",
			actor: app.Actor{
				Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
				Transport: domain.TransportMCP,
			},
			wantErr: true,
		},
		{
			name: "agent with owning user",
			actor: app.Actor{
				Principal:    domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
				OwningUserID: ptrTo(domain.UserID("user-1")),
				Transport:    domain.TransportMCP,
			},
			wantErr: false,
		},
		{
			name: "human user",
			actor: app.Actor{
				Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-1"},
				Transport: domain.TransportMCP,
			},
			wantErr: false,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}}}
			server := newServer(t, authorizer, matrixNodeService(t), nil)

			reply := server.Handle(context.Background(), request(testCase.actor, "tools/list", "", nil))
			refused := reply.Status != 200
			if refused != testCase.wantErr {
				t.Fatalf("refused = %t, want %t (status %d)", refused, testCase.wantErr, reply.Status)
			}
			if testCase.wantErr {
				problem := errorOf(t, reply)["data"].(map[string]any)
				if problem["code"] != "validation_failed" {
					t.Errorf("problem code = %v, want validation_failed", problem["code"])
				}
				if len(authorizer.calls) != 0 {
					t.Errorf("an actor without a permission ceiling reached the authorizer")
				}
			}
		})
	}
}

// TestPermissionReductionAppliesToTheNextRequest proves nothing is cached: the same server
// and the same actor see the reduction immediately.
func TestPermissionReductionAppliesToTheNextRequest(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListNodes: {"*"},
		mcp.ActionReadNode:  {"*"},
	}}
	server := newServer(t, authorizer, matrixNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindUser, "user-operator")

	before := sortedCopy(toolsOf(t, resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", nil)))))
	if len(before) != 2 {
		t.Fatalf("before reduction: tools = %v, want 2", before)
	}

	// Narrow the grant to one node on the live authorizer, exactly as a scope reduction
	// would. The tool stays advertised — the caller can still read one node — but every
	// other node must become unreadable on the very next request.
	authorizer.allowed[mcp.ActionReadNode] = []string{"node-shared"}

	after := sortedCopy(toolsOf(t, resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", nil)))))
	if len(after) != 2 {
		t.Errorf("after narrowing: tools = %v, want both tools still advertised", after)
	}
	narrowed := resultOf(t, server.Handle(context.Background(), callTool(actor, "fleetops_get_node_status", map[string]any{"node_id": "node-admin-only"})))
	if narrowed["isError"] != true {
		t.Errorf("a node outside the narrowed scope stayed readable")
	}
	stillReadable := resultOf(t, server.Handle(context.Background(), callTool(actor, "fleetops_get_node_status", map[string]any{"node_id": "node-shared"})))
	if stillReadable["isError"] == true {
		t.Errorf("the one remaining granted node became unreadable")
	}

	// Revoking the action entirely removes the tool from the catalogue, with no cache to
	// clear and no re-login required.
	delete(authorizer.allowed, mcp.ActionReadNode)
	revoked := sortedCopy(toolsOf(t, resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", nil)))))
	if len(revoked) != 1 || revoked[0] != "fleetops_list_nodes" {
		t.Errorf("after revocation: tools = %v, want only fleetops_list_nodes", revoked)
	}
}

// TestFailClosedAuthorizerRefusesEverything proves an authorizer failure is a denial, not an
// empty success: a decision that cannot be made must never look like "nothing to show".
func TestFailClosedAuthorizerRefusesEverything(t *testing.T) {
	t.Parallel()

	broken := &fakeAuthorizer{err: fmt.Errorf("policy store unavailable")}
	server := newServer(t, broken, matrixNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindUser, "user-owner")

	reply := server.Handle(context.Background(), request(actor, "tools/list", "", nil))
	if reply.Status == 200 {
		t.Fatalf("status = 200, want a failure when the authorizer cannot decide")
	}
	if code := int(errorOf(t, reply)["code"].(float64)); code != -32603 {
		t.Errorf("error code = %d, want -32603 (internal error)", code)
	}

	// A decision that could not be made must not be answered with data either. It is a
	// server-side failure, so it is reported as one rather than as "no result", which would
	// look like a node that does not exist.
	callReply := server.Handle(context.Background(), callTool(actor, "fleetops_get_node_status", map[string]any{"node_id": "node-shared"}))
	if callReply.Status != 500 {
		t.Fatalf("status = %d, want 500 when the authorizer cannot decide", callReply.Status)
	}
	if code := int(errorOf(t, callReply)["code"].(float64)); code != -32603 {
		t.Errorf("error code = %d, want -32603", code)
	}
}

// TestDenyAllAuthorizerIsTheSafeDefault proves the shipped placeholder exposes nothing.
func TestDenyAllAuthorizerIsTheSafeDefault(t *testing.T) {
	t.Parallel()

	server := newServer(t, mcp.DenyAll{}, matrixNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindUser, "user-owner")

	if tools := toolsOf(t, resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", nil)))); len(tools) != 0 {
		t.Errorf("tools/list = %v, want an empty catalogue", tools)
	}

	resources := resultOf(t, server.Handle(context.Background(), request(actor, "resources/list", "", nil)))
	if items, _ := resources["resources"].([]any); len(items) != 0 {
		t.Errorf("resources/list = %v, want an empty catalogue", items)
	}

	// The tool is not advertised, so the call is refused at the protocol layer. It must not
	// reach the data layer and must not be answered with an empty success.
	reply := server.Handle(context.Background(), callTool(actor, "fleetops_get_node_status", map[string]any{"node_id": "node-shared"}))
	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400 for a call under DenyAll", reply.Status)
	}
	if code := int(errorOf(t, reply)["code"].(float64)); code != -32602 {
		t.Errorf("error code = %d, want -32602", code)
	}
}
