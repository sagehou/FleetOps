// Package fixtures holds the reusable test data every FleetOps integration case
// shares: MCP conformance vectors, the multi-user/multi-Agent authorization
// matrix and the threat-model registry.
//
// Feature issues extend these files instead of writing their own copies. The
// harness validates them, so a fixture that becomes stale or self-contradictory
// fails the required check.
package fixtures

import "github.com/sagehou/FleetOps/internal/domain/contract"

// MCPVector is one MCP wire-level conformance vector.
//
// It is deliberately expressed against the transport, not against a Go client,
// so both the 2026-07-28 adapter and the 2025-11-25 compatibility adapter in
// Issue #34 can replay exactly the same table.
type MCPVector struct {
	// Name is the stable vector id.
	Name string
	// Revision is the protocol revision sent in MCP-Protocol-Version.
	Revision string
	// Method is the HTTP method; GET covers the deprecated HTTP+SSE stream.
	Method string
	// Path overrides the endpoint path. Empty means "/mcp".
	Path string
	// Body is the raw JSON-RPC body. Empty sends no body.
	Body string
	// RoutingHeaders sends Mcp-Method. The 2026-07-28 profile requires it on
	// every request; Mcp-Name is sent only when the method addresses one named
	// capability, which the contract defines as optional.
	RoutingHeaders bool
	// McpName is sent as Mcp-Name when RoutingHeaders is set and this is
	// non-empty. Methods such as server/discover address no single capability.
	McpName string
	// SessionID is sent as Mcp-Session-Id when non-empty.
	SessionID string
	// ExpectedStatus is the HTTP status the server must answer.
	ExpectedStatus int
	// ExpectedRPCError is the JSON-RPC error code the server must answer with,
	// or zero when a result is expected.
	ExpectedRPCError int
	// ExpectedRejection is the contract rejection code the server must report,
	// or empty when the request is expected to be accepted.
	ExpectedRejection string
	// Note explains why the vector exists.
	Note string
}

// MCPProtocol2026 and MCPProtocol2025 are the two supported revisions.
//
// The values are the generated wire constants, so a contract change that
// renames a revision breaks the harness instead of silently leaving a stale
// string in a fixture.
const (
	MCPProtocol2026 = string(contract.MCPProtocolRevisionX2026X07X28)
	MCPProtocol2025 = string(contract.MCPProtocolRevisionX2025X11X25)
)

// MCPVectors returns the cross-revision conformance table.
//
// Coverage:
//   - the 2026 stateless profile accepts a request with routing headers and no
//     protocol session;
//   - the 2026 profile rejects a request without routing metadata, because the
//     headers are part of the spec rather than an optional nicety;
//   - the 2026 profile rejects a protocol session, so a 2025 assumption cannot
//     leak into the primary path;
//   - the 2025 compatibility profile requires its session handshake;
//   - the deprecated HTTP+SSE transport is refused, never emulated.
func MCPVectors() []MCPVector {
	return []MCPVector{
		{
			Name:             "2026-discover-with-routing-headers",
			Revision:         MCPProtocol2026,
			Method:           "POST",
			Body:             `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`,
			RoutingHeaders:   true,
			ExpectedStatus:   200,
			ExpectedRPCError: 0,
			Note:             "Stateless discovery is the 2026 entry point; it addresses no single named capability, so Mcp-Name is omitted.",
		},
		{
			Name:             "2026-tools-list-with-routing-headers",
			Revision:         MCPProtocol2026,
			Method:           "POST",
			Body:             `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
			RoutingHeaders:   true,
			McpName:          "tools/list",
			ExpectedStatus:   200,
			ExpectedRPCError: 0,
			Note:             "Tool listing works without any session.",
		},
		{
			Name:              "2026-rejects-missing-routing-headers",
			Revision:          MCPProtocol2026,
			Method:            "POST",
			Body:              `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`,
			RoutingHeaders:    false,
			ExpectedStatus:    400,
			ExpectedRPCError:  0,
			ExpectedRejection: "mcp_method_missing",
			Note:              "Mcp-Method is required routing metadata on every 2026-07-28 request.",
		},
		{
			Name:              "2026-rejects-protocol-session",
			Revision:          MCPProtocol2026,
			Method:            "POST",
			Body:              `{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}}`,
			RoutingHeaders:    true,
			McpName:           "tools/list",
			SessionID:         "sess-from-2025-adapter",
			ExpectedStatus:    400,
			ExpectedRPCError:  0,
			ExpectedRejection: "mcp_method_unsupported",
			Note:              "A 2025 session must not leak into the stateless core, which has no session at all.",
		},
		{
			Name:             "2025-initialize-opens-session",
			Revision:         MCPProtocol2025,
			Method:           "POST",
			Body:             `{"jsonrpc":"2.0","id":5,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"conformance","version":"0.0.0"}}}`,
			ExpectedStatus:   200,
			ExpectedRPCError: 0,
			Note:             "The compatibility adapter still owns a handshake.",
		},
		{
			Name:              "2025-tools-list-needs-session",
			Revision:          MCPProtocol2025,
			Method:            "POST",
			Body:              `{"jsonrpc":"2.0","id":6,"method":"tools/list","params":{}}`,
			ExpectedStatus:    400,
			ExpectedRPCError:  0,
			ExpectedRejection: "mcp_method_unsupported",
			Note:              "A compatibility request without a session is refused by the isolated adapter.",
		},
		{
			Name:              "unsupported-revision-is-refused",
			Revision:          "2023-01-01",
			Method:            "POST",
			Body:              `{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}`,
			RoutingHeaders:    true,
			McpName:           "tools/list",
			ExpectedStatus:    400,
			ExpectedRPCError:  0,
			ExpectedRejection: "version_unsupported",
			Note:              "Only the two pinned revisions are supported.",
		},
		{
			Name:             "http-sse-get-stream-is-refused",
			Revision:         MCPProtocol2026,
			Method:           "GET",
			Path:             "/sse",
			ExpectedStatus:   405,
			ExpectedRPCError: 0,
			Note:             "The deprecated HTTP+SSE transport must not be served.",
		},
		{
			Name:             "streamable-http-rejects-get",
			Revision:         MCPProtocol2026,
			Method:           "GET",
			Body:             "",
			RoutingHeaders:   true,
			ExpectedStatus:   405,
			ExpectedRPCError: 0,
			Note:             "The 2026 stream is POST-only; a legacy GET stream is not emulated.",
		},
	}
}

// AuthzDecision is the outcome a case expects from one authorization check.
type AuthzDecision string

// Decisions an authorization case may expect.
const (
	Allow AuthzDecision = "allow"
	Deny  AuthzDecision = "deny"
)

// PrincipalKind is the contract-defined kind of authenticated principal.
//
// It is an alias, not a copy: the wire values come from the generated contract
// owned by Issue #3, so a fixture can never drift from the API it describes.
type PrincipalKind = contract.PrincipalKind

// Principal kinds. A human user, an Agent identity and a service identity are
// never interchangeable.
const (
	// User is a human account.
	User = contract.PrincipalKindUser
	// Agent is an Agent identity, which belongs to an owning human user.
	Agent = contract.PrincipalKindAgent
	// Service is a non-human service identity such as a backup orchestrator.
	Service = contract.PrincipalKindService
)

// Principal is one actor in the authorization matrix.
type Principal struct {
	// ID is the stable principal id.
	ID string
	// Kind is human, agent or service.
	Kind PrincipalKind
	// Role is the FleetOps role preset: owner, admin, operator or viewer.
	Role string
	// Owner is the human user an Agent belongs to. Empty for humans.
	Owner string
	// OwnerScopes is the owning account's resource scope. It is only set for Agents and
	// drives the ceiling intersection in the matrix decision.
	OwnerScopes []string
	// OwnerDisabled models a deactivated owning account. An Agent of a disabled account
	// is denied even if its own scope still names the resource.
	OwnerDisabled bool
	// Scopes are the resource scopes granted to the principal.
	Scopes []string
}

// AuthzCase is one row of the multi-user/multi-Agent authorization matrix.
type AuthzCase struct {
	// Name is the stable case id.
	Name string
	// Principal is the actor making the request.
	Principal Principal
	// Action is the operation being attempted, for example "evidence.export".
	Action string
	// Resource is the resource scope the action targets.
	Resource string
	// Expected is allow or deny.
	Expected AuthzDecision
	// Invariant is the security-invariant id this row protects, for example
	// "identity.7".
	Invariant string
	// Issue is the GitHub Issue that owns the authorization decision.
	Issue string
}

// AuthorizationMatrix returns the negative-heavy authorization table.
//
// Issue #31 owns the authorizer, #44–#49 own evidence export authorization and
// #14/#35 own the MCP surface. Until those land the harness validates the matrix
// itself and reports execution as pending rather than pretending the checks ran:
// a decided-but-unverified row is the one thing a security matrix must not hide.
func AuthorizationMatrix() []AuthzCase {
	return []AuthzCase{
		{
			Name:      "viewer-cannot-export-evidence",
			Principal: Principal{ID: "user-viewer", Kind: User, Role: "viewer", Scopes: []string{"node:a"}},
			Action:    "evidence.export",
			Resource:  "node:a",
			Expected:  Deny,
			Invariant: "identity.7",
			Issue:     "#44",
		},
		{
			Name:      "operator-can-export-task-evidence",
			Principal: Principal{ID: "user-operator", Kind: User, Role: "operator", Scopes: []string{"node:a"}},
			Action:    "evidence.export",
			Resource:  "node:a",
			Expected:  Allow,
			Invariant: "identity.7",
			Issue:     "#44",
		},
		{
			Name:      "operator-cannot-read-unscoped-node",
			Principal: Principal{ID: "user-operator", Kind: User, Role: "operator", Scopes: []string{"node:a"}},
			Action:    "resource.read",
			Resource:  "node:b",
			Expected:  Deny,
			Invariant: "identity.4",
			Issue:     "#31",
		},
		{
			Name: "agent-cannot-exceed-owner-scope",
			Principal: Principal{
				ID: "agent-1", Kind: Agent, Role: "operator", Owner: "user-operator",
				OwnerScopes: []string{"node:a"},
				Scopes:      []string{"node:a", "node:b"},
			},
			Action:    "resource.read",
			Resource:  "node:b",
			Expected:  Deny,
			Invariant: "identity.3",
			Issue:     "#31",
		},
		{
			Name: "agent-inherits-owner-read-scope",
			Principal: Principal{
				ID: "agent-2", Kind: Agent, Role: "operator", Owner: "user-operator",
				OwnerScopes: []string{"node:a"},
				Scopes:      []string{"node:a"},
			},
			Action:    "resource.read",
			Resource:  "node:a",
			Expected:  Allow,
			Invariant: "identity.3",
			Issue:     "#31",
		},
		{
			Name: "deactivated-user-agent-is-denied",
			Principal: Principal{
				ID: "agent-3", Kind: Agent, Role: "operator", Owner: "user-deactivated",
				OwnerScopes:   []string{"node:a"},
				OwnerDisabled: true,
				Scopes:        []string{"node:a"},
			},
			Action:    "resource.read",
			Resource:  "node:a",
			Expected:  Deny,
			Invariant: "identity.8",
			Issue:     "#31",
		},
		{
			Name:      "service-identity-cannot-use-human-session",
			Principal: Principal{ID: "svc-backup", Kind: Service, Role: "operator", Scopes: []string{"node:a"}},
			Action:    "evidence.export",
			Resource:  "node:a",
			Expected:  Deny,
			Invariant: "identity.1",
			Issue:     "#8",
		},
		{
			Name: "agent-graph-visibility-requires-both-endpoints",
			Principal: Principal{
				ID: "agent-4", Kind: Agent, Role: "operator", Owner: "user-operator",
				OwnerScopes: []string{"node:a"},
				Scopes:      []string{"node:a"},
			},
			Action:    "graph.relationship.read",
			Resource:  "node:a->node:b",
			Expected:  Deny,
			Invariant: "identity.5",
			Issue:     "#41",
		},
	}
}
