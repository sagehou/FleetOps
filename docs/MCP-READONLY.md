# FleetOps Read-Only MCP Surface

Implementation note for Issue #14. The normative protocol behaviour is
[MCP protocol profile](MCP-2026-07-28.md); this page records what the read-only surface
builds today, what it deliberately does not build, and where later Issues plug in.

## Scope

The read-only surface is MCP 2026-07-28 only. It is stateless: no `initialize` handshake, no
`Mcp-Session-Id`, no server-side per-caller state and no cache. Every request carries its
protocol revision, routing method and name, and is re-authenticated, re-authorized and
re-read.

The 2025-11-25 compatibility adapter is not implemented here and this core refuses that
revision with `-32022`; #34 owns it and must keep it isolated from the stateless core.

`internal/mcp` is a library, not a server. It exports `NewServer` and `Handle`, and the
transport (#34) owns the HTTP endpoint, the response stream and `net/http` entirely. The
package imports neither `net/http` nor `database/sql`, and a boundary test enforces that.

## Methods

| Method | Behaviour |
| --- | --- |
| `server/discover` | Advertises revision, capabilities, transport and instructions. No session is created. |
| `tools/list` | The caller's permission-filtered tool catalogue. |
| `tools/call` | Dispatches one tool after authorizing it. |
| `resources/list` | The caller's permission-filtered concrete resources. |
| `resources/templates/list` | The node resource template. |
| `resources/read` | Reads one node resource. |

Anything else is rejected with `-32601` before a handler runs, so an unimplemented capability
is never answered with an empty result. That includes `subscriptions/listen` and the Tasks
methods (#36), prompts and completion (#35), and every deprecated method.

## Tools

| Tool | Action | Reads |
| --- | --- | --- |
| `fleetops_list_nodes` | `nodes.list` | `app.NodeService.ListNodes` |
| `fleetops_get_node_status` | `nodes.read` | `app.NodeService.GetNode` |
| `fleetops_get_node_metrics` | `nodes.metrics.read` | `NodeMetricsReader` (see gaps) |

All three are annotated `readOnlyHint: true`, `destructiveHint: false`,
`idempotentHint: true` and `openWorldHint: false`. Annotations are advisory; the guarantee is
that no mutating handler exists in the package and the catalogue is not extensible at runtime.

Arguments are validated against the declared set, and an undeclared argument is rejected
rather than ignored: a caller that misspells a filter must not receive the unfiltered fleet
believing it was narrowed.

### Result envelope

A successful call returns a text block plus `structuredContent`. A failure inside an
authorized call returns `isError: true` and a `fleetops_problem` document with the same
stable `code`, `recovery` and `invalid_params` fields REST returns, so one client error table
covers both interfaces. An unknown or invisible tool is a protocol error (`-32602`), which is
what the protocol reserves for it.

Every result carries `resultType: "complete"` and `cacheScope: "private"`. Cache scope is
private because lists are permission-filtered per Agent; a shared cache must never reuse one
across authorization contexts. `ttlMs` is 0 because a permission reduction must be visible on
the next request (security invariant 8).

## Resources

| URI | Content |
| --- | --- |
| `fleetops://nodes` | The node collection visible to the caller. |
| `fleetops://nodes/{nodeId}` | One node as JSON. |

URIs are identity, not display: a rename does not change a URI, and a retired node keeps its
URI as a tombstone. Parsing is strict — a wrong scheme, authority, extra path segment, query
or fragment is rejected rather than ignored, because a lenient parser is how one URI ends up
addressing two objects.

Resources are read-only. There is no subscribe or watch; live updates arrive through
`subscriptions/listen`, which #36 owns.

## Authorization chain

Two layers answer authorization, and both run on every request:

1. **The application service.** Every read goes through `internal/app` with the caller's
   `app.Actor`, and the service authorizes server-side against resource scopes. This is the
   authoritative decision and it is not reimplemented here.
2. **The `Authorizer` port.** It decides what the surface shows and pre-checks each call. It
   exists because tool and resource catalogues are not application entities: nothing in
   `internal/app` lists "which tools may this Agent see".

The direction of trust is one-way: this package may hide more than the application service
allows, never less. A denial here is final; an allow here only means "continue to the
service", which authorizes again. List filtering is visibility, never authorization.

`NewServer` rejects a nil `Authorizer` instead of defaulting one, because a default would
either deny everything (a silent outage) or allow everything (a silent breach). `DenyAll` is
shipped for wiring that has no policy decision point yet: it exposes nothing.

Identity rules the surface enforces itself:

- An actor without a principal is rejected before any other work (`401`).
- An Agent actor must carry `OwningUserID`. Without it the application service cannot apply
  the permission ceiling, so the Agent would silently get whatever its own grants say.
- The actor is passed downstream unchanged, so `Transport` and `RequestID` reach audit.

Failures are fail-closed: an authorizer error becomes an internal failure, never an empty
list. An empty list would read as "no nodes", which is a different fact from "the policy store
is down".

## Anti-enumeration

`fleetops_get_node_status` for a node the caller may not read, and for a node that does not
exist, return the same `permission_denied` document. `resources/read` returns the same
`-32602` for an unreadable and an unknown resource, and never the reason. A refusal is decided
before the data layer is touched, so a denied call cannot confirm existence by timing either.

## Limits

| Limit | Value | Why |
| --- | --- | --- |
| Default page size | 20 | Fits a model context. |
| Maximum page size | 50 | Larger requests are clamped, and the applied size is reported. |
| Maximum tool result | 96 KiB | An oversized page becomes `payload_too_large`; a truncated document is never returned, because a short list is indistinguishable from a complete one. |
| Metric window | 24 h | A metric read is a scan; an unbounded range would turn a read-only surface into a load generator. |
| Metric points | 500 | Bounds one call. |

## Integration points still open

Each of these is a seam this Issue deliberately left unwired rather than inventing a
competing contract.

| Owner | What is missing | Current behaviour |
| --- | --- | --- |
| #8 | Real credential resolution and the `Authorizer` implementation | `Authorizer` is injected; `DenyAll` is the shipped default. |
| #10, #35 | A metric query path. The contract publishes metric *ingestion* and `app.TelemetryService` has no read method. | `fleetops_get_node_metrics` is advertised and returns `dependency_unavailable` with `recovery: contact_owner`. `NodeMetricsReader` is the port; do not add a second metric schema. |
| #34 | HTTP transport, response streams, 2025-11-25 compatibility | `Handle` returns a status plus the JSON-RPC body. No `net/http` in this package. |
| #36 | `subscriptions/listen` and the Tasks extension | Rejected with `-32601`; `subscription_leases_supported` is advertised as `false`. |
| #37 | Rate limiting policy | `Unlimited` is the placeholder. Inventing thresholds the owner never approved would imply protection the deployment does not have. |
| #31 | RBAC, resource scopes and the Agent permission ceiling | `ScopeAuthorizer`-style decisions live in the injected implementation, not here. |
| #33 | Audit sink for tool calls | The actor carries `Transport` and `RequestID` so the service records with MCP attribution. |

## What this surface refuses to do

- Implement a second HTTP stack, a session store or a cache.
- Parse a token, cookie or OIDC assertion.
- Read storage directly, or bypass application-service scope filtering.
- Write, transition, approve, cancel or retire anything.
- Return a truncated page, a fabricated scope or a tool whose data source is missing but which
  reports "no data".
- Log or return a secret, a `password`, a private key or an environment value.

## Verification

Tests live in `internal/mcp` and run in the `go` job of `.github/workflows/ci.yml` with the
race detector, like every other Go package.

| Test file | Covers |
| --- | --- |
| `protocol_test.go` | Statelessness, revision refusal, header/body agreement, Base64 name sentinel, malformed bodies, result envelope, resource URI parsing, catalogue/handler agreement. |
| `authorization_test.go` | The role × tool × node matrix, agent ceiling, permission reduction applying on the next request, fail-closed authorizer. |
| `boundary_test.go` | No transport or persistence import, no session identifier in executable code, documented method set. |
