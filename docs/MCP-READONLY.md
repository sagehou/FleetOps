# FleetOps MCP Surface: read tools, task control and controlled operations

Implementation note for Issues #14, #34, #36 and #21. The normative protocol behaviour is
[MCP protocol profile](MCP-2026-07-28.md); this page records what the surface builds today,
what it deliberately does not build, and where later Issues plug in. The observation tools are
read-only by construction; #36 adds the Tasks extension and a cooperative cancellation fallback;
#21 adds four controlled-operation tools that create a Dry Run plan or bind an already approved
plan, never approve it. See [OPERATIONS.md](OPERATIONS.md#mcp-surface).


## Scope

The surface is MCP 2026-07-28 only. It is stateless at the protocol layer: no `initialize`
handshake, no `Mcp-Session-Id` and no per-caller conversation. Every request carries its
protocol revision, routing method and name, and is re-authenticated and re-authorized.

Issue #35 adds a bounded application-level read cache for resources. It is not protocol
state: an entry is keyed by the canonical URI and the caller's grants fingerprint, is never
shared across authorization contexts, and is invalidated after a write commits. Every cache
hit still runs the catalogue authorization, and a permission or scope reduction changes the
fingerprint so the next request misses the cache.

The required integration case `mcp/recheck-on-call` signs in with MFA, discovers the
node status tool and reads two nodes through the collection on both profiles. It
narrows the test account in temporary SQLite, then checks the original browser and
2025 compatibility session against both the removed and retained nodes. The case
also checks denial audits and subscription admission. It closes the authorized
2026 stream before narrowing, so it does not exercise delivery on an open stream.
This isolated fixture directly narrows the sole Owner to exercise session rechecks.
The management API forbids self-editing. The separate scoped-account case uses the
management API to change a second account.

The 2025-11-25 profile is served by the isolated `internal/controlplane/mcpcompat` adapter
behind the transport's revision switch; this core still refuses that revision with `-32022`
on its own, so a missing adapter cannot silently degrade into stateless behaviour with the
wrong semantics. The Control Plane mounts both profiles at `/mcp`; see
[MCP protocol profile](MCP-2026-07-28.md#fleetops-transport-implementation-issue-34).

`internal/mcp` is a library, not a server. It exports `NewServer` and `Handle`, and the
transport (#34) owns the HTTP endpoint, the response stream and `net/http` entirely. The
package imports neither `net/http` nor `database/sql`, and a boundary test enforces that.

## Methods

| Method | Behaviour |
| --- | --- |
| `server/discover` | Advertises revision, capabilities, transport, `request_metadata` and instructions. No session is created. |
| `tools/list` | The caller's permission-filtered tool catalogue. |
| `tools/call` | Dispatches one tool after authorizing it. |
| `resources/list` | The caller's permission-filtered concrete resources. |
| `resources/templates/list` | The node and node-scoped templates, plus task, policy and plan templates when their service is wired. |
| `resources/read` | Reads one resource with the optional `_meta["fleetops/freshness"]` mode. |
| `prompts/list` | The built-in diagnostic prompts visible to this caller. |
| `prompts/get` | Renders one prompt with permission-filtered, escaped resource context. |
| `completion/complete` | Bounded, scope-filtered completion for a prompt, resource or FleetOps tool reference. |
| `subscriptions/listen` | Validates and authorizes the filter and returns a stream plan. The transport (#34) writes the SSE stream; #36 supplies task status/progress content. |
| `tasks/get` | Returns the Tasks-extension view of one durable task. |
| `tasks/cancel` | Requests a cooperative cancellation through the Task Engine. |
| `tasks/update` | Authorizes a task and returns the extension's empty acknowledgement (MRTR seam). |

Anything else is rejected with `-32601` before a handler runs, so an unimplemented capability
is never answered with an empty result. That includes every deprecated method. The Tasks
methods are 2026-07-28 only and are refused by the 2025 adapter; tools, resources, prompts and
completion are translated by the isolated adapter.

### Discovery contract

`server/discover` follows `McpServerDiscoverRequest` / `McpServerDiscoverResult` in
`api/openapi/components/mcp.yaml`, which #3 froze:

- The request takes `client_info` (`name`, `version`), `client_capabilities` and an optional
  `preferred_protocol_revision`. `client_info` and `client_capabilities` are required, and
  unknown fields are refused — a dropped preference must not look like an accepted one.
- The result carries every required member: `protocol_revision`, `supported_revisions`,
  `server_info`, `capabilities`, `transports`, `subscription_leases_supported` and
  `request_metadata`, plus `ttlMs`, `cacheScope`, `resultType`, `supportedVersions` and
  `instructions`.
- `subscription_leases_supported` is `true`, because the contract pins it with `const: true`.
  FleetOps does provide long-lived change notifications as application-level leases; the
  `subscriptions/listen` channel is implemented by the transport (#34) and task content by
  #36. A conformance test asserts the flag follows the contract, so it cannot be flipped back
  inside an implementation PR.

Two shape notes, recorded so downstream Issues copy the right one:

- `supported_revisions` is the contract field; `supportedVersions` is the pinned MCP
  schema's spelling of the same list. Both are emitted and a test asserts they agree.
- `capabilities` is emitted in the MCP schema's object form (`tools: {listChanged: false}`),
  because it is what an MCP client parses. The contract's `McpServerCapabilities` is a
  boolean summary used by the REST discovery endpoint (`POST /api/v1/mcp/discover`); the
  mapping is `tools` ⇄ `capabilities.tools` etc. This is the one place where the two
  documents differ, and it is a presentation difference, not a capability difference.

## Tools

| Tool | Action | Reads |
| --- | --- | --- |
| `fleetops_list_nodes` | `nodes.list` | `app.NodeService.ListNodes` |
| `fleetops_get_node_status` | `nodes.read` | `app.NodeService.GetNode` |
| `fleetops_get_node_metrics` | `nodes.metrics.read` | `NodeMetricsReader` via the Control Plane telemetry service |
| `fleetops_list_resources` | `resources.read` | `app.TelemetryService.ListResources` |
| `fleetops_list_relationships` | `graph.read` + `resources.read` | `app.ResourceGraphService.ListRelationships` |
| `fleetops_list_policies` | `policies.manage` | `app.PolicyService.ListCollectionPolicies` |
| `fleetops_get_policy` | `policies.manage` | `app.PolicyService.GetCollectionPolicy` |
| `fleetops_list_drifts` | `resources.read` | `app.DriftService.ListDrifts` |
| `fleetops_query_logs` | `logs.read` | `app.LogService.Query` |
| `fleetops_list_tasks` | `tasks.read` | `app.TaskService.ListTasks` |
| `fleetops_get_task` | `tasks.read` | `app.TaskService.GetTask` (fallback when the extension is absent) |
| `fleetops_get_plan` | `plans.read` | `app.PlanService.GetPlan` |
| `fleetops_cancel_task` | `tasks.operate` | `app.TaskService.CancelTask` (fallback cancellation) |
| `fleetops_list_skills` | `skills.list` | `app.SkillService.ListSkills` |
| `fleetops_invoke_skill` | `skills.invoke` | `app.SkillService.InvokeSkill` (current-scope dynamic context) |
| `fleetops_create_export_preauthorization` | `evidence.export` | `app.EvidenceExportService.CreatePreauthorization` (Owner/Admin only) |
| `fleetops_list_export_preauthorizations` | `evidence.export` | `app.EvidenceExportService.ListPreauthorizations` |
| `fleetops_revoke_export_preauthorization` | `evidence.export` | `app.EvidenceExportService.RevokePreauthorization` |
| `fleetops_start_evidence_export` | `evidence.export` | `app.EvidenceExportService.StartExport` (asynchronous) |
| `fleetops_get_evidence_export` | `evidence.export` | `app.EvidenceExportService.GetExport` |
| `fleetops_cancel_evidence_export` | `evidence.export` | `app.EvidenceExportService.CancelExport` |
| `fleetops_download_evidence_export` | `evidence.export` | `app.EvidenceExportService.OpenExport` |

The observation tools are annotated `readOnlyHint: true`, `destructiveHint: false`,
`idempotentHint: true` and `openWorldHint: false`. `fleetops_cancel_task` is mutating:
`readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: true`. The controlled-operation
planning tools are non-destructive and not idempotent without a caller key;
`fleetops_execute_approved_action` is destructive and idempotent (one plan binds at most one task).
Annotations are advisory; the guarantee is the handler set and server-side authorization. The task
and operation tools are advertised only when the corresponding service is wired. The two Skill
tools are advertised only when the Skill service is wired; the invoke path re-authorizes declared
permissions, the Agent capability ceiling and every dynamic Resource. The four operation tools are
`fleetops_plan_action`, `fleetops_restart_service`, `fleetops_restart_container` and
`fleetops_execute_approved_action`. The seven MCP export tools (`fleetops_*export*` and the
preauthorization management tools) are documented in [MCP-EXPORT.md](MCP-EXPORT.md); they all require
`evidence.export`, the four mutating tools declare `Mutating: true`, and the preauthorization tools
are additionally Owner/Admin-only.

Arguments are validated against the advertised JSON Schema and the declared set. A missing
required member, an undeclared member, a wrong type or a value outside an enum is rejected
rather than ignored: a caller that misspells a filter must not receive the unfiltered fleet
believing it was narrowed.

Each tool descriptor declares whether it mutates system state (`Mutating`). The routing layer
charges a `tools/call` against the write budget exactly when that declaration is true. An
unknown tool, an undeclared descriptor or a name that cannot be decoded is charged as a write;
the catalogue conformance test fails an undeclared entry, so a new tool cannot silently
inherit the read budget.

### Result envelope

A successful call returns a text block plus `structuredContent`. A failure inside an
authorized call returns `isError: true` and a `fleetops_problem` document with the same
stable `code`, `recovery` and `invalid_params` fields REST returns, so one client error table
covers both interfaces. An unknown or invisible tool is a protocol error (`-32602`), which is
what the protocol reserves for it.

Every result carries `resultType: "complete"`. The *cacheable* results — `server/discover`,
`tools/list`, `resources/list`, `resources/templates/list`, `prompts/list` and `resources/read` — additionally
carry `ttlMs: 0` and `cacheScope: "private"`, as the pinned schema requires of a
`CacheableResult`. Cache scope is private because every list is permission-filtered per Agent;
a shared cache must never reuse one across authorization contexts. `ttlMs` is 0 because a
permission reduction must be visible on the next request (security invariant 8).

`tools/call` results carry `resultType` but **not** `ttlMs`/`cacheScope`: `CallToolResult`
extends `Result`, not `CacheableResult`, so adding those fields would advertise a caching
contract the schema does not define. A conformance test pins the exact field set per method
rather than checking "if present".

### Retained metric samples

Both protocol revisions read the same raw SQLite history. The tool requires
`mcp.read`, `nodes.metrics.read` and a visible node. An Agent must have an
owning user. The application checks permissions again and the store verifies
node membership in the same snapshot as its sample read. Missing and
inaccessible nodes produce the same refusal. For a caller with only a group
grant, the policy checks current direct membership on every call. It uses
the telemetry service without granting `nodes.read`. A failed membership
lookup denies the request. The sample read independently checks membership
again in its SQLite snapshot. Both protocol revisions use this policy.

The default closed interval is one hour, with a 24-hour maximum. A category
filter applies before selection. The reader allows five seconds for storage
and selects the newest 2,000 matching samples, breaking time ties by Agent ID
and sample ID. It returns up to 500 observations in chronological order,
evenly spaced by rank when necessary. A limit of one selects the newest.
`truncated` signals omitted points. Narrow the interval to inspect a burst.
An empty array means no retained raw samples matched. Rollups have separate
window semantics and remain available through `ListMetricAggregates`.

The node and `sampled_at` identify provenance. Treat all observations as
untrusted. Text passes through the strict collection scrubber. The response
uses a local `dimension` number per series and label set. Never join responses
by this number. Raw label values and internal identifiers are withheld.
State observations use `state_value`. No live collection or REST history
endpoint is activated by this tool.

## Resources

| URI / template | Content |
| --- | --- |
| `fleetops://nodes` | One bounded page of the node collection visible to the caller. |
| `fleetops://nodes/{nodeId}` | One node as JSON. |
| `fleetops://nodes/{nodeId}/resources` | Collected systemd units, containers and Compose resources of one node. |
| `fleetops://nodes/{nodeId}/units/{unit}` | One systemd unit, addressed by its stable Resource identity. |
| `fleetops://nodes/{nodeId}/containers/{container}` | One container, addressed by its stable Resource identity. |
| `fleetops://nodes/{nodeId}/relationships` | Resource Graph edges that touch the node; both endpoints are scope-filtered. |
| `fleetops://nodes/{nodeId}/drift` | Active and cleared configuration-drift records of the node, without the raw diff payload. |
| `fleetops://tasks/{taskId}` | One durable task and its progress. |
| `fleetops://policies/{policyId}` | One collection-policy revision. |
| `fleetops://plans/{planId}` | One Dry Run plan and its impact snapshot. |

Only the node collection is advertised as a concrete resource; the other objects are reached
through templates, so `resources/list` does not enumerate the fleet a second time. A template
is advertised only when the caller holds its action and the deployment wired its service. A
node-scoped template names the node in the path, so the read re-authorizes that node before
the service read. Unit and container segments are stable Resource identities from Issue #40,
not display names: a rename keeps the URI, and a rebuilt container is a new identity rather
than a redirect.

Both URIs that `resources/list` advertises are readable. The collection is a real resource,
not a label: it returns the same permission-filtered, size-bounded page the list tool returns,
so a client that only speaks resources is not left with a URI it can list but never read. It
is deliberately bounded rather than exhaustive — an unbounded collection read would be a way
to page the whole fleet in one request and sidestep the pagination limits.

`fleetops://nodes/{nodeId}` is also covered by the advertised template
(`fleetops://nodes/{nodeId}`), so the concrete list stays one entry plus the template instead
of enumerating the fleet a second time.

URIs are identity, not display: a rename does not change a URI, and a retired node keeps its
URI as a tombstone. Parsing is strict — a wrong scheme, authority, extra path segment, query,
fragment or userinfo is rejected rather than ignored, because a lenient parser is how one URI
ends up addressing two objects. Accepted spellings that differ only by empty path segments or
scheme case normalize to the canonical URI, which is what a result echoes back.

Resources are read-only. There is no subscribe or watch; live updates arrive through the
`subscriptions/listen` stream. This package validates and authorizes the filter and returns a
stream plan; the transport writes the stream and #36 supplies task status/progress content
(see [MCP-TASKS.md](MCP-TASKS.md)).

### Resources and freshness

`resources/read` accepts the optional `_meta["fleetops/freshness"]` value `cache` (default),
`prefer_live` or `require_live`:

| Mode | Fresh entry | After the window | Timeout |
| --- | --- | --- | --- |
| `cache` | served | live read, then stored | explicit failure |
| `prefer_live` | bypassed | live read; a failure or timeout serves the stale entry | stale body |
| `require_live` | bypassed | live read; joins an identical in-flight request | explicit retryable failure |

The cache windows are 5 s for a node status, 10 s for the node collection and host inventory,
and 30 s for relationship and drift queries. The live-read deadlines are 5 s, 10 s and 30 s
respectively. Identical concurrent reads are coalesced: one upstream read serves every caller
with the same URI and grants fingerprint, and each waiter still receives a body filtered for
its own grants because the key includes that fingerprint. A completed entry is dropped after a
write commits. Task cancellation invalidates the task URI; the controlled-operation tools
invalidate the affected plan and, on execution, the created task.

`ttlMs` stays 0 on the wire even though the server caches. A client-side cache is not
authorization-aware, and advertising a positive TTL would let a revoked capability remain on
screen. The server cache is private and grants-keyed, so it can be useful without weakening
security invariant 8.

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
| Minimum page size | 1 | Zero or negative is rejected, not defaulted: it is not a page size. |
| Maximum tool result | 96 KiB | An oversized page becomes `payload_too_large`; a truncated document is never returned, because a short list is indistinguishable from a complete one. |
| Metric window | 24 h | A metric read is a scan; an unbounded range would turn a read surface into a load generator. |
| Metric points | 500 | Bounds one call. |
| Default metric window | 1 h | The omitted endpoint is derived from the one the caller gave, so `{"to": T}` serves the hour before `T`, not the hour before *now*. |
| Timestamp format | RFC 3339 with a mandatory `Z` | A local offset is refused rather than converted: once a reader assumes UTC, an offset is a different instant than it looks. |
| Task id | 128 characters | Bounded before it reaches storage. |
| Task reason | 64 / 512 characters | Stable code plus bounded operator note; never approval. |
| Task subscriptions | 128 per stream | Shared with resource subscriptions, matching the lease contract. |
| MRTR state | 10 minutes | A signed, caller/tool/argument-bound request state. |
| Task poll interval | 5000 ms | Advertised cadence; polling is authoritative, not a deadline. |
| Resource cache | 5 s / 10 s / 30 s | Status / assets / complex graph and drift reads. |
| Live read timeout | 5 s / 10 s / 30 s | The same classes; a timeout is never reported as empty data. |
| Completion candidates | 20 default, 100 maximum | Bound one model-facing response; `hasMore` reports the cap. |
| Prompt arguments | 256 characters each | A prompt argument is a selector, not a document. |
| Log query | 1000 lines / 256 KiB | The service bounds the excerpt and redacts credential shapes. |

## Integration points still open

Each of these is a seam this Issue deliberately left unwired rather than inventing a
competing contract.

| Owner | What is missing | Current behaviour |
| --- | --- | --- |
| #8 | Real credential resolution beyond sessions and signed Agent requests | Sessions and signed Agent requests are resolved by #8. Issue #37 adds opaque static/OAuth bearer credentials; the MCP transport resolves them through `app.CredentialService`, and the surface constructs `mcp.PermissionAuthorizer` in `internal/controlplane/mcpapi`. |
| #18/#10 | Agent principals cannot read collected inventory. `TelemetryService.ListResources` refuses an Agent by design. | The inventory resource and unit/container completion are available to human MCP sessions; an Agent caller gets the same non-enumerable refusal as any other unavailable resource. Relaxing this is a #10/#18 policy change, not an adapter decision. |
| #40/#41 | An ordinary resource-update producer for the listen stream. | The freshness cache invalidates from the write path, but no subscription emits ordinary resource changes yet. |
| #10 | A heartbeat timestamp. `domain.Node` tracks none and no application service exposes one. | Node results omit `last_heartbeat_at` entirely rather than emitting a permanently absent field, which a client would read as "never reported". The field lands with its data source. |
| #37 | Rate limiting policy | Installed: the production binary supplies the bounded global/Agent limiter; `Unlimited` remains only as a library test seam. See [MCP-CREDENTIALS.md](MCP-CREDENTIALS.md). |
| #33 | Audit sink for tool calls | The actor carries `Transport` and `RequestID` so the service records with MCP attribution. |

The #34 and #36 rows are closed: `internal/controlplane/mcphttp` mounts the transport, keeps
this package free of `net/http`, and serves the 2025-11-25 profile through the isolated
`internal/controlplane/mcpcompat` adapter. `internal/controlplane/mcpapi` feeds the task
subscription source from the Task Engine's post-commit broker. The library still returns a
status plus the JSON-RPC body; it never learns that HTTP exists.

**#36 coverage boundary:** the resource-update producer is not wired. The listen filter accepts
`resourcesListChanged`/`resourceSubscriptions`, but no ordinary resource events are emitted and
there is no resource coalescing or critical-event pass-through yet. #35 adds the cache and the
post-write invalidation seam (`Server.InvalidateResource`); the producer belongs to the resource
feed (#40/#41) and the event pipeline (#15). The task source and its coalescing are covered by
`mcptasks`.

#31 is wired: `internal/controlplane/mcpapi` constructs `mcp.PermissionAuthorizer`, so an
MCP call must hold `mcp.read` plus the action's permission (`nodes.read`,
`nodes.metrics.read`, `tasks.read`, `tasks.operate`, `plans.read`, `resources.read`,
`graph.read` (plus `resources.read` for an edge), `policies.manage` or `logs.read`) inside
the resolved scope. Human-only discovery tools are hidden from an Agent catalogue because
#10/#18/#40 refuse an Agent on those service reads. A refusal is recorded
through the shared denial recorder, and the application service still authorizes the concrete
node, task, plan, policy or resource.

## What this surface refuses to do

- Implement a second HTTP stack or a protocol session store. The only cache is the bounded,
  grants-keyed resource cache described above.
- Parse a token, cookie or OIDC assertion.
- Read storage directly, or bypass application-service scope filtering.
- Write directly, transition, approve, cancel or retire anything. The operation tools create a
  plan or submit an approved plan; approval remains a human REST action with fresh MFA. The only
  direct mutation is cooperative task cancellation through `app.TaskService`.
- Return a truncated page, a fabricated scope or a tool whose data source is missing but which
  reports "no data".
- Log or return a secret, a `password`, a private key or an environment value.

## Verification

Tests live in `internal/mcp` and the MCP adapters; the `mcp` job of `.github/workflows/ci.yml`
runs them with the race detector and asserts every named acceptance case, while the `go` job
runs the same packages as part of the whole module.

| Test file | Covers |
| --- | --- |
| `protocol_test.go` | Statelessness, revision refusal, header/body agreement, Base64 name sentinel, malformed bodies, result envelope, resource URI parsing, catalogue/handler agreement. |
| `surface_test.go` | Tool schema enforcement, authorization-negative audit, every resource template including stable unit/container identities, cache modes and coalescing, deterministic escaped prompts, bounded scope-filtered completion, quota classes for every published tool and post-write invalidation. |
| `freshness_internal_test.go` | Grants fingerprint changes under a permission reduction, the narrow read misses the wide cache and the filtered node set shrinks. |
| `rateclass_internal_test.go` | Every published tool declares `Mutating`, the declaration agrees with `readOnlyHint`, and `rateClassFor` derives the shipped read/write class from it. |
| `surface_fixtures_test.go` | Fakes for inventory, graph, drift, policy, log, plan and task reads, plus the delayed node reader used by the coalescing test. |
| `authorization_test.go` | The role × tool × node matrix, agent ceiling, permission reduction applying on the next request, fail-closed authorizer. |
| `boundary_test.go` | No transport or persistence import, no session identifier in executable code, documented method set. |
| `internal/controlplane/mcphttp` | The 2026 endpoint (routing metadata, session refusal, Origin/Host, limits, error mapping) and the version switch. |
| `internal/controlplane/mcpcompat` | The isolated 2025-11-25 handshake, session requirement/bounds, method translation and termination. `adapter_surface_test.go` proves prompts and completion are translated while deprecated methods stay refused. |
| `internal/controlplane/mcpapi` | Assembly, construction of `mcp.PermissionAuthorizer` with the shared denial recorder, and end-to-end refusal evidence. |
| `policy_authorizer_test.go` | The production RBAC authorizer: `mcp.read`, the per-action permission, resolved scope and the Agent owning-user rule. |
| `tasks_test.go`, `tasks_internal_test.go` | The Tasks extension gate, state mapping, cancellation mapping, fallback tools, rate class and progress view. |
| `mrtr_test.go` | Input-required, signed/expiring request state, decline, caller/tool/argument binding and the approval/secret boundary. |
| `listen_tasks_test.go` | Task filter authorization, acknowledgement and event filtering. |
| `internal/controlplane/tasks/events_test.go` | Post-commit task events, bounded delivery and stream teardown. |
| `internal/controlplane/mcpapi/tasklisten_test.go` | Task event translation and per-event re-authorization. |
| `mcp/product-transport` (integration harness) | The real binary plus a real HTTP client: discovery, tools, resources, authorization negatives and both revisions. |

The `mcptasks` job runs the #36 named acceptance list (`make mcptasks-verify`): state mapping,
real-engine cancellation and audit, MRTR, progress, subscription delivery and the 2025 refusal.
See [MCP-TASKS.md](MCP-TASKS.md).
