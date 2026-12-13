# MCP Tasks, MRTR and task subscriptions

Issue #36 implements the 2026-07-28 Tasks extension, multi round-trip requests, task progress
and the content source behind `subscriptions/listen`. This document is the operator and client
contract for that surface; [MCP-2026-07-28.md](MCP-2026-07-28.md) remains the normative protocol
profile and [CONTRACTS.md](CONTRACTS.md) the frozen shape index.

The extension is a **view over the durable Task Engine**, never a second task store. Every
method reads or controls the same row REST uses, authorizes through the same application service
and writes the same audit chain. A dropped notification or a reconnect therefore costs nothing:
`tasks/get` is authoritative.

No schema migration is required: the task row, its steps, progress, cancellation ledger and audit
chain already exist (#20), and the event broker is intentionally in-process and best effort. A
Control Plane restart loses pending MRTR states and notification streams; both are request-scoped
and the client reissues.

## Wire methods

| Method | Class | What it does |
|---|---|---|
| `tasks/get` | read | Returns the current task view, including progress and the exact engine state. |
| `tasks/cancel` | write | Calls `app.TaskService.CancelTask` and returns the extension's empty acknowledgement. Cooperative: the resulting status is read with `tasks/get`. Terminal tasks are acknowledged as already settled; unknown outcomes are refused. |
| `tasks/update` | read | Resolves and authorizes the task, then returns the extension's empty complete result. It is the MRTR continuation seam; it never changes engine state. |

On the 2026-07-28 Streamable HTTP profile all three are named methods: `Mcp-Name` must equal
`params.taskId`, and the core re-checks that agreement before dispatch. A missing or disagreeing
header is `-32020`.

### Task creation

FleetOps does not create a task from a `tools/call`. Its durable tasks are created by the
plan/approval path (#25/#42) and executed by Agents, so no MCP tool is long-running enough to
warrant returning `CreateTaskResult` (SEP-2663). The extension methods below operate on those
durable FleetOps task ids; the Task Engine remains the only state machine. A future long-running
MCP tool can return `CreateTaskResult` over the same ids without a second store.

### Capability gate

Capabilities are per request, under `params._meta["io.modelcontextprotocol/clientCapabilities"]`.
The 2026-07-28 wire spelling declares the extension in `extensions`; the FleetOps contract also
accepts the named `tasks_extension` flag. A request that declares neither is refused with
JSON-RPC `-32021` and:

```json
{
  "requiredCapabilities": {
    "extensions": { "io.modelcontextprotocol/tasks": {} }
  }
}
```

A server never remembers a capability from `server/discover` or from an earlier request.

### Task view

```json
{
  "resultType": "complete",
  "taskId": "…",
  "status": "working",
  "statusMessage": "executing",
  "fleetopsStatus": "running",
  "createdAt": "2026-12-13T10:00:00Z",
  "lastUpdatedAt": "2026-12-13T10:00:30Z",
  "ttlMs": 7200000,
  "pollIntervalMs": 5000,
  "progressPercent": 40,
  "currentStepId": "restart",
  "steps": [{ "stepId": "restart", "operation": "systemd.restart", "status": "running", "progressPercent": 40 }]
}
```

A `completed` task additionally carries `result`; a `cancelled` task carries no result.

`fleetopsStatus` carries the exact engine state; the extension's five statuses cannot express
all twelve. The mapping is deliberate:

| Engine state | Extension status | Message / flags |
|---|---|---|
| `queued` | `working` | queued for execution |
| `awaiting_approval` | `working` | `needsApproval: true`; approval requires fresh MFA in the console |
| `approved` | `working` | approved and waiting for an Agent lease |
| `claimed` | `working` | claimed by an Agent |
| `running` | `working` | executing |
| `cancelling` | `working` | waiting for a safe checkpoint |
| `succeeded` | `completed` | result, `isError: false` |
| `partially_succeeded` | `completed` | result, `isError: true` |
| `failed` | `completed` | result with `isError: true`; SEP-2663 reserves `failed` for a JSON-RPC error, while a FleetOps failure is an operation outcome |
| `cancelled` | `cancelled` | cancelled |
| `expired` | `cancelled` | expired before execution |
| `unknown` | `working` | `needsReconciliation: true`; do not retry |

`unknown` is **not** reported as `failed`. The side effect may already have happened; a failure
would invite a retry that the task contract forbids. A client must stop automatic polling when
`needsReconciliation` is true and hand the task to an operator (#43 owns reconciliation).

SEP-2663 reserves `failed` for a JSON-RPC error during execution. A FleetOps task failure is a
reported operation outcome, so it travels as `completed` with a result whose `isError` is true —
exactly what a `tools/call` would have returned. The exact engine state remains in
`fleetopsStatus`, so a client never loses the distinction.

`awaiting_approval` is **not** `input_required`. An MCP input response is never approval
authority; a plan approval needs an independent human identity and fresh MFA outside MCP.

## Progress

- The persisted `progress_percent`, current running step and step statuses are returned by every
  `tasks/get`.
- The same fields travel in `notifications/tasks` on a subscribed stream.
- Progress notifications are best effort and coalesced to the latest state. Polling always
  recovers the truth after a lost notification.
- `ttlMs` is measured from `createdAt` as SEP-2663 defines it, and is `null` when the task
  declares no expiry. `pollIntervalMs` is the advertised cadence (5000 ms); it is a suggestion,
  not a promise that the state changes that often.

## Fallback tools

A client that does not implement the extension can use two tools over the same engine:

| Tool | Permission | Purpose |
|---|---|---|
| `fleetops_get_task` | `tasks.read` | Read the same task view. |
| `fleetops_cancel_task` | `tasks.operate` | Request the same cooperative cancellation. |

They are advertised only when the Task Engine is wired, and `server/discover` lists them in
`tasks_extension.fallback_tools`.

## MRTR

The 2026-07-28 revision represents "I need one more non-sensitive input" as an
`input_required` **result** for the original request. The server never issues a server-to-client
request.

1. A `tools/call` request that is missing an elicitable argument returns
   `resultType: "input_required"` with `inputRequests` and an opaque `requestState`.
2. The client displays the form and retries the **original request** with the same arguments,
   the same `requestState` and `inputResponses`.
3. The server verifies the signed state and runs the tool with the supplied value.

Current elicitable argument: `node_id` for the two node tools. Nothing else is elicited.

Rules:

- `requestState` is an HMAC-SHA256 signed document bound to the tool, the caller principal and
  a hash of the original arguments. It expires after 10 minutes. A tampered, expired, foreign or
  argument-mismatched state is `-32602`; the client restarts the original call.
- The state is process-local: a Control Plane restart invalidates outstanding MRTR states. That
  is acceptable because the interaction is request-scoped; the client simply asks again.
- A `decline` or `cancel` answer returns an error tool result and does **not** execute the tool.
- Unknown response keys are ignored; a response for a key the server did not ask for cannot add
  an argument.
- The following are never elicited: passwords, passphrases, tokens, private keys, MFA/TOTP
  codes, signatures, credentials or approval decisions.
- A tool marked `RequiresApproval` is refused before any elicitation is built, with
  `approval_required` and recovery `request_approval`. MRTR never satisfies an approval.
- A client without the per-request elicitation capability receives the ordinary
  required-argument validation error; it must use the FleetOps console.

## Subscriptions

`subscriptions/listen` keeps the Issue #34 channel and lease semantics: an SSE stream, keep-alive
comments, 30-minute idle timeout, one-hour maximum lifetime, 128 streams globally and 8 per
principal by default. The lease is application state, not a protocol session.

Issue #36 adds these opt-in filter members, alongside `toolsListChanged`,
`resourcesListChanged` and `resourceSubscriptions`:

```json
{
  "notifications": {
    "taskIds": ["<task-id>"]
  },
  "_meta": {
    "io.modelcontextprotocol/clientCapabilities": {
      "extensions": { "io.modelcontextprotocol/tasks": {} }
    }
  }
}
```

- Each `taskIds` entry is authorized through the catalogue authorizer and `app.TaskService.GetTask`
  before the stream opens, with the same error for unreadable and unknown tasks so the filter
  cannot enumerate tasks.
- Before every event the source re-resolves the stream's current actor: the session cookie,
  the Bearer credential, or the Agent's current grants and scopes. A permission reduction
  therefore drops the next event on the already-open stream; a revoked credential ends it at
  the next event or keep-alive.
- The notification method is `notifications/tasks`, per SEP-2663. Its payload is the complete
  DetailedTask that `tasks/get` would return at that moment, including progress and the exact
  FleetOps state; the transport adds the stream correlation id in `_meta`.
- Requesting task notifications requires the `io.modelcontextprotocol/tasks` extension on the
  listen request itself; otherwise the stream is refused with `-32021`. The filter member is
  `taskIds`, and the acknowledgement echoes the accepted subset.
- Task updates are coalesced to the latest state; no intermediate percentage is replayed. A
  reconnect opens a new stream and re-subscribes. No replay of missed task events is promised;
  critical events remain durable in the event/audit system.

The task content source is wired in `internal/controlplane/mcpapi` from a bounded in-process
broker fed by the Task Engine after each committed change. The broker is best effort: a slow
consumer drops notifications instead of blocking a committed state change. That is safe because
polling is authoritative.

### Ordinary resource updates are not produced in this slice

The listen channel still accepts `resourcesListChanged` and `resourceSubscriptions`, and the #34
transport will deliver any source event that passes the acknowledged filter. **#36 wires only the
task source.** There is no producer for ordinary resource updates, no coalescing of resource
changes, and no critical-event pass-through in `mcpapi`/`tasks/events.go`; those filter members
remain quiet after the acknowledgement.

This is an explicit gap, not a claim: the producer belongs to the resource/inventory feed
(#35/#40/#41) and critical-event durability belongs to the event/audit pipeline (#15). The
`mcptasks` job therefore proves task coalescing only; a resource producer must add its own
coalescing and critical-event tests when it lands.

## Authorization, audit and limits

- Every method requires `mcp.read` plus its action: `tasks.read` for `tasks/get`,
  `tasks/update`, `fleetops_get_task` and task subscriptions; `tasks.operate` for
  `tasks/cancel` and `fleetops_cancel_task`.
- The catalogue authorizer and the Task Engine both run. A service-level scope refusal is
  recorded through the shared denial recorder as `authz.denied`, like any other MCP denial.
- `tasks/cancel` and `fleetops_cancel_task` spend `write` rate quota; all other methods spend
  `read`. The 2025-11-25 adapter classifies the method and decoded tool name itself and charges
  exactly once; it sets `SkipRateLimit` only so the core does not charge the same translated
  call twice. The production binary installs the #37 bounded limiter (`ratelimit.New`);
  `Unlimited` remains a library/test seam, not the deployed policy.
- Bounded inputs: task id 128 characters, reason code 64, reason note 512, 128 total
  subscriptions per stream, 10-minute MRTR state.

## 2025-11-25 profile

The Tasks extension and `subscriptions/listen` are 2026-07-28 only. The isolated 2025-11-25
adapter refuses `tasks/get`, `tasks/cancel` and `tasks/update` with JSON-RPC `-32601`, whatever
the client declared during `initialize`, and never forwards them to the stateless core. A 2025
client can use the fallback tools, which are ordinary tools on that profile.

## Layout

| Path | Role |
|---|---|
| `internal/mcp/tasks.go` | Extension methods, capability gate, status view and progress mapping. |
| `internal/mcp/mrtr.go` | Input-required result, signed request state and the approval boundary. |
| `internal/controlplane/tasks/events.go` | Bounded post-commit task event broker. |
| `internal/controlplane/mcpapi/tasklisten.go` | `ListenSource` that re-authorizes and translates task events. |
| `internal/mcp/listen.go` | Task filter parsing, authorization and event filtering. |
| `internal/controlplane/mcpcompat` | 2025 isolation; `tasks/*` stays refused. |

The CI gate is the `mcptasks` job (`make mcptasks-verify`). It asserts the named tests listed in
the Makefile, including the state mapping, real-engine cancellation and audit, MRTR, progress,
subscription delivery and the 2025 refusal.
