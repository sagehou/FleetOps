# FleetOps Contract Reference (API v1)

This document explains how to consume the shared contract owned by Issue #3. The normative
sources are the OpenAPI document and the generated outputs; this page only describes how they
fit together.

## What is authoritative

| Artefact | Path | Who owns it |
|---|---|---|
| OpenAPI 3.1 source | `api/openapi/fleetops.v1.yaml` | #3 |
| OpenAPI fragments | `api/openapi/components/*.yaml` (`common`, `inventory`, `identity`, `telemetry`, `operations`, `profile`, `evidence`, `mcp`) | #3 |
| Resolved bundle | `contracts/generated/fleetops.v1.bundle.json` | #3 (generated) |
| Contract manifest | `contracts/generated/contract.manifest.json` | #3 (generated) |
| Go vocabulary | `internal/domain/contract/vocabulary.gen.go` | #3 (generated) |
| Go transport DTOs | `internal/api/generated/models.gen.go` | #3 (generated) |
| TypeScript types | `web/src/api/schema.gen.ts` | #3 (generated) |
| Generator | `tools/contract-gen/` | #3 |

Nothing else defines DTOs, enums, state tables or error codes. A downstream Issue that needs a
field adds it here, regenerates, and consumes the result. A downstream Issue must not declare a
competing enum, a parallel error shape or its own copy of a state machine.

## Regenerating

```bash
make contracts-bundle     # resolve external $refs into the committed bundle
make contracts-generate   # emit Go + TypeScript + manifest from the bundle
make contracts-verify     # fail if committed generated files are stale
make contracts-lint       # Redocly lint of the OpenAPI document
make contracts-test-go    # domain and contract tests
make contracts-test-ts    # TypeScript contract tests (Vitest)
```

`contracts-verify` is the check that fails a PR which edited the YAML but forgot to regenerate.
CI runs the same command in the `contracts / generation-drift` job.

## Grant management

The [management endpoints](RBAC.md#user-scope-replacement) require a human session.
For optional arrays marked `x-fleetops-preserve-empty`, generated Go requests use
`omitzero`. A nil slice omits the field and a non-nil empty slice sends `[]`.
TypeScript callers omit an optional property or supply an array. Neither client should
send null. The contracts job covers this distinction in `TestRouteContractGrantArrays`.
The stored Agent snapshot can include dormant permissions. The capabilities endpoint
reports effective scope and capabilities. It does not report a permission list.

## Public discovery

Before login, clients can read `GET /api/v1/version` for the v1 compatibility
policy and `GET /api/v1/capabilities` for UTC server time, supported locales,
MCP protocol revisions and installed features. Both use the public middleware,
return a request ID and disable caching. Neither consumes a session or bearer token.

The revision list describes protocol support. Check `features.mcp` for the mounted
transport. All seven flags are explicit, including disabled services. Metrics
requires the signed ingestion route. Graph and export indicate installed services.
Task support does not imply that an Agent can execute work. Each protected call
still requires its own authorization. Discovery does not expose a user's profile.

## HTTP route coverage

The `contracts` job runs `TestRouteContractInventory`, `TestRouteContractDetectsDrift`,
`TestRouteContractDiscovery`, `TestRouteContractNodeObservations` and `TestRouteContractClientOperations`
through `make contracts-test-go`. The `contract-reports` artifact contains
`contracts-go-test.log`. Each row gives the method and exact path, OpenAPI security alternatives,
adapter guard and any follow-up owner. A dash indicates an absent operation.

The test reads the checked bundle and records registrations on a standard Go HTTP mux using
the production registration function with all relevant optional services enabled by test
doubles. It compares explicit methods and parameter names in both directions.
The Web fallback, protocol subtrees,
SSE rejection and implicit HEAD handling do not count as REST operations.

The [gap list](../internal/controlplane/httpapi/testdata/route-gaps.txt) records outstanding
work by delivery task and original Issue. Remove each exact row with the corresponding fix.
CI fails on unexpected differences, changed direction or security alternatives, duplicates
and obsolete exceptions. Adding an exception requires review under #3. An exception still
blocks delivery of the affected capability.

For protected REST operations the test sends requests without credentials, with a synthetic
cookie and with a synthetic bearer value. Enrollment uses the production service to reject
a short bearer token and an oversized JSON token. The authentication doubles always reject. The test
checks calls to those authentication boundaries, 401 status, Problem media type, required
fields, error vocabulary and request correlation. Anonymous probes check public reads,
missing OIDC state, missing setup or challenge cookies and malformed POST bodies.

The production MCP transport is exercised with absent credentials and synthetic session,
bearer and Agent credentials. Checks cover verifier selection, transport-specific 401
problems and explicit 405 responses for legacy SSE requests. OpenAPI lists only the session
cookie for `POST /mcp` and omits the [compatibility session](MCP-2026-07-28.md)
operation `DELETE /mcp`. Both operations are probed before protocol negotiation. Review
the missing operation and the other two verifier paths with #3, #34 and #37.

Several operations inherit both `sessionCookie` and `bearerAuth` while the session adapter
only reads cookies. The Agent signing-key rotation handler requires a signed request even
though its security alternatives also list browser and bearer credentials. Resolve these
differences with #3 and the identity owners before changing accepted credentials. Successful
authentication, authorization scope, CSRF, service availability in a deployment and business
responses need their own feature tests.

## Layering

```
REST handler ─┐
MCP adapter  ─┤
CLI          ─┼──> internal/app (application services = the only business-rule layer)
Web client   ─┘            │
                           ▼
                    internal/domain (entities, invariants, state machines)
                           │
                           ▼
              internal/domain/contract (generated vocabulary)
```

Rules that are enforced, not merely documented:

- `internal/domain` imports only the standard library and the generated contract vocabulary.
  A table test fails the build if an HTTP, SQLite, JSON or MCP import appears.
- DTOs from `internal/api/generated` live at adapter boundaries only. A domain function never
  takes a DTO, so a wire-format change cannot alter a business rule.
- Adapters never decide authorization outcomes. They pass an `app.Actor` and let the service
  authorize, because list filtering is not authorization.

## State machines

Eleven lifecycles are declared: node, node group, agent identity, agent capability, enrollment,
resource-relationship visibility, task, task step, plan, approval and health.

Each enum declares:

- `enum` — the complete set of legal values.
- `x-fleetops-state-machine` — initial state, terminal states, unknown-outcome states and every
  legal `from → to` transition with its trigger name.

Consequences:

- There is no "set status" API. A lifecycle change is requested by trigger name, and the server
  resolves the single legal target state for the current state. Clients never submit a target.
- A transition that is not in the table fails with `422 state_transition_rejected` and leaves the
  object untouched.
- Terminal states are immutable. A duplicate or late Agent result cannot overwrite a terminal
  state.
- `unknown` is not a failure. It means the side effect may or may not have happened and must be
  reconciled against observed state before any retry.

The Go side keeps the lifecycle field private in every entity and exposes `Status()` and
`ApplyTrigger()`, so an adapter cannot assign a status even by accident.

## Errors

Every non-2xx response is `application/problem+json` with this shape:

```json
{
  "type": "/problems/state_transition_rejected",
  "title": "State transition rejected",
  "status": 422,
  "code": "state_transition_rejected",
  "request_id": "req-abc123",
  "retryable": false,
  "recovery": "fix_request",
  "invalid_params": []
}
```

- `code` is a stable machine value from the `ErrorCode` enum. It is never localized and never
  renamed inside v1.
- `detail` is a safe English message for operators, not a localization source.
- `invalid_params[].code` reports field-level failures such as `unsupported_value`.
- `retryable` and `retry_after_seconds` describe plain retry safety only. A non-idempotent
  operation with an unknown outcome is never marked retryable; it needs reconciliation.
- `recovery` is a stable hint enum, so a client can pick a localized sentence for it.

The backend never concatenates a localized sentence. Clients localize from `code` and
`invalid_params[].code`.

## Pagination

Cursor pagination everywhere: `limit` (default 50, max 200), opaque `cursor`, `order`.

`PageInfo` is `{ next_cursor, has_more, limit }`. An unknown, expired or tampered cursor fails with
`422 validation_failed` and `recovery: refresh_cursor`; the client restarts from the first page.
Cursors are opaque and must not be parsed or persisted across schema changes.

## Idempotency

Every create operation requires `Idempotency-Key`. The server stores the key with a hash of the
request body and the original response.

- Same key, same body: the stored response is returned with `Idempotency-Replayed: true`.
- Same key, different body: `409 idempotency_conflict`.
- Missing key on a create operation: `400 idempotency_key_required`.

Plan submission is additionally single-execution by domain rule: a duplicate submission of the
same plan returns the original Task ID and state with `200`, not a second task.

## Time

- All instants are UTC RFC 3339 with a mandatory `Z` suffix. A local offset fails validation.
- Source-local time and timezone travel in `SourceTime` provenance fields and never replace the
  stored instant.
- Node clock trust travels in `ClockSyncState` and never silently promotes untrusted time.
- Locale and timezone preferences change rendering only. They never change a stored instant, an
  enum value or a machine-readable payload.

## Profile preferences (locale and time zone)

`ProfilePreferences` has two independent required fields:

| Field | Type | Accepted values | Default |
|---|---|---|---|
| `preferred_locale` | `LocalePreference` | `auto` or a supported BCP-47 tag | `auto` |
| `timezone` | `TimeZonePreference` | `auto` or an IANA identifier | `auto` |
| `time_format` | `TimeFormatPreference` | `auto`, `h12`, `h24` | `auto` |

- `auto` means "resolve again on each session"; it is a stored value, not an omission.
- An unsupported locale is rejected with `422` and `invalid_params[].code = unsupported_value`.
  It is never silently replaced, because silent replacement hides a missing catalog entry.
- Supported locales are advertised by `GET /api/v1/capabilities`, not frozen into an enum, so
  publishing a third catalog (owned by #57) needs no contract change.
- `PATCH /api/v1/profile` accepts a partial patch. Omitted fields are unchanged, so updating one
  preference can never rewrite the other. Explicit `null` is rejected.
- Locale resolution order is: explicit selection, saved profile preference, accepted browser
  preference, then `en-US`. IP geolocation is never used.
- Reading and updating preferences requires normal authentication and is audited. A user may
  always manage their own profile; Owner/Admin may manage accounts only within their own scope.

#4 persists these fields and must reject invalid values rather than storing them. #57 implements
the resolver and catalogs against this contract.

## Audit events

`AuditEvent` is append-only. The contract exposes only a list operation; there is no update or
delete path for audit data.

Required shape: `id`, monotonic `sequence`, `occurred_at`, `recorded_at`, stable dotted `action`,
`outcome`, `actor`, `sensitivity`, `redaction` and `integrity` (`prev_hash` + `hash`, owned by
#33). All ten are `required` in the contract, with no optional variants: an event without
collection time cannot be ordered against a late batch, and an event without chain linkage
cannot be verified as evidence. A reader must be able to reject an unlinked record, so neither
field may be omitted — if a future design wants them optional, the contract and this document
change together in the same PR.

- An Agent action records both the Agent and its owning user, so a permission-ceiling breach is
  always visible.
- `redaction` proves filtering ran before persistence: it lists applied rules, the count of
  removed fields and the affected field paths — never the removed values.
- Known credentials are always redacted in every profile. Sensitive fields such as `source_ip`
  and `user_agent` are classified `sensitive` so evidence export can apply a privacy profile.

## Audit of agent-facing ingestion

Metric batches, event reports and inventory snapshots are at-least-once. Each carries a stable
client identifier, and the acknowledgement is the only signal that lets an Agent delete local
data. A replayed batch is acknowledged idempotently and never double-counts.

`MetricBatchItem` carries optional `labels`, isomorphic to `MetricSample.labels` (at most 32
keys; keys and values at most 128 characters). The additive field lets Counter and State rollups
key on `(series_key, labels)`; clients that omit it keep the label-free behaviour. Over-limit
label sets are rejected with `422 validation_failed` and a stable
`invalid_params[].code` (`out_of_range` for count or length, `invalid_format` for an empty or
control-byte key), matching the field-level error model above.

## Heartbeat ingestion

`POST /api/v1/agent/heartbeat` is idempotent per `(agent_id, sent_at)`. The acknowledgement is
the durable record of acceptance, and `next_heartbeat_after_seconds` is authoritative for the
Agent's next wait (bounded to 15–3600 seconds). A heartbeat never mutates authorization or
approval state.

The liveness classification the Control Plane derives from silence (`online`, `unstable`,
`offline`, with 15m/30m defaults) is internal bookkeeping. It is deliberately separate from
`NodeStatus`: a missed heartbeat records evidence and an event, while the Node lifecycle state
machine remains owned by the node/identity work. The application surface is
`app.HeartbeatService`; the Agent-side implementation is Issue #10 and the authenticated
transport is supplied by #9/#30.

## Evidence export: identity, lifecycle, manifest and Legal Hold

Contract: `api/openapi/components/evidence.yaml`, surfaces `/api/v1/exports` and
`/api/v1/exports/{exportId}`. #3 owns the shapes; #44–#49 implement snapshot, redaction,
packaging, lifecycle and hold. No packaging, hashing or ZIP logic lives in this repository yet.

**Export identity.** `ExportId` is an immutable UUID assigned once. Re-exporting the same scope
creates a **new** Export ID; an existing snapshot is never overwritten or renumbered, which is
what keeps a manifest reference meaningful after cleanup.

**Lifecycle** (`ExportLifecycle`): `requested → queued → preparing → packaging → ready`, with
`expired` (default 24h), `failed` and `cancelled` terminal. Core-evidence or integrity failure
fails at `requested`, before any packaging work.

`expired` stays terminal for every ordinary trigger. The one exception is a Legal Hold release,
declared as a **guarded** transition (`expired --released/legal_hold--> expired`): the state does
not change, only the hold precondition is cleared, and the durable cleanup queue then removes the
package. This keeps "terminal is immutable" true everywhere else while still letting an Owner
release a hold.

**Manifest** (`manifest.json` inside every ZIP): independent `schema_version`, `exporter_version`,
frozen `scope` + `cutoff_at`, `core_evidence` (`complete` must be true or export is blocked),
explicit `missing_evidence` entries (source + reason + time), `redaction` summary, per-file
`files`, `package` integrity and `legal_hold`.

- **Integrity is ZIP-wide only**: `package.sha256` plus size, an external `.sha256` sidecar and
  Range/If-Range support. There are deliberately **no per-file hashes** and no checksum file
  inside the ZIP. The digest proves byte integrity, not signer identity.
- **README.txt** records objective facts only (task type, targets, execution time, steps, final
  state, unfinished items, missing evidence, redaction profile). No speculative conclusions.
- **Redaction summary** carries the profile, applied rules, counts and scan failures. It records
  field counts and rule identifiers, never a removed value; AES ZIP passphrases are never stored
  or included in metadata.
- **Legal Hold** preserves the ZIP, export metadata and related audit only. It never extends
  source-log retention and never changes access permissions; review reminders are every 90 days.

## MCP request metadata and subscription leases

`CapabilitiesResponse.protocol_revisions` pins MCP `2026-07-28` as primary and advertises
`streamable_http` only. HTTP+SSE is intentionally absent and `McpTransport` rejects it by
construction: the deprecated transport must not be reintroduced through a feature flag.

**Request metadata** (`api/openapi/components/mcp.yaml`)

| Shape | Purpose |
|---|---|
| `McpMethodHeader` / `McpNameHeader` / `McpProtocolVersionHeader` (header parameters) | `Mcp-Method`, `Mcp-Name` and `MCP-Protocol-Version` on every request; validated before the body is parsed |
| `McpMethod` / `McpName` | Constrained routing values, e.g. `server/discover`, `tools/call` |
| `McpRequestMetadata` | Per-request protocol metadata plus `rejection_codes` a client can pre-validate |
| `McpServerDiscoverRequest` / `McpServerDiscoverResult` | Stateless replacement for the removed initialize handshake |
| `McpServerCapabilities`, `McpTasksExtensionSupport`, `McpRateLimitHint` | Capability, Tasks-extension and rate-limit advertisement; `extensions` is the 2026-07-28 wire map and `tasks_extension` the FleetOps contract spelling of the same claim |
| `McpTransportProblem` | Transport-level rejection body for the `/mcp` operation; its `x-fleetops-problem-code-map` names the REST-visible `Problem.code` and status for every transport code |

The `/mcp` operation documents the Streamable HTTP transport itself: a JSON-RPC response for
ordinary requests and a `text/event-stream` response for `subscriptions/listen`. The stream is
a transport channel; the lease that bounds it is application state, and notification content
belongs to #36.

`McpServerDiscoverResult` has no `session_id` field, and none may be added: negotiation is per
request. The Tasks extension advertises only `tasks/get`, `tasks/cancel` and `tasks/update`; the
pre-2026 `tasks/result` and `tasks/list` methods are not listed. The extension is advertised
under `capabilities.extensions["io.modelcontextprotocol/tasks"]` and the contract's
`tasks_extension` object, and only when the Task Engine is wired. Every Tasks request must
declare the extension in its per-request client capabilities; otherwise it is `-32021` with
`requiredCapabilities`. `tasks/get`, `tasks/cancel` and `tasks/update` carry `params.taskId` and
the same value in `Mcp-Name`.

The task view, fallback tools, MRTR state and task subscription filter are implemented in
Issue #36 and documented in [MCP-TASKS.md](MCP-TASKS.md). The durable Task ID and state machine
remain #20's; `fleetopsStatus` carries the exact engine state beside the extension's five
statuses.

**Application subscription lease vs "no protocol session"**

`SubscriptionLease` and `SubscriptionLeaseLifecycle` are ordinary application entities, not
transport state. The two coexist because they answer different questions:

- The transport stores nothing between requests: no `Mcp-Session-Id`, no handshake state, no
  conversation to resume. Every request is re-authenticated and re-authorized.
- The lease is a resource bound, enforced like a rate limit: it caps concurrent listen streams
  per Agent, applies a 30-minute idle timeout (`idle_timeout_seconds` default 1800) and a
  maximum lifetime, and is revoked immediately on permission or token revocation.
- Reconnects open a new lease and re-subscribe. `missed_updates_on_reconnect` is `not_replayed`:
  missed ordinary Resource updates are never promised, while critical events stay durable in the
  separate event and audit systems.

So "stateless" is a property of the protocol, and a lease is a property of the application. #34
owns the transport adapter, #36 owns the Tasks/subscription behaviour; both consume these shapes.
#36 adds the opt-in `taskIds` filter member (SEP-2663) and emits `notifications/tasks`; every
event is re-authorized through `app.TaskService` and coalesced to the latest state. Requesting
task notifications requires the `io.modelcontextprotocol/tasks` extension on that request. The
notification content is not replayed after a reconnect.

## Human authentication surface (Issue #8)

`api/openapi/components/auth.yaml` and the `/api/v1/auth/**`, `/api/v1/users/**` and
`/api/v1/oidc-providers/**` paths are an additive extension of the frozen #3 contract: no existing
schema, enum value or state machine was changed. The only frozen artefact that gained values is
`ErrorCode` (`mfa_required`, `mfa_invalid`, `session_expired`, `step_up_required`,
`setup_required`, `setup_closed`, `oidc_failed`).

The behavioural rules, the setup-token location, session binding, OIDC issuer+subject binding and
the operational limits are documented in [AUTH.md](AUTH.md). Downstream Issues consume the generated
DTOs and call `app.AuthService`/`app.OIDCService`; they do not re-declare a session shape or invent
another external-identity key.

## Boundaries for downstream Issues

| Issue | Consumes | Must not |
|---|---|---|
| #4 | all enums, `ProfilePreferences` | add a migration for a field not in the contract |
| #5, #9 | `AgentIdentityStatus`, `EnrollmentStatus`, `AgentConfigSnapshot` | implement its own state table or credential shape |
| #10, #11, #32 | `MetricSample`, `MetricBatch`, `CollectionPolicy`, tiers | redefine unit or category enums |
| #13, #14, #34–#37 | operations, `Problem`, pagination | re-declare DTOs or error codes |
| #20 | `TaskStatus`, `TaskProgressReport`, `TaskResultReport` | add a task state not in the table |
| #25, #42, #43 | `Plan`, `Approval`, `EmergencyOverride` | widen an approval window |
| #33 | `AuditEvent`, `RedactionRecord`, `AuditIntegrity` | add a mutable audit path |
| #40, #41 | `Resource`, `ResourceRelationship`, `ImpactSnapshot` | invent relationship types |
| #44–#49 | `Export`, `ExportStatus`, `EvidenceManifest`, `PackageIntegrity`, `LegalHold`, `Sensitivity`, `RedactionProfile` | change redaction profiles, add per-file hashes, or invent a second export lifecycle |
| #34, #36 | `McpRequestMetadata`, header parameters, `McpServerDiscoverResult`, `McpTransportProblem`, `SubscriptionLease` | add a protocol session, re-add `Mcp-Session-Id`, or list pre-2026 task methods |
| #57, #6, #8, #12 | `LocalePreference`, `ProfilePreferences`, capabilities | hard-code a locale list or infer language from IP |

## Changing the contract

1. Edit `api/openapi/`.
2. `make contracts-bundle contracts-generate`.
3. `make contracts-verify contracts-lint contracts-test-go contracts-test-ts`.
4. Update this page if a convention changed.
5. Open a PR. Breaking changes require a new path version, a migration guide and a dual-serving
   window; they never rename a stable error code.
