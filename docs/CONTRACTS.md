# FleetOps Contract Reference (API v1)

This document explains how to consume the shared contract owned by Issue #3. The normative
sources are the OpenAPI document and the generated outputs; this page only describes how they
fit together.

## What is authoritative

| Artefact | Path | Who owns it |
|---|---|---|
| OpenAPI 3.1 source | `api/openapi/fleetops.v1.yaml` | #3 |
| OpenAPI fragments | `api/openapi/components/*.yaml` | #3 |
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
make contracts-test-ts    # TypeScript/JS contract tests
```

`contracts-verify` is the check that fails a PR which edited the YAML but forgot to regenerate.
CI runs the same command in the `contracts / generation-drift` job.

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
#33).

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

## MCP metadata carried by the contract

`CapabilitiesResponse.protocol_revisions` pins MCP `2026-07-28` as primary and advertises
`streamable_http` only. HTTP+SSE is intentionally absent: the deprecated transport must not be
reintroduced through a feature flag. No protocol-level session is modelled. FleetOps maintains
application-level subscription leases as separate domain entries, owned by #36.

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
| #44–#49 | `Sensitivity`, `RedactionProfile`, `ExportId` | change redaction profiles |
| #57, #6, #8, #12 | `LocalePreference`, `ProfilePreferences`, capabilities | hard-code a locale list or infer language from IP |

## Changing the contract

1. Edit `api/openapi/`.
2. `make contracts-bundle contracts-generate`.
3. `make contracts-verify contracts-lint contracts-test-go contracts-test-ts`.
4. Update this page if a convention changed.
5. Open a PR. Breaking changes require a new path version, a migration guide and a dual-serving
   window; they never rename a stable error code.
