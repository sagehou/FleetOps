# Collection Policy and Agent Configuration Sync (Issue #11)

This page records how FleetOps stores collection policy, resolves the effective values for a
node, and delivers them to an Agent without a restart. The normative sources remain Issue #1,
the frozen contract in `api/openapi` and `docs/CONTRACTS.md`; this page explains the
implementation and the rules it enforces.

## Scope

Delivered:

- `internal/controlplane/policy` — policy creation and immutable revisions, effective
  node/group/global resolution, the Agent configuration snapshot and its ETag, and policy
  change audit through the `app.AuditService` seam.
- `internal/persistence/policy.go`, `internal/persistence/sqlitestore/policy.go` and migration
  `0006` — the policy head, append-only revisions, the monotonic configuration revision and
  the create-idempotency table.
- `internal/agent/config` — the validated, durable accepted revision and the fetch-and-apply
  syncer.
- `internal/agent/telemetry` — the conditional `GET /api/v1/agent/config` client and the
  category gate on collected samples.
- `internal/agent` — the `config` scheduler loop and the heartbeat-triggered immediate sync.

Not delivered here:

| Concern | Owner |
|---|---|
| Mounting `GET /api/v1/agent/config` and the policy REST routes; Agent request authentication | #9, #30 |
| Policy UI | #12 |
| Hash-chained audit persistence | #33 |
| Per-collector cadences for Docker, systemd, package updates, certificates and logs | #17, #19, #32 (systemd's local default and category gate are recorded in [SYSTEMD-INVENTORY.md](SYSTEMD-INVENTORY.md); package updates use a six-hour local default in [PACKAGE-UPDATES.md](PACKAGE-UPDATES.md)) |
| Cross-metric aggregate read route | #3 contract follow-up (#32 delivers policy-driven joint judgment, the CP aggregate store and the admin baseline reset; see [TELEMETRY.md](TELEMETRY.md)) |
| Node-group membership edits triggering a configuration revision | #9 (node service) |

## Contract boundary

Issue #3 owns `CollectionPolicy`, `EffectiveCollectionPolicy`, `AgentConfigSnapshot` and
`CollectionPolicyScope`. This Issue does not add a field to any of them.

The frozen contract expresses collection through:

- `categories` — which metric families are enabled (`basic` is always present);
- `sampling` and `upload` — per-tier cadences;
- `anomaly_detection` — the #32 detector configuration;
- `AgentConfigSnapshot.heartbeat_interval_seconds` — the liveness cadence.

The per-category interval examples in the original Issue text are superseded by the tier
model: a Docker or systemd cadence cannot be represented without a contract change. The
category gate is therefore what a policy controls for those collectors; their own scheduling
belongs to the Issues that add them. A future per-category cadence block requires an approved
contract change, not an undeclared field.

Issue #18 followed this rule for systemd: the `systemd` category in `categories` enables or
disables its samples, and its loop runs on a documented local default because no contract field
carries a per-collector cadence. It did not add a field to `CollectionPolicy`; when a
per-category cadence block is approved, the Agent reads it there instead of the constant. The
details are in [SYSTEMD-INVENTORY.md](SYSTEMD-INVENTORY.md).

Issue #24 follows the same rule for package updates. The package loop runs on a documented
six-hour local default and reports aggregate metrics without a declared metric category, because
the contract's category set does not include packages. It never adds a `CollectionPolicy` field;
the details are in [PACKAGE-UPDATES.md](PACKAGE-UPDATES.md).

## Tiers and precedence

A node's effective policy is exactly one complete policy revision, chosen by precedence:

```
node  >  node_group  >  global
```

- A node policy wins over every group policy and the global policy.
- A group policy is considered only when the node has no policy.
- The global policy supplies the fleet-wide default.
- A policy is complete, so the winning scope supplies every effective value;
  `resolved_from`, `policy_id`, `revision` and `revision_id` name that source. There is no
  field-by-field merge, which is why the Control Plane and the Agent cannot disagree about a
  value whose provenance is ambiguous.
- If no policy exists at any tier, the effective read is `not_found` and the Agent keeps its
  documented local defaults or last accepted revision. The first policy an operator creates
  establishes the server-side default.

### Nested node groups (explicit conflict rule)

Node groups may have a parent. The resolver applies this rule, and it is not configurable:

1. Start at the node's direct group and walk toward the root.
2. The nearest **active** group with a policy wins; farther ancestors are ignored.
3. An archived group contributes nothing, so archiving a group falls back to its parent.
4. A cycle in the ancestry is a conflict (`ErrConflict`), never a silent choice.

A node belongs to at most one direct group (schema), so there is no same-tier ambiguity
between sibling groups. The unique indexes also allow at most one current policy per scope;
creating a second global/group/node policy is a documented conflict.

## Revisions

`collection_policies` holds the head (`head_revision`), and `collection_policy_revisions`
holds every immutable revision. Editing a policy:

- validates the complete content against the contract bounds;
- appends a revision with a new `revision_id`;
- advances the head with compare-and-set (`WHERE head_revision = expected`);
- bumps one global configuration revision in the same transaction.

A concurrent writer therefore loses the compare-and-set and receives a conflict instead of
overwriting a revision. The stored `change_summary` is a stable machine key (`created`,
`revised:sampling,upload`, ...), never localized prose. The revision row also stores the
author, which makes the revision history the durable audit trail.

The scope of an existing policy is immutable: a policy cannot be moved to another node or
group by editing it.

### Idempotent creation

`POST /api/v1/collection-policies` requires `Idempotency-Key`. The key is stored per user with
a SHA-256 of the canonical request content and the created policy. A replay with the same
body returns the original policy and `Idempotency-Replayed: true`; the same key with a
different body is `409 idempotency_conflict`. A rejected create never bumps the configuration
revision.

## Configuration revision and ETag

Every accepted policy create or revision increments `policy_config_revision.revision`. This is
one global monotonic token, not a per-policy counter, so an Agent can never mistake an old
effective policy for a newer one because it happened to carry a higher scope-local number.

`GET /api/v1/agent/config` resolves the policy server-side and returns:

- `revision` — the current global configuration token;
- `etag` — a hash of the token plus the resolved content, so a change is visible even when the
  content happens to be identical;
- the effective policy, heartbeat cadence, enabled capabilities and runtime limits.

A conditional request with the accepted ETag answers `304` without a body. `GET` is signed by
the injected #9/#30 transport; there is no unauthenticated configuration mode.

## Agent sync

The Agent has two triggers and one apply path:

1. The `config` scheduler loop runs at start and every 15 minutes. The timer is the safety net
   for a missed hint or a long reconnect.
2. A heartbeat acknowledgement sets `config_changed` when the reported
   `config_revision` differs from the server token. The Agent then fetches immediately through
   the same transport.

`config.Syncer` serialises fetch → `FromSnapshot` validation → `Store.Apply` → publish.
`Store.Apply` persists the revision inside a `synchronous=FULL` transaction before publishing
it in memory, and the runtime wakes every scheduler loop after a successful apply. No restart
is required.

The non-destructive rules are:

| Condition | Result |
|---|---|
| Fetch or network failure | Last accepted revision stays active; health reports degraded; retry later |
| `404` / no policy yet | Not a failure; local defaults or last accepted revision stay active |
| Invalid cadence or category gate | Revision rejected; last accepted revision stays active |
| Snapshot revision older than accepted | `ErrStaleRevision`; last accepted revision stays active |
| Persistence failure | In-memory revision unchanged; the durable row is still the previous one |
| 304 (`If-None-Match`) | No write |

The Agent also validates the category gate locally: a non-empty list must contain only
declared categories, no duplicates and `basic`. An empty list is the pre-policy state and does
not gate anything, so upgrading an existing Agent database cannot silently stop detailed
collection.

## Category gate

`internal/agent/telemetry` filters samples by the accepted revision's `EnabledCategories`
before allocating sample IDs. `basic` covers CPU, memory, load and uptime; `disk` and
`network` are opt-in. The policy is therefore effective at the collector, not only at the
scheduler.

The category list and the sampling/upload cadences are the only collection controls the
contract expresses. Heartbeat cadence is the separate `AgentConfigSnapshot` field. Inventory
is an Agent capability, not a metric category.

## Authorization

Policy administration is instance-level and deny-by-default until #8 publishes roles and #31
resolves resource scopes:

- create, revise, list and read a policy require a human principal with the `instance` scope;
- the effective policy read additionally accepts a caller scoped to that node or its direct
  group;
- the Agent configuration endpoint requires an active Agent principal whose id matches the
  stored identity; a missing, revoked or non-Agent caller is refused without revealing which
  condition failed.

Adapters must not pre-filter and pass results down: the service re-checks every read and
write.

## Audit

Every accepted create/revision appends an audit event through `app.AuditService` when a sink
is configured:

- action `collection_policy.created` or `collection_policy.revised`;
- outcome `success`, sensitivity `internal`;
- target is the policy's instance/group/node scope;
- detail carries `policy_id`, `revision`, `revision_id`, `scope`, optional `scope_id` and the
  machine-readable `change_summary` (never a secret or localized sentence).

Issue #33 supplies the hash-chained implementation. The immutable revision row is the durable
audit trail independently of that sink, which is why an audit sink failure is logged and does
not roll back a committed policy change.

## Evidence

The `policy` job in `.github/workflows/ci.yml` runs, with the race detector:

| Acceptance item | Named test |
|---|---|
| Three-tier inheritance and precedence | `TestCollectionPolicyThreeLevelPrecedence`, `TestAgentConfigHonoursNodePolicy` |
| Nested-group conflict rule | `TestCollectionPolicyThreeLevelPrecedence`, `TestCollectionPolicyGroupCycleIsAConflict` |
| No restart required | `TestRuntimeAppliesFetchedConfigurationWithoutRestart`, `TestSyncerAppliesNewRevisionsWithoutRestart` |
| Invalid config, old revision and delivery failure keep the last valid config | `TestCollectionPolicyRejectsInvalidAndDuplicateContent`, `TestSyncerKeepsLastAcceptedRevisionOnFailure` |
| API/Web can read effective values and their source | `TestAgentConfigSnapshotAndConditionalETag`, `TestEffectivePolicyForNodeAuthorization` |
| Policy change audit | `TestCollectionPolicyAuditRecordsEveryAcceptedChange` |
| Category gate reaches the collector | `TestMetricSamplesHonourEnabledCategories`, `TestFromSnapshotCopiesCategoryGate` |
| Conditional Agent fetch | `TestHTTPClientFetchesConfigConditionally`, `TestAgentConfigETagNormalization` |
| At-least-once / idempotent creation | `TestCollectionPolicyCreateIsIdempotent`, `TestPolicyIdempotentCreateReplaysAndConflicts` |
| Durable revisions and stale-writer conflict | `TestPolicyRepositoryStoresImmutableRevisions`, `TestPolicyRepositoryRejectsDuplicateScope` |

## Operational limits and residual risks

- #4 and #10 are still unmerged pull requests; this branch is stacked on them, so the PR diff
  contains their files until those PRs land. The policy and sync files are the additive part.
- The REST adapter (#9) and policy UI (#12) are not part of this Issue. The application
  services and the frozen route shapes are; the Agent client is tested against an `httptest`
  server on the frozen path.
- Node-group membership changes made by the node service must bump the configuration token so
  Agents resynchronise. The token is currently bumped only by policy writes; #9 must call the
  same repository method or the policy service when it moves a node between groups.
- The contract has no per-category cadence or inventory/log policy field. Adding one requires
  an approved contract change; this Issue deliberately does not edit the #3 schema.
- Policy administration intentionally remains instance-scoped while the resolved node/group
  scope model applies to node-scoped reads and operations. This is narrower than the general RBAC
  model and cannot widen a caller by accident.
- The audit sink is optional until #33; the revision history remains immutable and attributable.
