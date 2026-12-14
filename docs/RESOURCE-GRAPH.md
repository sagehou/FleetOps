# Resource Graph

Issue #40 owns stable Resource identities, typed directed relationships, provenance precedence,
same-priority conflicts and the tombstone that keeps a retired identity addressable. Issue #41
implements bounded dependency queries and impact analysis on top of this storage rather than
creating a second graph; see [IMPACT-ANALYSIS.md](IMPACT-ANALYSIS.md).

## Position in the code

| Layer | Package | Role |
|---|---|---|
| Domain | `internal/domain/resource_graph.go` | source precedence, conflict detection, presence lifecycle, tombstone vocabulary |
| Agent | `internal/agent/discovery`, `internal/agent/collector` | derive typed edges from Docker/Compose and systemd observations |
| Ingestion | `internal/controlplane/telemetry`, `internal/persistence/sqlitestore/telemetry.go` | apply the snapshot, its resources and its edges in one transaction |
| Storage | `internal/persistence/sqlitestore/resourcegraph.go` | effective edges, history, conflict candidates, tombstones |
| Application | `internal/controlplane/resourcegraph` | authorized read, administrator correction, conflict adjudication, dependency traversal and impact analysis (#41) |

The frozen contract has no resource-graph read route. The application service is therefore
service-only, the same way Issue #18 shipped `TelemetryService.ListResources` before a route
existed: adding a REST route here would fork a contract owned by #3. When #3/#41 publish the
route, the handler is a thin mapping over `ResourceGraphService` and never a second
implementation.

## Stable identity

An identity is derived from a natural key. A display name is metadata; changing it never changes
the ID. The node is part of every host-scoped key because container IDs and Compose project names
are only unique per host.

| Kind | Natural key | Derived identity |
|---|---|---|
| `node` | the node UUID | the node UUID itself |
| `container` | node + Docker container ID | name-based UUID over `(container, node, daemon ID)` |
| `compose_project` | node + Compose project name | name-based UUID over the pair |
| `compose_service` | node + project + service | name-based UUID over the triple |
| `systemd_unit` | node + unit name | name-based UUID over the pair |
| `task` | the task UUID (#20) | the task UUID itself |
| `package`, `volume`, `export` | later owners | the contract identity those issues define |

Consequences:

- Renaming a container or project is a metadata change; the ID, relationships and history stay
  attached to the same identity.
- Rebuilding a container changes its Docker container ID, so it is a **new** identity. The old
  row is not deleted or reused; it becomes a `removed` tombstone.
- Re-running discovery is idempotent: the same natural key always produces the same ID.
- Reading an old Resource ID returns the tombstone. There is no redirect to the replacement
  identity, because a redirect would hide the rebuild from an operator and from impact analysis.

## Tombstones

`resources` rows are never deleted by discovery. A complete snapshot that no longer contains an
auto-discovered resource marks it `removed` and writes a tombstone row. Three states are declared
by the project baseline:

| State | Written by | Meaning |
|---|---|---|
| `removed` | discovery (#40) | the object is gone; the identity is historical |
| `archived` | Task/Evidence lifecycle (#20/#44) | the object is retired but retained by its owner |
| `terminated` | Task lifecycle (#20) | the operation ended and cannot be resumed |

Issue #40 only produces `removed`; the other two are declared and stored so the owning issues do
not need a new migration. A tombstone is returned by `ResourceGraphRepository.Tombstone` and the
old ID remains addressable.

## Relationships

Edges are typed and directed. The direction is part of the identity:

| Type | Direction produced by discovery | Meaning |
|---|---|---|
| `contains` | node → container/project/service/unit; project → service; service → container | ownership/hierarchy |
| `runs_on` | container/service/unit → node | runtime placement |
| `depends_on` | explicit operation or administrator only | dependency; discovery has no source for it |
| `mounts` | explicit operation or administrator only | volume/secret mount |
| `exposes` | explicit operation or administrator only | port exposure |
| `managed_by` | explicit operation or administrator only | ownership by a management object |

Discovery does not invent `depends_on`, `mounts` or `exposes` from guesses. Compose config,
volume management (#55) and operation declarations (#21/#26) are the owners of that evidence.

Every effective edge records:

- `source` (`admin`, `operation_executor`, `agent_discovery`);
- the source observation instant (`observed_at`);
- the Control Plane receive instant (`last_seen_at`, the aging baseline);
- the confirmation instant and confirmer for an administrator edge;
- a `revision` that increments on every accepted material change.

The append-only `resource_relationship_history` table stores the value each change replaced.
The effective row answers "what is true now"; history answers "how it got there", including a
removed state restored later.

## Source precedence

`admin` > `operation_executor` > `agent_discovery`.

- A lower-priority source never overwrites a higher-priority edge, even when its observation time
  is newer.
- A higher-priority source replaces the effective edge immediately. The replaced target is marked
  `removed` and retained in history.
- An administrator correction is the adjudication authority: a same-priority administrator change
  takes effect immediately rather than being queued as a conflict for another administrator.
- An operation declaration outranks discovery, so a task that explicitly created a relationship
  is not undone by the next collection.

For `runs_on` and `managed_by` a source has at most one effective target. The other types are
multi-valued: one node contains many resources, one service contains several containers.

## Same-priority conflicts

A conflict is a newer assertion from the same priority tier that names a different target for a
functional (`runs_on`/`managed_by`) relationship. It is not applied:

1. The effective edge stays unchanged.
2. A row in `resource_relationship_conflicts` records the proposed target beside the retained
   target, both sources and both observation instants, with `state = open`.
3. Repeated assertions for the same proposed target refresh that candidate instead of growing an
   unbounded queue.
4. `ResourceGraphService.ListConflicts` is the administrator queue. The operator sees both
   identities and can confirm or reject.
5. Confirming installs the proposed target as an administrator-owned active edge, marks the
   previous target `removed`, supersedes the other open candidates, and appends an audit event in
   the same transaction. Rejecting leaves the effective edge in place and appends a rejection
   audit event.

The candidate itself is the auditable evidence; the resolution is an audit event
(`resource.relationship.conflict_confirmed` / `_rejected`). The frozen contract declares no event
type for a graph conflict yet, so push delivery is deliberately not invented here: the candidate
queue and the audit chain are the durable notification surfaces until #3 adds a declared event
type.

## Presence lifecycle

Auto-discovered edges use the frozen `ResourceVisibility` state machine:

```
unverified --repeated_miss--> stale --grace_period_elapsed--> removed
active     --missed--------> unverified
stale      --rediscovered--> active
```

- A new Agent edge is `unverified`. An Agent cannot confirm one; `active` is reached by
  rediscovery from `stale`, and an administrator correction is recorded as `source = admin` with
  a confirmation instant.
- A **complete** snapshot from the online Agent, with the owning collector reporting
  `available`, is the only evidence that an edge is missing. The first miss moves an `active`
  edge to `unverified`; the configured repeated-miss threshold moves it to `stale`; after the
  grace period it becomes `removed`.
- An **offline** Agent sends no snapshot: nothing is deleted or aged while it is offline. When
  complete evidence resumes, missing edges follow the repeated-miss/grace sequence above; they
  are not removed immediately.
- An **incomplete** snapshot never ages relationships. Resource tombstones use the per-collector
  rule below, so a collector that failed cannot delete another collector's resources.
- An edge whose endpoint resource was tombstoned is not part of the active graph, even while its
  own row is still unverified/stale; `IncludeRemoved` or `GetRelationship` reaches the history.
- `removed` is terminal for an auto-discovered edge. An explicit operation declaration or
  administrator correction may restore the value; history keeps the removal.
- Administrator and operation-executor edges are never aged. Absence is not evidence against an
  explicit declaration or a human decision.

## Collector completeness

Missing detection is per collector, not per snapshot. A resource or edge is eligible only when
the collector that owns it **ran** and reported `available`:

| Resource kind | Owner |
|---|---|
| `container`, `compose_project`, `compose_service` | `docker` |
| `systemd_unit` | `systemd` |
| `node`, `node_group`, `package`, `volume`, `task`, `export` | no discovery collector; never auto-tombstoned here |

A collector that was not configured, did not run, or reported any non-available state
(`not_installed`, `permission_denied`, `restricted`, `unsupported_version`, `query_failed`)
declares nothing about absence. Its resources keep their last value, and its edges are not aged.
This is what makes the supported defaults safe: an Agent with no `-systemd-units` reports no
systemd collector, and an Agent without a Docker adapter reports no Docker collector; neither can
turn an empty list into a tombstone.

An edge is owned when exactly one endpoint kind belongs to a collector, or when both endpoints
belong to the same collector. A mixed or node-only edge has no single observer and is never aged
by a collector's silence.

The snapshot-level `incomplete` flag remains an additional guard for relationship aging, because
the Agent truncates the whole relationship list at the contract cap and a truncated list cannot
prove an omitted edge is gone. Resource tombstones use the per-collector evidence directly: a
complete collector's list is authoritative for its own kinds even when another collector failed.
A late snapshot is never evidence.

Defaults: repeated-miss threshold `2`, grace period `24h`. Both are bounded by
`domain.RelationshipPolicy`; the telemetry service validates the configured values at startup.

`GET /api/v1/agent/inventory` replies do not carry graph decisions. The Agent sends edges on the
existing inventory path; the Control Plane acknowledges the batch as a whole.

## Reads and authorization

- `ResourceGraphService.FullGraph` is the Control Plane internal view. It has no actor and must
  never be mounted by an adapter. Impact analysis and plan fingerprints use it.
- `ListRelationships` requires a human principal holding both `graph.read` and `resources.read`
  with a non-empty scope. Both endpoints must be visible: an edge to a node outside the caller's
  scope is omitted, not redacted. The predicate runs in the storage query before the page is cut,
  so an invisible edge cannot consume a page slot or leak through a cursor.
- `ListConflicts` uses the same read permission and scope. The default view is open candidates,
  newest first.
- `RecordAdminRelationship` and `ResolveConflict` require `nodes.write` and a scope covering every
  endpoint; an Agent principal is refused.
- `RecordOperationRelationships` accepts only an internal service principal. Points are never
  resolved from request text.
- `QueryRelationships`, `AnalyzeImpact` and `VerifyImpactComplete` (#41) require both `graph.read`
  and `resources.read` with a non-empty node/group/instance scope. They apply the same both-endpoints
  rule to every hop, omit a visible resource whose only path crosses an invisible one, and refuse a
  concrete out-of-scope identity with a redacted `403` plus `authz.denied`. See
  [IMPACT-ANALYSIS.md](IMPACT-ANALYSIS.md).

A node-scoped caller with no grant sees nothing rather than everything: the empty scope is the
fail-closed answer.

## Storage and migrations

Migration `0018_resource_graph.sql` is additive:

| Table | Purpose |
|---|---|
| `resource_relationships` | effective typed edge, source, timestamps, confirmation, revision, miss count |
| `resource_relationship_history` | append-only previous values, one row per replaced revision |
| `resource_relationship_conflicts` | same-priority candidates with both sides and resolution |
| `resource_tombstones` | why a stable identity left the active graph |

The primary key of `resource_relationships` is `(from, to, type)`. A partial unique index allows
at most one effective `runs_on`/`managed_by` target per source. Replayed batches are
idempotent through the existing inventory `batch_id` deduplication.

## Operational limits

- One inventory snapshot accepts at most 20,000 relationships (contract maximum) and 5,000
  resources.
- An Agent that has to truncate its relationship set marks the snapshot `incomplete`, so omitted
  edges are not aged.
- The graph read is cursor-paginated; the default page is 50 and the maximum is 200.
- A dependency traversal defaults to depth 3, hard-caps at depth 10, 5,000 reached nodes and 20,000
  edges per expansion layer. A query may return a partial page with `Truncated`; an impact snapshot
  fails closed instead of binding an incomplete closure.
- Conflict rows are retained; resolving one moves it to `confirmed`/`rejected` and supersedes the
  other open candidates for the same functional edge.
- `resource_relationship_history` is the only graph table with a retention category
  (`--retention-resource-history`). Current relationships, conflict candidates and tombstones are
  current state and are never selected by a maintenance rule. See [MAINTENANCE.md](MAINTENANCE.md).

## Verification

`make resourcegraph-verify` and the `resourcegraph` GitHub Actions job run the domain, discovery,
ingestion, storage and application tests. The `impact` job and `make impact-verify` cover the #41
traversal, snapshot, scope-filtering and conflict-annotation evidence. Both jobs assert every
acceptance-criterion test by name and treat a skipped test as missing.
