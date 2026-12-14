# Resource Dependency Queries and Impact Analysis

Issue #41 owns bounded relationship traversal, impact analysis and the permission filtering that
lets an operator or an Agent preview a change without learning about resources outside its scope. It
consumes the Resource Graph that Issue #40 stores; it does not create a second graph, a second
identity scheme or a second relationship model.

The implementation is service-only. The frozen OpenAPI document has no graph query route and no MCP
tool definition for impact analysis, so adding one here would fork a contract owned by #3/#35. The
application service and its tests are complete; an adapter is a thin mapping when the contract owner
publishes it. This follows the Issue #18/#22 precedent.

## Position in the code

| Layer | Package | Role |
|---|---|---|
| Domain | `internal/domain/impact.go` | traversal direction, typed edge propagation, confidence mapping, hard bounds, snapshot digest |
| Application contract | `internal/app/impact.go` | query/analysis types and the `ResourceGraphService` additions |
| Application service | `internal/controlplane/resourcegraph/impact.go` | authorized traversal, visible-closure construction, frozen snapshot |
| Storage | `internal/persistence/sqlitestore/resourcegraph.go` | incidence expansion, graph resource projection, open-conflict lookup |
| Existing graph | `internal/domain/resource_graph.go`, `internal/persistence/sqlitestore/resourcegraph.go` | stable identities, effective edges, conflicts and tombstones (#40) |

## Direction is typed, not a generic arrow walk

A relationship arrow describes how the graph is stored, not automatically which way a change
propagates. The traversal uses the declared change direction:

| Type | Stored arrow | A change propagates | Upstream (dependency) | Downstream (affected) |
|---|---|---|---|---|
| `contains` | owner → contained | owner → contained | contained → owner | owner → contained |
| `runs_on` | resource → node | node → resource | resource → node | node → resource |
| `depends_on` | dependent → dependency | dependency → dependent | dependent → dependency | dependency → dependent |
| `mounts` | consumer → volume | volume → consumer | consumer → volume | volume → consumer |
| `exposes` | service → endpoint | endpoint → service | service → endpoint | endpoint → service |
| `managed_by` | resource → manager | manager → resource | resource → manager | manager → resource |

Consequences:

- Changing a node affects the containers it contains and the containers that run on it; changing a
  container does not claim the node is affected.
- `upstream` answers "what does this resource rely on"; `downstream` answers "what relies on or is
  affected by this resource". `bidirectional` is the direct relationship summary and is the default
  for a query.
- An impact analysis always walks downstream from the proposed change. It never uses the stored
  arrow blindly.
- An undeclared relationship type is not traversed. A newer collector cannot silently change
  impact semantics before this build knows the kind.

## Bounds and pagination

Every bound is a rule, not a deployment knob. A caller that could widen them would turn one query
into an unbounded walk of the fleet, and a snapshot larger than the frozen contract could not be
fingerprinted by Issue #25.

| Bound | Value | Behaviour |
|---|---|---|
| Default depth | 3 | used when the request omits a depth |
| Hard depth | 10 | a larger depth is `validation_failed`; zero means the default |
| Nodes per traversal | 5000 | a query returns a partial page with `Truncated`; an impact snapshot fails closed |
| Edges per storage expansion | 20000 | same fail-closed rule |
| Query page | 50 default, 200 maximum | larger requests are clamped |
| Directly changed resources | 2000 | contract limit; a larger request is refused |
| Indirectly affected resources | 5000 | contract limit; a larger analysis is refused rather than silently cut |
| Blocked relationships | 500 | contract limit; a larger analysis is refused rather than silently cut |

The traversal is breadth-first and deterministic. Every storage layer is ordered by
`(from_resource_id, relationship_type, to_resource_id)`, and every candidate path is chosen by a
lexicographic resource-id comparison. A result therefore does not depend on map iteration, snapshot
insertion order or the database's row order.

`DepthLimitReached` means a traversable edge left the requested depth. It is a graph fact, not a page
boundary, and every page of the same traversal reports it. It is also copied into the frozen
snapshot, where Issue #25 raises the plan risk by one level.

`Truncated` means a hard bound was hit. A read-only query may return the partial closure with this
flag. `AnalyzeImpact` refuses instead: a partial snapshot must never become an approval binding.
`VerifyImpactComplete` refuses execution with a redacted authorization error.

## Paths, cycles and duplicates

Every reached resource appears at most once. Its `Path` is the deterministic shortest path from the
query root, with one `DependencyPathStep` per hop that carries the effective edge and its provenance.
`Forward` reports whether the hop followed the stored arrow; an upstream query from a container to
its node is a backwards hop over a `runs_on` edge and is marked as such.

A cycle is detected on the reachable subgraph in change-propagation order. A cycle does not grow the
result: the seed is already visited, and the answer is reported with `CycleDetected`. A diamond with
two paths to one resource is not a cycle; the resource is reported once with the lexicographically
first path.

For the frozen snapshot, `ImpactedResource.Path` contains the resources after the directly changed
resource, ending with the impacted resource. The direct target is implicit in the analysis request.
That keeps the complete path at the hard depth ceiling within the contract's ten-item maximum.

## Impact semantics

The service maps the Resource Graph's visibility vocabulary onto the frozen impact confidence:

| Resource / edge state | Impact meaning | Snapshot confidence |
|---|---|---|
| `active` | confirmed and currently observed | `active` (certain) |
| `unverified` | observed but not confirmed; included with a warning | `unverified` (potential) |
| `stale` | historical potential impact; included with a warning | `stale` (potential) |
| `removed` | history only; excluded from a live impact analysis | — |

A directly changed resource is reported in `directly_changed` with its own visibility confidence.
An indirectly affected resource's confidence is the **weakest link over every visible path**: if any
path contains an unverified or stale edge, or the resource itself is unverified or stale, the
resource is potential impact even when another path is active. This is deliberately conservative: an
approval review must see the uncertainty, not the most flattering path.

`ImpactAnalysis.Certain` and `ImpactAnalysis.Potential` split the same resources into the two
decisions. They are sorted stable identifiers, not a second snapshot.

Unverified and stale edges inside the affected subgraph are copied into
`snapshot.blocked_relationships`. Issue #25's `BlockingRelationships()` can therefore stop a Critical
plan without parsing the graph. An open same-priority conflict is **not** recast as unverified: the
effective edge keeps the visibility the contract stores, and the result marks it as disputed (see
below).

A tombstoned resource never participates in a live analysis. The storage expansion excludes an edge
whose endpoint is removed before the edge can become a candidate. `Historical: true` on a dependency
query is the only mode that returns removed edges and resources; impact analysis has no historical
mode because a frozen change snapshot can only contain active, unverified or stale confidence.

## The frozen snapshot and Issue #25

`AnalyzeImpact` returns `ImpactAnalysis.Snapshot`, which is exactly `domain.ImpactSnapshot` and is
assignable to `PlanInput.Impact` without translation. Issue #42's `PlanService.CreatePlan` calls the
same method when the caller does not supply a planner-owned snapshot:

```go
plan, err := plans.CreatePlan(ctx, actor, app.PlanInput{
    TaskType: "docker.container.inspect",
    Targets:  []domain.ResourceScope{{Type: contract.ScopeTypeResource, ID: containerID}},
    Steps:    steps,
})
```

The plan service derives the seed set from the plan targets, records the analysis input and content
digest as plan provenance, and freezes the resulting snapshot into the plan. A planner-owned
snapshot (the package planner in #24) is passed through `PlanInput.Impact` and content-bound as
supplied.

The snapshot is part of the plan fingerprint, so a material change to the affected set, a path, a
confidence or an uncertain relationship invalidates an approval. `CapturedAt` is provenance and is
excluded from the fingerprint and from `domain.ImpactSnapshotDigest`. Two analyses of the same graph
therefore have the same digest even when they are captured at different instants; that is the
reproducibility property the plan/approval chain depends on.

Issue #42 also re-runs `VerifyImpactComplete` from the recorded analysis input at submission and
refuses with `impact_snapshot_drift` when the digest changed. A plan written before migration
`0027` has no analysis input; it is refused at execution with `plan_provenance_missing` rather than
being treated as an empty snapshot. See [DRY-RUN.md](DRY-RUN.md).

## Authorization and non-disclosure

`QueryRelationships`, `AnalyzeImpact` and `VerifyImpactComplete` require a human principal holding
both `graph.read` and `resources.read` with a non-empty node, node-group or instance scope.

- **Both endpoints must be visible.** An edge whose target is outside the caller's scope is omitted,
  not redacted. A visible resource whose only path crosses an invisible resource is also omitted,
  because a shortened path would still reveal that something was removed.
- **A concrete resource outside scope is refused** with `403 permission_denied` and an
  `authz.denied` audit event. The error message does not name the resource, and the denial event
  carries no target scope. For a scoped caller, an unknown identity and an out-of-scope identity
  receive the same refusal, so the API cannot be used as an existence oracle. An instance-scoped
  caller may receive `404 not_found` for a genuinely missing row.
- **A tombstoned resource is history.** It is `404 not in the active graph` for a caller who can see
  its node, and is admitted only by the explicit historical query mode.
- **The impact preview is read-only.** It grants no write authority. The operation's own permission,
  plan fingerprint and approval checks still decide execution. `VerifyImpactComplete` is the
  execution precondition that re-runs the analysis and refuses when the reachable set contains an
  invisible resource or could not be traversed completely. Its refusal is redacted and audited; it
  does not disclose an identity, kind, path or count.
- **Resource-scoped grants do not widen to a node.** Node, node-group and instance scopes are the
  boundary. A `resource` grant grants no node visibility, which is the fail-closed answer the RBAC
  contract documents. Resolving that mapping is an RBAC decision, not an impact-analysis convenience.

The full reachable set is loaded internally to answer "is there a hidden affected resource?" but it is
never returned. The visible closure is the only value an adapter may render.

## Same-priority conflicts

A conflict candidate never silently replaces the effective edge. `ListOpenConflicts` is used only to
find which visible effective edges are disputed; each returned `GraphEdge` then carries
`Conflicted: true` and the stable candidate IDs. The candidate target is not copied into a query or
snapshot, because it may be outside the caller's scope. An authorized administrator opens the
conflict queue (`ResourceGraphService.ListConflicts`) to see both sides and resolve it.

The snapshot keeps the effective edge's real visibility. A disputed active edge is therefore visible
in `analysis.Edges` but is not mislabeled as unverified in the frozen snapshot; an operator sees the
dispute through the annotation and the conflict queue.

## Tombstones

A tombstoned resource (`resources.visibility = 'removed'` plus a `resource_tombstones` row) is
excluded from a live impact analysis before the edge is traversed. The row and the old identity stay
addressable, and a historical dependency query can still show the edge and the removed visibility.

A resource that is observed again can become active while its earlier tombstone remains in history.
The current `resources.visibility` is authoritative; the tombstone row is the reason it left, not a
permanent exclusion.

## Storage and migrations

No migration is required. The traversal uses the existing `resource_relationships` table and its
target-side index from Issue #40, and the existing `resources` and `nodes` tables for the resource
projection. The new repository methods are read-only:

- `IncidentRelationships` expands one frontier with a deterministic order and a hard limit;
- `GraphResources` returns the identity, kind, owning node, current visibility and display name;
- `ListOpenConflicts` returns the open candidates for the effective edges a traversal saw.

They are internal primitives, not caller-facing reads. The application service applies the scope and
the non-disclosure rules before anything leaves the process.

## Operational limits and remaining work

- The frozen contract has no graph route or MCP tool. #35 owns MCP Tools/Resources; #42 owns the Dry
  Run integration and calls this service from plan creation and the execution precheck instead of
  reimplementing traversal.
- A resource-scoped grant does not resolve to its node. This is deliberate fail-closed behaviour; a
  future RBAC decision can add the mapping without changing the impact snapshot.
- A traversal that hits a hard bound prevents an impact snapshot, by design. The service does not
  publish a partial snapshot as if it were complete.
- The conflict annotation is presence plus stable candidate IDs. It does not expose a candidate
  target that may be invisible; the conflict queue is the authorized place to see both sides.
- `CapturedAt` comes from the service clock. It is provenance and is excluded from the snapshot
  digest and the plan fingerprint, so replaying the same graph at a different instant is still the
  same material impact.

## Verification

`make impact-verify` runs the domain rules, the application-service traversal and the storage
primitive against a real temporary SQLite database and the real audit chain. The `impact` GitHub
Actions job runs the same tests with the race detector, repeats them, and asserts every named
acceptance test by name. A skipped or renamed test fails the job instead of shrinking the gate.

The named tests cover:

- typed direction and depth, including the reversed `runs_on`/`depends_on` propagation;
- a two-node cycle traversed once and reported as a cycle;
- transitive closure, Active/Unverified/Stale confidence and the certain/potential split;
- reproducible snapshots, the content digest and the #25 plan fingerprint;
- scope filtering with no identity, path or error-message leak, plus the redacted refusal audit;
- tombstone exclusion and the explicit historical mode;
- open-conflict annotation without installing the candidate;
- page ordering, pagination, clamping and invalid cursors;
- hard input bounds and the storage primitive's order/limit behaviour.
