# Role-Based Access Control, Resource Scopes and Agent Ceilings

Issue #31 owns this surface. It completes the four preset roles introduced by Issue #8 with a
declared permission catalogue, custom roles, resource-scope enforcement on every service path and
the Agent permission ceiling. The permission matrix below is generated from
`internal/domain/rbac.go` and compared byte-for-byte by a Go test, so documentation cannot drift
from the code that authorizes requests.

## Model

- A permission is a stable `resource.action` value declared once in `PermissionCatalogue`.
  Handlers reference the Go constant, never a string built from the request.
- A human principal has one preset role (`owner`, `admin`, `operator`, `viewer`) plus zero or more
  custom roles. Effective permissions are the union of every matching grant inside the subject's
  resolved resource scope.
- There is no implicit Deny in the first implementation. A missing permission is absent; a target
  outside the resolved scope is refused separately. This keeps the matrix explainable in audit.
- Owner and Admin keep their documented management exemptions, but an exemption never bypasses a
  resource scope. A node-scoped administrator cannot manage a different node or assign a custom
  role to an account outside their scope.
- Custom roles are instance-level definitions. Assignment is an account action and is checked
  against the assigning administrator's resource scope and permission set. An administrator cannot
  create or assign a role that grants a permission they do not hold.

## Preset permission matrix

<!-- BEGIN PERMISSION MATRIX -->
| Permission | Owner | Admin | Operator | Viewer |
|---|---|---|---|---|
| `users.read` | yes | yes | no | no |
| `users.manage` | yes | yes | no | no |
| `roles.manage` | yes | yes | no | no |
| `sessions.admin` | yes | yes | no | no |
| `oidc.manage` | yes | yes | no | no |
| `audit.read` | yes | yes | no | no |
| `fleet.read` | yes | yes | yes | yes |
| `fleet.operate` | yes | yes | yes | no |
| `nodes.read` | yes | yes | yes | yes |
| `nodes.write` | yes | yes | yes | no |
| `nodes.operate` | yes | yes | yes | no |
| `nodes.metrics.read` | yes | yes | yes | no |
| `node_groups.read` | yes | yes | yes | yes |
| `node_groups.manage` | yes | yes | no | no |
| `agents.read` | yes | yes | yes | yes |
| `agents.manage` | yes | yes | yes | no |
| `telemetry.read` | yes | yes | yes | yes |
| `events.read` | yes | yes | yes | yes |
| `policies.read` | yes | yes | yes | yes |
| `policies.manage` | yes | yes | no | no |
| `notifications.read` | yes | yes | yes | yes |
| `evidence.read` | yes | yes | yes | yes |
| `evidence.export` | yes | yes | yes | no |
| `tasks.read` | yes | yes | yes | yes |
| `tasks.operate` | yes | yes | yes | no |
| `plans.read` | yes | yes | yes | yes |
| `plans.create` | yes | yes | yes | no |
| `plans.approve` | yes | yes | no | no |
| `resources.read` | yes | yes | yes | yes |
| `graph.read` | yes | yes | yes | yes |
| `logs.read` | yes | yes | yes | no |
| `mcp.read` | yes | yes | yes | yes |
| `skills.read` | yes | yes | yes | yes |
| `skills.manage` | yes | yes | no | no |
| `docker.container.write` | yes | yes | no | no |
| `compose.service.write` | yes | yes | no | no |
| `systemd.unit.write` | yes | yes | no | no |
| `systemd.daemon.reload` | yes | yes | no | no |
| `systemd.dropin.write` | yes | yes | no | no |
| `package.upgrade` | yes | yes | no | no |
<!-- END PERMISSION MATRIX -->

Viewer is read-only across inventory, telemetry, policy, tasks, plans, evidence metadata and Skill
guidance, and does not hold `evidence.export`. Operator may export task evidence and operate nodes,
Agents, tasks and plans, but cannot manage users, roles, providers, sessions, audit, policy
definitions or Skills. Skill installation, updates, pinning and uninstall require
`skills.manage`, which only Owner and Admin hold.

## Resource scopes

The persisted scope types are `instance`, `node_group`, `node` and `resource`.

- An `instance` scope covers everything.
- A `node_group` scope covers the group and every descendant group. Authentication expands the
  stored grant to the concrete descendant group ids before any service sees the actor, so nested
  group authorization does not depend on each handler remembering the hierarchy.
  For an Agent, the entire stored grant must fit within the current owner's scope before
  expansion. The management API still returns the original group IDs, so reading effective
  access never changes the stored snapshot or its version.
- A `node` scope covers exactly that node.
- A `resource` scope does not widen to a node. The node-to-resource mapping belongs to Issue #40;
  until it lands a resource scope grants no node visibility, which is the fail-closed answer.

The node service checks both the current node and the destination on membership changes.
A direct node grant alone cannot assign a group. Moving to no group requires instance scope,
as does creating an ungrouped node. An archived group can retain existing members, but
cannot receive new ones. A create replay requires write and read permissions
and checks the stored node's current visibility. It does not reassign the original group. Group and metadata HTTP registration remains unregistered (M03/M04); ADR-0012 fixes the browser session cookie for human REST.

Effective scope is re-read on every authenticated request. No decision is cached between requests.
A permission or scope reduction therefore applies to the next request, including an in-flight
session that was created before the change.

List endpoints apply the scope in the storage query before the page is cut. This is deliberate:
fetching a page and then filtering would leak page boundaries and could show a caller `has_more`
for rows they cannot see. `GET /api/v1/nodes`, `GET /api/v1/agents` and `GET /api/v1/events` use
the SQL predicate; a direct read outside the scope returns `403 permission_denied`.

## Agent permission ceiling

An Agent has its own snapshot of permissions and scopes:

- capability-derived permissions snapshotted at enrollment in
  `rbac_agent_permission_grants`, together with an explicit snapshot marker;
- explicit permission grants stored in the same table by an authorized grant operation;
- an explicit scope narrowing in `rbac_agent_scope_grants`. Only an identity with no scope rows
  and no `scope_explicit` marker falls back to its bound node. An explicit empty array removes
  all scope. A later permission-only replacement preserves that decision.

The effective Agent permission set is the intersection of that snapshot with the owning user's
current permissions. The effective scope is the intersection of the Agent scope with the owning
user's expanded scope. An Agent cannot exceed its owner, even if a grant row asks for more.

An explicit Agent snapshot caps the permissions available through the owning
account. An empty snapshot grants nothing. Enrollment derives read permissions
from capabilities. Legacy identities without a snapshot marker retain compatible
reads but cannot acquire host writes, even from leftover permission rows.

### User scope replacement

A human with `users.manage` may replace another active user's scopes inside both the authenticated
and current administrator ceilings. Only an Owner can manage an Admin or another Owner. An empty
array clears scopes. Disable clears scopes and advances the revision. Re-enabling the account or
retrying a prior request does not restore the old grants. Reads report stored scopes without
expanding descendant groups. Use `GET` and `PATCH /api/v1/users/{userId}/scopes`. A manager cannot
replace their own scopes. Demotion, disable and scope changes must preserve an active
Owner with instance scope. On account creation, supply `scopes` to restrict the new
account in the creation transaction. Omission requests instance scope for compatibility.
Explicit `[]` creates an account with no resource grants.

### Versioned Agent grants

The management service returns the stored snapshot and explicit markers. Only the capability
view reports effective grants. A dormant read permission can remain stored during a scope-only
clear without becoming effective. An explicit permission replacement checks the full proposed
set against the owner. The management service checks a human manager, the bound node, the old and proposed
scope, and the owner's current ceiling under the authorization writer. It hashes the replay
key and a canonical request that includes the expected version and distinguishes absent fields
from empty arrays. Each manager and Agent pair has a separate key namespace. An authorized
retry returns the original stored snapshot without issuing grants again. Both the current
scope and saved result must still be visible. A changed request conflicts, as does a new key
with a stale version. A failed write rolls back its replay record, audit, revisions and task
changes together. Use `GET` and `PATCH /api/v1/agents/{agentId}/grants` with both
`agents.read` and `agents.manage`. Send at least one of `permissions` and `scopes`.
Omission preserves that set. An empty array clears it.

Both endpoints accept browser sessions only. Read the stored version, then send it as
`expected_version` with the CSRF header and a fresh `Idempotency-Key` on PATCH.
Versions may advance by more than one. Reuse a key only to retry the same change.
A replay sets `Idempotency-Replayed: true`. After a conflict, fetch the current grants
and review the change before retrying. The existing idempotency store retains the
receipt without a separate expiry for grants. Bodies use the server limit (64 KiB by
default). At most 64 scopes may be supplied. Nulls, duplicate keys or entries,
unknown fields, case variants and trailing data are rejected.

### Host writes

[ADR-0011](adr/ADR-0011-agent-write-authorization.md) separates six host write
permissions. Owner and Admin hold these permissions in the preset matrix.
Operator and Viewer receive none by default. No preset passes a host write to
an Agent. An administrator must explicitly grant it within both the caller's
and the owner's ceiling. A capability update cannot substitute for that grant.

The catalogue covers exact step operations. It does not authorize a task by
itself. Preset role changes and custom role edits, archival or unbinding remove
each host write lost from the owner's effective permission set from all owned
Agent snapshots. The role change, removal count and audit commit together.
Another role can preserve an existing grant. Restoring a lost permission later
requires an explicit Agent grant. Read grants and empty snapshot markers survive.
Grant and capability changes recheck the caller, owner and target scopes inside
the write transaction. Removing a server capability deletes that Agent's matching
host write grants. Re-adding the capability leaves those grants empty. A local
poll's temporary capability declaration has no such effect. Production task
polling remains disabled.

The Control Plane mounts the MCP HTTP handler through `mcpapi.New` in
`cmd/fleetops-controlplane`. The standalone `mcp.PermissionAuthorizer` tests
cover read decisions. #291 tracks end-to-end authorization and denial auditing
for both transport versions, REST and background execution.

## Account deactivation and reauthorization

Disabling an account revokes the following in one write transaction.

1. Every session.
2. Affected tasks, using the [Task Engine selection rules](TASK-ENGINE.md#account-deactivation).
3. Every Agent identity owned by the account and every active Agent key.
4. Every still-issued enrollment token created by the account.
5. The account's custom-role bindings and resource scopes.

The Task Engine must participate for the disable to succeed. A failed transition or
audit rolls back the entire edit. The user update audit reports the number of task
transitions, including cooperative stop requests.

Re-enabling the account does not restore any of those grants. The role name may remain for audit
and identity continuity, but the account has no resource scope and no custom roles until an
administrator reviews and reauthorizes it. The last active Owner still cannot be disabled.

## Audit

Role changes record stable identifiers and permission names. Agent grant and user scope
replacements record counts, revisions, the owner or target, a reason code and a server-generated
change ID. Revoked tasks carry the same ID and their individual task IDs. Held attempts also
record the executor and attempt number. An authenticated REST
refusal or an MCP authorizer refusal appends `authz.denied` with a stable reason and the requested
scope; credentials, headers, request bodies and free-form text are never included.

REST refusals are recorded centrally by the authenticated HTTP adapter, MCP refusals by the MCP
authorizer, and account/role administration by the authentication service. A denial recorded by a
caller that cannot be attributed still carries the principal id and kind; an unauthenticated caller
is rejected before this hook.

## Test evidence

The `rbac` CI job runs the domain catalogue and matrix test, the executable authorization matrix
decisions, custom-role union and no-escalation tests, nested-group scope projection, Agent ceiling
and snapshot tests, persistence round-trips for custom roles and Agent grants, the Node/Agent
scoped-pagination tests, the Agent snapshot no-broadening test, the MCP authorizer matrix, the
account-deactivation revocation test, the unresolved-capability fail-closed case and the real
Agent-route denial-audit wiring test. The job requires all 37 named acceptance tests in
`make rbac-verify` to run and pass. The following checks cover ADR-0011.

- `TestGrantRouteRevokesAcrossPages` verifies mixed-scope denial, 201 user and 201 Agent task cancellations,
  frozen dependencies, second-page audit rollback, post-commit notifications, unaffected work
  from a second account and replay through the administrator HTTP route.
- `TestAgentGroupScopeExpandsDescendantGroups` covers nested groups, sibling isolation,
  the unexpanded snapshot, owner scope reduction and explicit clearing.
- `TestGrantOwnerDisabledBeforeWrite` checks that a concurrent disable leaves no grant or receipt.
- `TestGrantRevisionUpgradeFrom0041` checks existing snapshots through upgrade and restart.
- `TestUserScopeGrantReplayAndAccountRecovery` covers disabled accounts and late retries.
- `TestGrantRevisionRaceAndAuthorizedReplay` covers competing revisions and reauthorization.

- `TestRoleReductionPrunesAgentWrites` covers shared roles, overlapping permissions,
  201 identities for one owner, audit rollback and restart.
- `TestAgentGrantRaceRechecksCurrentAuthority` commits a competing role or scope
  reduction just before the grant or capability update acquires the writer.
- `TestHostWriteRequirements` checks the exact operation, permission and capability mapping.
- `TestHostWritePermissionCeiling` checks the four presets and excludes implicit host writes.
- `TestAgentHostWriteSnapshotIsolation` checks persisted grants, owner limits, explicit empty
  snapshots, legacy identities and capability changes against SQLite.

The integration job also runs `TestAuthorizationNegativeMatrix` without a skip, so the matrix
appears as a PASS line in a second job.

## Remaining risks and follow-ups

- **No REST route for custom-role administration.** The frozen REST contract owned by Issue #3 has
  no role-management path, and this Issue did not hand-edit generated artefacts. The application
  service and persistence layer are implemented and tested; publishing the routes is an additive
  contract change for the contract owner.
- **Mutating Agent capabilities.** Issue #21 adds `AgentService.SetCapabilities` and the
  `POST /api/v1/agents/{agentId}/capabilities` route for an explicit
  `docker_lifecycle`/`systemd_lifecycle` grant. It checks the caller's and owning user's permission
  ceilings and audits `rbac.agent.grants_changed`; it never grants a capability by enrollment.
- **Resource scopes do not yet resolve to nodes.** Issue #40 owns the relationship graph. Until
  then a `resource` scope grants no node visibility rather than guessing a mapping.
- **Global collection policy remains instance-scoped.** A scoped administrator can operate nodes in
  their scope, but the shared global policy object is intentionally not editable without instance
  scope.
- **Host task authorization.** Role and Agent edits now check registered host tasks
  in the same transaction. Losing the last authorization cancels pending work or
  requests a cooperative stop. A recorded request still needs confirmation at a
  safe checkpoint. #289 tracks remaining dispatch checks, #290 scope replacement
  and #291 the complete authorization chain.
  For plans with frozen graph dependencies, grant the Agent both `resources.read`
  and `graph.read` explicitly within its owner's ceiling. A lifecycle capability
  alone does not confer graph access. Missing access prevents a claim or renewal.
  Existing snapshots are never widened automatically.

## Node group application service (#245)

The control plane wires the application service only. HTTP and Web registration remains
pending (M04); ADR-0012 fixes the browser session cookie for human REST. Callers must supply a freshly authorized human
actor with expanded group scopes for each request, including retries.

- List and detail require `node_groups.read`. SQLite filters by group scope before paging
  by `(lower(name), id)` in either direction. A node grant alone exposes no groups.
  Each result counts direct members in the same snapshot and hides inaccessible parent IDs.
- Create and archive require `node_groups.manage`. Root creation needs instance scope.
  Child creation needs an active, accessible parent. Archive requires access to the group,
  retains members and history, and prevents new members and immediate children.
- A user, operation and hashed key identify a retry. Changing the normalized creation input
  or archive target conflicts. Creation replay requires `node_groups.read` and the current
  parent or instance grant. Repeating an archive after restoration leaves the restored group active.
  Repeating an archive with a fresh key while archived records the key without another event.
- Group changes, retry records and audit events commit together. Events identify the actor,
  operation and target and omit names, descriptions and keys. No policy inheritance changes.

### Management replay and running tasks (#290)

`TestGrantRouteRevokesAcrossPages` reopens the same SQLite database and
rebuilds the HTTP services before replaying each successful user and Agent
change. After a different Owner demotes the manager, the same session and
key must receive a fresh denial, with no receipt or additional task changes.

The MCP integration case also removes only `systemd.unit.write` through
the management route while the signed Agent holds a running lease. It checks
that pending work is cancelled, the next checkpoint signals stop without
renewal, and a signed stop acknowledgement completes cancellation. Explicit
regrant leaves both tasks cancelled. This exercises the task protocol with
a disposable Agent and does not enable production polling.
