# ADR-0012 Request identities for REST, Agent rotation and MCP

**Accepted for #142.** Reviewers: #3, #8, #9, #13, #30, #31, #34 and #37.
The three decisions below narrow declarations to the guards that are actually
enforced; no new credential or access path is granted.

## Context

At #137 (`a9c25fd`), the [route inventory](../../internal/controlplane/httpapi/testdata/route-gaps.txt)
contained 35 conflicts between declared and accepted credentials and one missing
MCP method. The matrix below covers those 36 rows plus the #216 node metrics
operation added later. It excludes missing REST registrations and other
undocumented adapters. The [contract test](../../internal/controlplane/httpapi/route_contract_test.go)
compares the inventory with both the generated bundle and registered handlers.

## Decision

1. **Human REST (#3, #8, #13, #31).** The existing human operations accept
   only the browser session cookie. OpenAPI's global default is narrowed to
   `sessionCookie`; a Bearer header is refused rather than ignored, and a request
   carrying both a cookie and an Authorization header is rejected as mixed
   credentials. #142 initially left human CLI access unavailable; #317 later
   defined the human CLI credential as the same existing browser session cookie
   imported through `fleetopsctl login` (verified with `GET /api/v1/auth/session`,
   stored 0600 and server-bound with its CSRF token), not a new credential type.
   No MCP or Agent credential grants human REST access.
2. **Agent rotation (#3, #9, #30).** Rotation declares and accepts only
   `agentSignature`; the separate old-key possession proof is retained. Cookie
   and Bearer credentials never stand in for either proof.
3. **MCP (#3, #34, #37).** POST and compatibility DELETE declare all three
   enabled mechanisms: `agentSignature`, `bearerAuth` and `sessionCookie`.
   Exactly one credential mechanism may be present; mixed credentials, including
   a valid cookie plus an invalid Authorization header, are rejected with 401
   before dispatch. DELETE is declared as the compatibility session termination
   operation and is limited to the caller's own 2025-11-25 session; 2026-07-28
   has no protocol session and answers authenticated DELETE with 405.

## Operation matrix

The policy column selects the complete lifecycle below. The last column identifies
the resource and authorization checks to verify, not a new grant. A dash in the
CLI column means no direct human REST command was identified in this snapshot.
The CLI column describes attempted calls, not successful authentication.

| Method and exact path | Policy | CLI | Scope and review boundary |
| --- | --- | --- | --- |
| GET /api/v1/nodes | Read | nodes list | nodes.read, filter visible nodes before pagination |
| POST /api/v1/nodes | Write | - | nodes.write, destination group |
| GET /api/v1/nodes/{nodeId} | Read | nodes get | nodes.read, current node membership |
| GET /api/v1/agents | Read | - | agents.read, visible identities |
| GET /api/v1/agents/{agentId} | Read | - | agents.read, bound node and Agent |
| POST /api/v1/agents/{agentId}/revoke | Write | - | agents.manage, target and dependent credentials |
| GET /api/v1/agents/{agentId}/capabilities | Read | - | agents.read, current effective grants |
| POST /api/v1/agents/{agentId}/capabilities | Write | - | agents.manage, owner ceiling and existing grants, #149 pending |
| POST /api/v1/agents/enrollments | Write | - | agents.manage, enrollment target, single-use disclosure |
| POST /api/v1/agents/enrollments/{enrollmentId}/revoke | Write | - | agents.manage, matching enrollment |
| POST /api/v1/agents/{agentId}/rotate-credential | Rotate | - | signing Agent equals target, current credential |
| GET /api/v1/collection-policies | Read | - | policies.read, visible assignments |
| POST /api/v1/collection-policies | Write | - | policies.manage, assignment targets |
| GET /api/v1/collection-policies/{policyId} | Read | - | policies.read, selected policy |
| PUT /api/v1/collection-policies/{policyId} | Write | - | policies.manage, revision and affected scope |
| GET /api/v1/nodes/{nodeId}/collection-policy | Read | collection-policy get | policies.read, selected node and inherited policy |
| GET /api/v1/nodes/{nodeId}/collectors | Read | - | node visibility and authorized collector inventory |
| GET /api/v1/nodes/{nodeId}/discovery | Read | - | resources.read, visible projects on node |
| GET /api/v1/nodes/{nodeId}/discovery/{project} | Read | - | resources.read, node and project |
| POST /api/v1/nodes/{nodeId}/discovery/{project}/transitions | Write | - | nodes.write, project on selected node |
| POST /api/v1/nodes/{nodeId}/telemetry/baselines/reset | Write | - | nodes.write, selected node and reset eligibility |
| GET /api/v1/events | Read | - | events.read, visible event targets |
| GET /api/v1/tasks | Read | - | tasks.read, filter every page |
| POST /api/v1/tasks | Write | - | operation authorization, targets and approved fingerprint where required |
| GET /api/v1/tasks/{taskId} | Read | - | tasks.read, all affected targets |
| POST /api/v1/tasks/{taskId}/cancel | Write | - | tasks.operate, target and cancellable state |
| POST /api/v1/plans | Write | - | plans.create, dry run only, all targets |
| GET /api/v1/plans/{planId} | Read | - | plans.read, impact visibility |
| POST /api/v1/plans/{planId}/approval | Approval | - | plans.approve, actual verified factor, current fingerprint and impact |
| POST /api/v1/nodes/{nodeId}/logs/query | Read | - | logs.read, authorized source and bounded time range |
| GET /api/v1/nodes/{nodeId}/logs/stream | Read | - | logs.read, node and source, recheck during stream |
| GET /api/v1/nodes/{nodeId}/log-sources | Read | - | visible node and allowed sources |
| POST /api/v1/nodes/{nodeId}/log-sources | Write | - | nodes.write, restricted source definition |
| DELETE /api/v1/nodes/{nodeId}/log-sources/{sourceId} | Write | - | nodes.write, source belongs to selected node |
| POST /mcp | Call | MCP | per-method, tool, resource and subscription grants |
| DELETE /mcp | Terminate | MCP | caller kind and ID match own compatibility session |
| GET /api/v1/nodes/{nodeId}/metrics | Read | node metrics | nodes.metrics.read, current node/group scope and bounded public cursor |

## Identity lifecycle

**Read, Write and Approval.** OpenAPI declares only `sessionCookie` for human
REST. [REST registration](../../internal/controlplane/httpapi/server.go)
uses the browser session only; Bearer and mixed credentials are refused. #8
issues the session after authentication and required MFA.
[Authenticate](../../internal/controlplane/authsvc/login.go) checks instance, bound
origin, absolute and idle expiry, revocation, live account status and current
scopes. Require those checks on every request. Enforce origin checks for reads
and writes. Write and Approval also require the session-bound CSRF header.
The log query POST uses the read wrapper. Do not infer CSRF policy from the verb.
Approval must satisfy the existing step-up policy using actual verification time
and method. Renewing a session or changing preferences cannot refresh that time.

Missing or expired sessions fail with 401. Authorization or CSRF denial fails
with 403. Preserve the operation's Problem codes, including `session_expired`,
`permission_denied` and `step_up_required` where applicable. Check denied
access as well as successful changes in audit evidence. The adapter's optional
403 recorder runs only after successful authentication. Independently verify
origin and pre-authentication failures without attributing them to a guessed user.
Preserve request ID, actor, target, action and outcome. Never log tokens, cookies,
CSRF values, private keys or log bodies.

**Rotate.** The only declared and accepted alternative is `agentSignature`.
The [Agent handler](../../internal/controlplane/httpapi/agent_handlers.go)
requires a signed request. The enrolled identity and old-key proof must both
match the current target. Browser MFA and CSRF do not apply. Check request
freshness, replay protection, expiry, revocation and owner ceiling. Exercise
missing or invalid signature (401), authenticated target denial (403), invalid
proof, duplicate delivery and post-rotation use of the old key. Verify rotation
and refusal evidence using identifiers only. Never let a browser or service
token stand in for either proof.

**Call and Terminate.** POST and compatibility DELETE declare and accept
`agentSignature`, `bearerAuth` and `sessionCookie`. The
[transport](../../internal/controlplane/mcphttp/transport.go) counts the
credential mechanisms present and rejects more than one before dispatch,
including a valid cookie plus an invalid Authorization header. With exactly one
mechanism, failure does not fall through. Require one live identity per request.
Use #8 for browser sessions, #9/#30 for signed requests and #37 for scoped static
or OAuth credentials. Enforce the issuing principal's current ceiling, target
grants, credential lifetime and revocation independently of protocol sessions.
Recheck on every call and subscription admission. Preserve Host, Origin, Fetch
Metadata and body limits. The MCP cookie path does not call the REST mutation
CSRF wrapper. Confirm browser request-forgery controls and MFA requirements
separately before permitting any new mutation.

Return 401 for invalid authentication and 403 for rejected origin. Preserve
protocol-specific errors and audit the selected principal, method and outcome
without credential or protocol session secrets. For 2026-07-28 require method
metadata, name where applicable, matching body and no session ID. Authenticated
DELETE returns 405. Require MCP-Protocol-Version except for a supported
2025-11-25 initialize that negotiates the version in its body. For 2025-11-25
bind the session to principal kind and ID,
apply idle and absolute limits, and [terminate](../../internal/controlplane/mcpcompat/adapter.go)
only the caller's session. Missing ID returns 400, unknown, expired, foreign
or repeated IDs return 404, success returns 204. Keep legacy HTTP+SSE disabled.

## Alternatives and consequences

The [CLI login](../../internal/cli/command/auth.go) verifies an imported browser
session cookie with `GET /api/v1/auth/session` before storing it with the session
CSRF token; it never stores an opaque Bearer token. The [node commands](../../internal/cli/command/nodes.go)
use four [REST reads](../../internal/cli/apiclient/client.go) in the table, including
`node metrics`. Public health checks do not prove login. Issue #216 published
`GET /api/v1/nodes/{nodeId}/metrics` for the browser session cookie; #317 imports
that cookie into the CLI through `fleetopsctl login` without a new credential type
or endpoint. The separate MCP CLI does not establish a human REST credential.

Keeping the global alternatives would continue advertising unusable access.
Accepting arbitrary Bearer tokens or copying cookies into Authorization would
bypass identity boundaries. Human CLI reads therefore require an existing browser
session issued through the native MFA or OIDC login flow; no Agent/MCP token,
separate CLI token or exception is defined here.

## Migration and acceptance

For missing operations, decide the principal before registration. Profile
GET/PATCH must bind to self, with session CSRF for PATCH. Review node lifecycle,
groups, audit and exports with their domain owners. Review discovery and lease
operations separately with #34. Do not inherit global Bearer access by default.
Public version and capability probes must remain independent of account access.

Implemented in #142 with OpenAPI, guard tests, mixed-credential rejection tests
and the resolved inventory rows in one candidate. Rejection tests for mixed
credentials, origin mismatches, expiry, replay, revocation and scope loss are
retained. Evidence is recorded on #142 from one tested candidate SHA; missing
REST registrations and other undocumented adapters remain with their own owners.
