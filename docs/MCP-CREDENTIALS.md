# MCP Agent Credentials, Opaque Tokens and Rate Limits (Issue #37)

This page records the credential profile the MCP endpoint actually implements. The normative
sources remain Issue #1, [PROJECT-BASELINE.md](PROJECT-BASELINE.md),
[MCP-2026-07-28.md](MCP-2026-07-28.md), [AUTH.md](AUTH.md), [RBAC.md](RBAC.md) and the frozen
OpenAPI contract. Issue #37 owns the credential and quota surface; #34 owns the transport and
#35/#36 own the MCP capabilities that consume it.

## Identity model

A credential belongs to an Agent identity, never to a browser session or a shared service account.
Exactly one credential mechanism is accepted per MCP request: a signed Agent request, a Bearer
credential or a browser session cookie. A request presenting more than one mechanism, including a
valid cookie plus an invalid Authorization header, is rejected with `401 unauthenticated` before
dispatch (ADR-0012, #142). Every bearer request resolves:

1. the credential by the SHA-256 digest of the presented value;
2. the owning Agent identity from the Control Plane store;
3. the Agent's current permission snapshot intersected with its owning user's current permissions;
4. the Agent's current resource scope, intersected with the owning user's expanded scope.

Step 3 and 4 are the #31 `AgentEffectivePermissions` / scope-ceiling logic. Nothing is cached
between requests. A revoked credential, a revoked Agent, a disabled owner, a removed custom role or
a narrowed grant therefore takes effect on the next request. A permission increase on the owner does
**not** widen an existing Agent snapshot; only an explicit grant operation does.

For an open 2026 listen stream, keep-alive checks, source refresh callbacks and
the final check before sending a notification use the original authentication
mechanism. A Bearer stream revalidates the presented credential even while
the Agent is active. A signed request refreshes the Agent without replaying
the signature. A browser stream rechecks its bound session. A failed check
or changed principal ends delivery. Event sources must still authorize each
resource with current grants. The transport cannot recall bytes already sent.

## Credential kinds

| Kind | Presented to the MCP endpoint | Lifetime | Rotation |
|---|---|---|---|
| `static_token` | the token itself, `fms_…` | 30/90/180/365 days, a custom instant, or permanent | operator rotation; the old value stops immediately |
| `oauth_client` | a 30-minute opaque access token, `fmo_…` | access token 30 minutes; the client record has its own expiry | automatic or client-authenticated rotation with a bounded dual-secret overlap |

A client secret (`fmcs_…`) is **not** a bearer token. Only the access token returned by
`POST /api/v1/oauth/token` is accepted by the MCP endpoint. A static token is not accepted at the
token endpoint. The purpose is part of every hash lookup, so one kind cannot be substituted for
another.

## Storage

Migration `0017_mcp_credentials.sql` adds two STRICT tables:

- `mcp_credentials` — kind, operator label, status, client id, issuer, expiry, revocation and
  reminder state.
- `mcp_credential_secrets` — one row per hash: `hash` (lowercase SHA-256 hex), a short
  non-reversible `fingerprint`, purpose, creation instant, optional overlap/access-token deadline
  and revocation instant.

No column holds plaintext. The plaintext is returned exactly once by the create or rotate response,
and is never written to audit detail, a log line, an error, a URL or a Skill file. The client side
(see below) stores it in an OS keystore, a protected 0600 file, an environment variable or an
external secret-manager adapter — never ordinary configuration.

## OAuth 2.0 client credentials

`POST /api/v1/oauth/token` accepts `application/x-www-form-urlencoded` (RFC 6749) or JSON. The
client id/secret may also be supplied with HTTP Basic; conflicting duplicates are refused. The
secret is never read from the query string.

```text
grant_type=client_credentials
issuer=https://fleetops.example.test
client_id=fmcid_…
client_secret=fmcs_…
```

The `issuer` is bound to the credential at creation (`--mcp-issuer`, defaulting to
`--public-origin`, then `fleetops`). The token endpoint compares it exactly and returns
`invalid_client` for a credential presented under another issuer. Static tokens carry no issuer.

Success returns `{access_token, token_type: "Bearer", expires_in: 1800}` with `Cache-Control:
no-store`. The access token is 256 bits of CSPRNG output, stored only as a digest, and resolved
online on every request. Natural expiry blocks new requests; it does not cancel or fail an already
accepted Task (the Task Engine owns that state and does not consult the credential lifecycle).

Client-secret rotation keeps the previous **client secret** usable only for a bounded overlap
(default one hour, `--mcp-client-secret-overlap`). It revokes older client secrets immediately, so
repeated rotations do not accumulate an unbounded set of accepted client secrets. **Access tokens
already issued are not revoked by a client-secret rotation**: they keep their own 30-minute
lifetime, so an in-flight MCP request is not turned into a 401 by a routine secret rotation. Only
the explicit terminal credential revocation (or Agent/owner revocation) invalidates every derived
access token. The response reports the overlap end in `previous_secret_expires_at`.

There are two automatic paths:

- **Client-authenticated rotation** (`POST /api/v1/oauth/rotate`): the current secret proves
  possession, the new secret is returned once, and no human session is needed. `credclient`
  rotates itself at `RotationInterval`, persists the new value through `SecretStore`, invalidates
  its cached access token, and exchanges the new secret immediately. This is the default path for
  an automation client.
- **Timed server rotation**: `AutoRotateDue` runs on
  `--mcp-client-secret-rotation-check` (default hourly) for secrets older than
  `--mcp-client-secret-rotation-interval` (default 30 days). It requires a delivery sink; the
  binary's protected-file sink is enabled with `--mcp-client-secret-rotation-dir` (0700 directory,
  0600 files). A deployment with an external secret manager supplies its own `RotationSink`.

## Management routes

All management routes require a browser session and the `agents.manage` permission (list requires
`agents.read`) inside the caller's resource scope; the routes are not callable with a static token.
The service refuses an Agent principal even if a future grant made it look authorized.

| Route | Effect |
|---|---|
| `GET /api/v1/agents/{agentId}/credentials` | metadata only |
| `POST /api/v1/agents/{agentId}/credentials` | create; returns the secret once |
| `POST .../{credentialId}/rotate` | new secret; old static token stops immediately |
| `POST .../{credentialId}/revoke` | terminal and immediate; all secrets and access tokens stop |
| `POST /api/v1/oauth/rotate` | client-authenticated secret rotation; no browser session |

Expiry presets are 30/90/180/365 days; a custom future instant or a permanent credential is also
accepted. Exactly one form may be supplied. With no form the default is 90 days. A credential count
per Agent is bounded (`--mcp-max-credentials-per-agent`, default 20).

A background reminder pass (`--mcp-credential-reminder-interval`, default hourly; window default
seven days) appends one `mcp.credential.expiring` audit event and marks the credential so it is not
repeated. A deployment can inject a notification sink through the service configuration.

## Rate limits

The `credentials` CI job exercises the limiter package the binary mounts. The in-process token
buckets are:

| Bucket | Scope | Default medium preset |
|---|---|---|
| per principal read | Agent or non-privileged human | 240/min, burst 40 |
| per principal write | same | 60/min, burst 10 |
| instance read | every non-privileged caller together | 2400/min, burst 400 |
| instance write | same | 600/min, burst 100 |
| system read | every caller, including Owner/Admin | 4800/min, burst 800 |
| system write | same | 1200/min, burst 200 |

`low` and `high` presets scale the same shape; every field can be overridden by a flag. Read and
write budgets are independent. Owner and Admin skip the ordinary per-principal and instance buckets
but never the system-overload ceiling. A denial returns `rate_limited` with `Retry-After` (and the
transport's `McpRateLimitHint`); the MCP core refuses before any tool or resource work runs.

The bucket map is bounded (`--mcp-rate-max-buckets`, default 4096); the least-recently-used bucket
is evicted when the ceiling is reached. An evicted bucket starts full again. This is a deliberate
availability trade-off for a single-writer, in-process limiter; a shared limiter needs a durable
store and an ADR, which the baseline does not currently permit.

## Client side

`internal/credclient` provides:

- `ClientCredentials`, which exchanges the client id/secret, caches the access token until shortly
  before expiry (default five-minute skew, or one third of a shorter lifetime), refreshes
  automatically, and retries only retryable failures (429/5xx/transport) with bounded exponential
  backoff and `Retry-After`. When `RotateURL` and `RotationInterval` are configured it rotates its
  own secret before re-exchanging, persists it through `SecretStore`, and reloads it on startup. It
  requires HTTPS unless explicitly allowed for loopback, and sends secrets in the form body, never
  the URL.
- `StaticToken` for a deployment that chooses the static profile.
- `FileStore` (0700 directory, 0600 atomic files, symlink and permission checks), `EnvStore`
  (read-only injection) and `MemoryStore` (tests). An OS-keystore adapter is injected through the
  same `SecretStore` port; #39 owns client packaging and implements the protected-file default,
  the generation/merge/backup/rollback of the client's configuration file and the update
  management; see [MCP-CLIENT-CONFIG.md](MCP-CLIENT-CONFIG.md).

Client errors carry a status and a stable server code but never the client secret or a response
body. The token endpoint's error description is deliberately not echoed.

## Error codes

`invalid_client` (401) is returned for every client-credentials failure so an unknown client and a
wrong secret are indistinguishable. `invalid_grant` (400) covers a rejected grant and
`unsupported_grant_type` (400) covers a non-`client_credentials` request. Bearer failures on MCP
remain `401 unauthenticated` with `WWW-Authenticate: Bearer`.

## Verification

The `credentials` GitHub Actions job runs
`internal/controlplane/credentials`, `internal/controlplane/ratelimit`, `internal/credclient`,
`internal/credential`, the compatibility adapter and the bearer/listen branches of
`internal/controlplane/mcphttp` with the race detector, asserts every named acceptance test, and
uploads `dist/credentials/`. The tests prove hash-only storage, static and OAuth lifecycle,
issuer binding, dual-secret overlap in the client-authenticated and timed paths, access-token
survival across client-secret rotation, immediate revocation, owner-disable and
permission-reduction re-checks, no owner-increase widening, expiry reminders, read/write quota
isolation, burst and `Retry-After`, Owner/Admin system-overload behaviour, client refresh/rotation
with cache invalidation, compatibility-layer quota enforcement, no-secret logs/errors/audit, bearer
authentication through the real transport, and concurrent quota, revocation and listen-stream
limits. The Task Engine job adds a real task submit/claim/query/report case across credential
expiry.

## Remaining risks

- The limiter is process-local. A restart resets the buckets; a future multi-process Control Plane
  needs a shared limiter and an ADR.
- The expiry reminder writes an audit event by default. Wiring it to Gotify or email is an operator
  choice through the sink; the service does not invent a delivery channel.
- The OAuth client-credentials endpoint is not protected by a separate per-client attempt limiter.
  Its secret is 256 bits and the response is identical for unknown clients, so the endpoint is not a
  practical guessing surface; a dedicated failure backoff can be added without changing the
  contract.
- Credential revocation does not rewrite an already-created access-token row; the credential row is
  checked on every request, so the token stops immediately and the row is pruned later.
- Timed server rotation needs a delivery sink; enabling it with no client that reads that sink
  would leave the old secret usable only until the overlap ends. The client-authenticated path is
  the default for automation.
- **Task continuation after token expiry depends on #20, now merged into main.** The credential
  layer only refuses new authentication; it never cancels an accepted Task. The Task Engine's own `tasks` job now carries
  `TestAcceptedTaskSurvivesCredentialExpiry`: it submits and claims a real task with an actor
  resolved from a real static credential, advances past the credential expiry, then queries and
  reports the task through the real engine while a fresh authentication is refused.
