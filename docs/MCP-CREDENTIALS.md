# MCP Agent Credentials, Opaque Tokens and Rate Limits (Issue #37)

This page records the credential profile the MCP endpoint actually implements. The normative
sources remain Issue #1, [PROJECT-BASELINE.md](PROJECT-BASELINE.md),
[MCP-2026-07-28.md](MCP-2026-07-28.md), [AUTH.md](AUTH.md), [RBAC.md](RBAC.md) and the frozen
OpenAPI contract. Issue #37 owns the credential and quota surface; #34 owns the transport and
#35/#36 own the MCP capabilities that consume it.

## Identity model

A credential belongs to an Agent identity, never to a browser session or a shared service account.
Every bearer request resolves:

1. the credential by the SHA-256 digest of the presented value;
2. the owning Agent identity from the Control Plane store;
3. the Agent's current permission snapshot intersected with its owning user's current permissions;
4. the Agent's current resource scope, intersected with the owning user's expanded scope.

Step 3 and 4 are the #31 `AgentEffectivePermissions` / scope-ceiling logic. Nothing is cached
between requests. A revoked credential, a revoked Agent, a disabled owner, a removed custom role or
a narrowed grant therefore takes effect on the next request. A permission increase on the owner does
**not** widen an existing Agent snapshot; only an explicit grant operation does.

## Credential kinds

| Kind | Presented to the MCP endpoint | Lifetime | Rotation |
|---|---|---|---|
| `static_token` | the token itself, `fms_…` | 30/90/180/365 days, a custom instant, or permanent | operator rotation; the old value stops immediately |
| `oauth_client` | a 30-minute opaque access token, `fmo_…` | access token 30 minutes; the client record has its own expiry | client secret rotation with a bounded dual-secret overlap |

A client secret (`fmcs_…`) is **not** a bearer token. Only the access token returned by
`POST /api/v1/oauth/token` is accepted by the MCP endpoint. A static token is not accepted at the
token endpoint. The purpose is part of every hash lookup, so one kind cannot be substituted for
another.

## Storage

Migration `0012_mcp_credentials.sql` adds two STRICT tables:

- `mcp_credentials` — kind, operator label, status, client id, expiry, revocation and reminder
  state.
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
client_id=fmcid_…
client_secret=fmcs_…
```

Success returns `{access_token, token_type: "Bearer", expires_in: 1800}` with `Cache-Control:
no-store`. The access token is 256 bits of CSPRNG output, stored only as a digest, and resolved
online on every request. Natural expiry blocks new requests; it does not cancel or fail an already
accepted Task (the Task Engine owns that state and does not consult the credential lifecycle).

Client-secret rotation keeps the previous secret usable only for a bounded overlap (default one
hour, `--mcp-client-secret-overlap`). Rotation revokes every older secret immediately, so repeated
rotations do not accumulate an unbounded set of accepted secrets. The response reports the overlap
end in `previous_secret_expires_at`.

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
  backoff and `Retry-After`. It requires HTTPS unless explicitly allowed for loopback, and sends the
  secret in the form body, never the URL.
- `StaticToken` for a deployment that chooses the static profile.
- `FileStore` (0700 directory, 0600 atomic files, symlink and permission checks), `EnvStore`
  (read-only injection) and `MemoryStore` (tests). An OS-keystore adapter is injected through the
  same `SecretStore` port; #39 owns client packaging.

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
`internal/credential` and the bearer branch of `internal/controlplane/mcphttp` with the race
detector, asserts every named acceptance test, and uploads `dist/credentials/`. The tests prove
hash-only storage, static and OAuth lifecycle, dual-secret overlap, immediate revocation,
owner-disable and permission-reduction re-checks, no owner-increase widening, expiry reminders,
read/write quota isolation, burst and `Retry-After`, Owner/Admin system-overload behaviour, client
refresh/backoff, no-secret logs/errors/audit, and bearer authentication through the real transport.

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
