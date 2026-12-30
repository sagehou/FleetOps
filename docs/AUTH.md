# Human Authentication

Issue #8 owns this surface: the first-owner setup wizard, native login, mandatory MFA, server-side
sessions, optional OIDC providers and the account administration the Web console needs. The
canonical REST shapes are in `api/openapi/components/auth.yaml`; this page explains the decisions
and the operational limits behind them.

## Principles

- Native authentication is always available and is never disabled by OIDC.
- Every human account authenticates with a password and at least one confirmed second factor
  (TOTP or a one-time recovery code). There is no anonymous self-registration.
- Sessions, MFA challenges and OIDC transactions are server-side rows. Every request re-reads the
  session and the account, so revocation takes effect on the next request. No authorization result
  is cached between requests.
- Credentials, setup tokens, TOTP secrets, recovery codes, session tokens and OIDC client secrets
  are never logged, never returned after their one-time display and never written to audit detail.
  Login failures do not distinguish an unknown username, an unknown email or a wrong password.

## First-run setup

A database with no completed setup is `setup_required`. Unauthenticated Web access is routed to
the wizard; the REST status endpoint is `GET /api/v1/auth/setup/status`.

1. The process creates a 256-bit setup token and writes it to
   `<data-dir>/bootstrap/setup-token` with mode `0600` (directory `0700`). Only its SHA-256 digest is
   stored. The default data volume mapping is `./data:/data` with `--data-dir=/data`, so the file is
   `./data/bootstrap/setup-token` on the host. It can be read with a file manager, `scp`/SFTP or a
   mounted secret file; no CLI step is required.
2. `POST /api/v1/auth/setup/begin` checks the token in constant time, validates the owner username,
   display name, optional email and password, hashes the password with Argon2id and creates a
   short-lived setup challenge with a pending TOTP secret. **No user row exists at this point**, so
   an abandoned tab cannot leave a half-initialized instance.
3. The owner confirms a TOTP code with `POST /api/v1/auth/setup/complete`. In one transaction the
   service creates the user, the Owner role, the credential, the confirmed TOTP factor and recovery
   code digests; consumes the setup token; marks setup complete; and appends the audit event.
   Concurrent completions: exactly one commits, the other receives `409 setup_closed`.
4. Setup mode is permanent. Disabling or deleting the owner later never reopens it.

Losing the token while setup is still open is a local operation:
`fleetopsctl --data-dir <dir> setup-token --yes` rotates the token and rewrites the file. It is not
part of a normal installation and requires filesystem access to the data volume.

## Passwords and MFA

- Native login accepts exactly one of `username` or `email`. Email is trimmed and compared
  case-insensitively; if legacy data has more than one account with the same email the login is
  refused rather than choosing one. Unknown username, unknown email, ambiguous email and a wrong
  password return the same 401 shape and run the same password-hash work.
- Passwords are hashed with Argon2id (`m=65536`, `t=3`, `p=4`, 32-byte key, 16-byte salt) and stored
  as PHC strings. A successful login transparently rehashes a weaker stored hash.
- The policy requires at least 16 characters, refuses leading/trailing whitespace, the username
  itself and a small denylist. It does not impose composition rules.
- TOTP is RFC 6238 with a 30-second period, six digits, SHA-1 (the interoperable default) and a
  ±1-step window. A code step is recorded on the account, so replaying a code after a successful
  verification fails even while it is still inside the window. The step consumed by setup is
  recorded before the first login, so the setup code cannot be reused as a login code.
- Recovery codes are ten 50-bit values shown once as `XXXXX-XXXXX`. Only SHA-256 digests are stored;
  each code is consumed atomically with `UPDATE … WHERE used_at IS NULL`.
- An account created by an administrator, or reset by one, has no confirmed factor. Its first
  login returns `next_step: mfa_enroll` with a one-time TOTP secret; confirming it creates the
  factor, the recovery codes and the session in one transaction.
- The TOTP secret is shown in the response once. It is never stored anywhere except the factor row.

## Sessions

- The cookie is `fleetops_session`: `HttpOnly`, `Secure` (production), `SameSite=Lax`, `Path=/`.
  The token is 256 bits of randomness; only its SHA-256 digest is stored.
- Each session is bound to the instance id and to the browser-visible origin it was issued for. A
  session presented under another origin or against another instance is treated as unauthenticated.
  Production deployments behind a reverse proxy must set `--public-origin`; forwarded headers are
  not trusted for identity or binding.
- Idle and absolute lifetimes are configurable globally (`--session-idle`, `--session-absolute`) and
  can be narrowed per role. Defaults are 30 minutes idle / 12 hours absolute; an Owner session
  idles after 15 minutes and expires after 8 hours. The idle window slides on use; the absolute
  expiry never extends.
- Every cookie-authenticated mutation requires `X-CSRF-Token`, derived with HMAC from a
  server-side per-session secret. Cross-site requests are also rejected from the `Origin` /
  `Referer` / `Sec-Fetch-Site` checks; the two checks are independent.
- Successful local verification records the method (`totp` or `recovery_code`) and verification
  instant on the session in the same transaction. Initial enrollment records TOTP. A session
  created before migration 0040 or through trusted IdP MFA alone has no verified local method.
  New trusted IdP sessions omit `mfa_at` because callback time cannot establish when MFA occurred.
  Older timestamps without a verified method do not satisfy fresh MFA checks. Sign in again
  using a local TOTP or recovery code before managing providers or regenerating recovery codes.
- A password change verifies the current credential. Under the writer lock it checks that the
  credential is unchanged and that the original session is still active and belongs to this user,
  origin and instance. The credential update, revocation of all prior sessions and issuance of the
  replacement commit together. The new session inherits only the original row's MFA method and
  instant. This cannot refresh stale MFA or borrow another session's newer evidence.
- REST approval, rejection and renewal compare the requested step-up method with the
  verified local method on the authenticated session. A missing or mismatched method
  cannot authorize a decision. See [approval checks](APPROVALS.md).
- Deactivation revokes every session, every owned Agent identity and every resource scope in one
  transaction; re-enabling the account requires an administrator to reauthorize it. Administrator
  resets revoke every session immediately. There is no grace period.

## MCP Agent credentials

Human sessions and signed Agent requests are not the only MCP principals. Issue #37 adds
per-Agent static bearer tokens and OAuth client-credentials access tokens; both resolve the Agent
identity and its current RBAC ceiling on every request. See [MCP-CREDENTIALS.md](MCP-CREDENTIALS.md).

## Authorization

Baseline preset roles are `owner`, `admin`, `operator` and `viewer`. Issue #31 completed the full
RBAC model: the declared permission catalogue, custom roles, resource scopes and Agent permission
ceilings are in [RBAC.md](RBAC.md). The complete Owner/Admin/Operator/Viewer matrix is generated
from `internal/domain/rbac.go` and checked against that document by a Go test.

Additional rules enforced by the service, not the adapter:

- Only an Owner may grant `owner` or `admin`, change an Owner account, or reset an administrator.
- An account cannot change its own role or status.
- The last active Owner cannot be demoted or disabled.
- A disabled account grants no permission even if its role would allow it.
- Sensitive operations (MFA reset, recovery-code regeneration, unlinking an identity) require MFA
  evidence no older than five minutes.
- Account administration is checked against the administrator's resolved resource scope; an
  Owner/Admin management exemption does not bypass that scope.

## Optional OIDC

Open **Settings → OIDC providers → Manage providers** with `oidc.manage` and instance scope.
Add a disabled provider using the server-side absolute path of the client secret file.
Test discovery before enabling sign-in. A successful connection test does not verify a full
login. The issuer and slug are fixed after creation. Enable MFA trust only for an issuer
whose claims you have reviewed. Automatic viewer creation requires an explicit list of
`issuer|subject` entries, one per line. Saving or deleting requires recent MFA. Disable a
provider to stop new logins without removing bindings. Unlink identities before deleting it.

Providers are disabled by default and are managed at `/api/v1/oidc-providers` by Owner/Admin.
Native login is unaffected by a missing, disabled, misconfigured or unreachable provider.

- The only identity key is `(issuer, subject)`. The database has a unique `(issuer, subject)` index
  and no email column on the identity table. A matching email never links an account; an unknown
  identity is denied unless explicit allowlisted auto-provisioning is enabled.
- Authorization Code Flow only, with PKCE S256, a server-side transaction bound to the browser
  origin, a random `state`, a random `nonce` and the exact registered redirect URI. The ID Token's
  signature (JWKS), issuer, audience, expiry and nonce are verified; the algorithm allowlist is
  RS256/PS256/ES256.
- The client secret is read at use time from `client_secret_ref` (secret file path). The file must be
  a regular file that is not group- or world-writable. The secret is never stored in SQLite and
  never returned.
- Linking is explicit: the user starts the flow from an authenticated session and re-enters the
  account password immediately before the redirect. The transaction records the account and the
  callback inserts the binding. Unlinking requires fresh MFA.
- A trusted provider may assert MFA (`amr`/`acr`). Only when `trust_idp_mfa` is explicitly enabled
  does that satisfy the local second factor; otherwise the local TOTP/recovery-code challenge is
  still required. An external group or role claim never grants a FleetOps role.
- Auto-provisioning is opt-in, requires a non-empty `issuer|subject` allowlist, and creates the
  lowest role (`viewer`). The provisioned account has no usable local credential; an administrator
  reset is required for native login. It must complete local MFA enrollment on first sign-in.
  This also applies when the provider asserts trusted MFA. Once one enrollment succeeds,
  other pending first-login challenges cannot replace that factor or its recovery codes.
  Confirming or resetting a factor cancels the account's pending MFA challenges in the
  same transaction. Restart any other sign-in in progress.
- Saving any provider edit, including a display name change, invalidates that provider's pending
  login and linking requests in the same transaction. Start a new flow after an edit. Re-enabling
  a provider cannot revive pending requests. Existing sessions, accounts, links and audit history
  remain intact. Deletion is refused while identities are linked.
- The authentication service checks the provider again after discovery and checks the state
  deadline before token exchange and again when consuming the state. An exchange that reaches
  the deadline cannot create an account, link, local MFA challenge or session.

### Pending local verification after OIDC

After an OIDC callback, pending TOTP verification, recovery-code verification and first enrollment
are bound to the external identity. Saving the provider configuration or unlinking the identity
invalidates those challenges. Re-enabling or relinking requires a new login. Other providers and
native password login keep their own pending challenges. This rule does not revoke issued sessions.

On upgrade to schema 0041, restart any pending login or MFA enrollment, including native flows.
Older challenges cannot identify their source. Existing authenticators and recovery codes stay valid.


## Local recovery

`fleetopsctl --data-dir <dir> auth reset-password --user <username>` prompts twice for the new
credential with terminal echo disabled. The value is never accepted as a flag, environment variable,
file argument or log line. On success it revokes every session, deletes the TOTP factor and every
recovery code, and appends a `auth.password.reset` audit event with transport `cli`. Clearing
the factors is what makes recovery possible after a lost authenticator: the owner can enroll a new
factor on the next login. It does not create users and does not replace the Web setup wizard.

An administrator can reset an ordinary account in the Web console (fresh MFA required); an Owner
is recovered only with the local CLI, so an administrator cannot take over the highest role.

## Audit

Setup, login success and failure, MFA challenge/verification/failure, enrollment, recovery-code use,
logout, session revocation, password change/reset, account creation/update, provider
create/update/delete/test and OIDC login/link/unlink are appended to `audit_events`.

Detail maps contain stable identifiers, counts and reason codes only. They never contain a
credential, token, secret, recovery code or claim value. Issue #33 owns the final signed-checkpoint
format; until it lands, this issue appends an interim linked chain (`prev_hash` + SHA-256 of a
deterministic payload) inside the same transaction as the state change, so an event cannot exist
without its change.

## Contract extension

`api/openapi/components/auth.yaml` and the new paths are additive to the contract frozen by Issue
#3. No existing schema, enum value or state machine was modified. The only change to a frozen
artefact is seven `ErrorCode` values: `mfa_required`, `mfa_invalid`, `session_expired`,
`step_up_required`, `setup_required`, `setup_closed` and `oidc_failed`.

The bundle and generated Go/TypeScript artefacts are committed and are regenerated with the pinned
`@redocly/cli@2.91.0`; the baseline bundle reproduces byte-for-byte. Acceptance evidence is the
`contracts` and `go` jobs in GitHub Actions.

## Operational limits and remaining risks

- **Rate limiting is process-local.** The progressive backoff (five free failures, then doubling
  blocks capped at 15 minutes) is kept in memory per account and source address. A restart clears
  it. The Control Plane is a single instance, so this is an availability trade-off rather than a
  correctness gap; a shared limiter needs a durable store and is out of scope.
- **WebAuthn/Passkey is not implemented.** The issue accepts TOTP as the mandatory second factor.
  The `MfaMethod` enum and the step-up contract leave room for WebAuthn; adding it must not weaken
  the recovery-code path.
- **The audit chain is interim.** #33 replaces it with the signed checkpoints and external
  anchoring required by the baseline.
- **Auto-provisioned accounts cannot use native login until an administrator resets them.** This is
  deliberate: no plaintext credential is ever generated and shown to a third party.
- **OIDC discovery is a network call per flow.** A slow IdP adds latency to `begin` and `callback`;
  it never affects native login. TLS verification uses the system trust store; the test-only
  insecure-HTTP switch is wired only through the service configuration.
- **No SMTP dependency.** Password recovery is the local CLI or an administrator reset; email is
  optional contact data, never an identity.
- **Compose is not added here.** There is no container image or Compose file in the repository yet;
  the documented contract is `--data-dir=/data` on a host bind mount `./data:/data`, which puts the
  setup token at `./data/bootstrap/setup-token`. The deployment issue that adds the image should
  keep that mapping.
