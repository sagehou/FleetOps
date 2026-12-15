# MCP Client Configuration, Keystore and Update Management (Issue #39)

This page records what the MCP client configuration surface actually implements. The normative
sources remain Issue #1, [PROJECT-BASELINE.md](PROJECT-BASELINE.md),
[MCP-2026-07-28.md](MCP-2026-07-28.md), [MCP-CREDENTIALS.md](MCP-CREDENTIALS.md),
[CLI.md](CLI.md) and the frozen OpenAPI contract. Issue #39 owns the operator-side packaging of a
client; #34 owns the transport, #37 owns the credential and #35/#36 own the MCP capabilities a
client calls.

## What the surface is

An MCP client is a separate program with its own configuration file (Codex, Hermes, OpenHands,
Claude Desktop, Cursor, or any client that reads the plain `mcpServers` JSON shape). Configuring one
by hand is where credentials leak into ordinary files and where a paste replaces a server the
operator already had. This surface removes both failure modes:

- **One generator** renders the entry. Web, CLI and the server-side record service call the same
  `internal/mcpclient` package, so a template cannot differ between the two entry points.
- **The template never contains a credential.** It names a keystore entry and interpolates an
  environment placeholder. The value is provisioned separately, and the generator refuses a
  reference that looks like a secret (`fms_`, `fmcs_`, `fmo_`).
- **Merging preserves the operator's file.** Only the entry FleetOps owns is replaced; every other
  MCP server, comment and top-level key stays.
- **Every write is preceded by a backup**, and a rollback restores the newest one.
- **A user edit is authoritative.** An update compares the on-disk entry with the digest recorded at
  install time and refuses to overwrite a hand edit unless the operator passes `--force`.
- **Staleness is reported, not hidden.** A saved configuration records the contract revision and
  permission set it was generated for; a contract or scope change makes it visibly stale.

## Supported profiles

| Profile | Format | FleetOps entry | Default path (Linux) |
|---|---|---|---|
| `codex` | TOML | `[mcp_servers.<alias>]` | `~/.codex/config.toml` |
| `hermes` | JSON | `mcpServers.<alias>` | `~/.config/hermes/mcp.json` |
| `openhands` | TOML | `[mcp.<alias>]` | `~/.openhands/config.toml` |
| `claude_desktop` | JSON | `mcpServers.<alias>` | `~/.config/Claude/claude_desktop_config.json` |
| `cursor` | JSON | `mcpServers.<alias>` | `~/.cursor/mcp.json` |
| `generic` | JSON | `mcpServers.<alias>` | `~/.config/fleetops/mcp.json` |

macOS and Windows defaults are declared per profile and resolved from the operator's home
directory. `--config-path` overrides the default, which is how a project-level
`.cursor/mcp.json` or a non-standard OpenHands profile is managed independently.

The **alias** is the entry key. It is restricted to lowercase letters, digits and hyphens so it is a
safe TOML table segment and keystore name, and it is what makes multiple FleetOps instances
independent: `prod`, `staging` and `local` can coexist in one client file, with separate keystore
entries.

## Generated entry

A static-token Codex entry, for example:

```toml
# Managed by FleetOps. Only this table is rewritten; other MCP servers are preserved.
[mcp_servers.prod]
url = "https://fleetops.example.test/mcp"
transport = "streamable_http"

[mcp_servers.prod.fleetops]
alias = "prod"
auth = "static_token"
contract_version = "2026-07-28"
credential_ref = "automation"
secret_ref = "keystore://fleetops/prod/static_token"
scopes = ["mcp.read", "nodes.read"]

[mcp_servers.prod.headers]
Authorization = "Bearer ${FLEETOPS_MCP_TOKEN}"
```

An OAuth client entry uses `[mcp_servers.prod.auth]` with `token_url`, `issuer`, `client_id` and
`client_secret = "${FLEETOPS_MCP_CLIENT_SECRET}"`. The `fleetops` metadata block is the
non-secret record the freshness check reads back: alias, credential kind, contract revision,
public credential reference, keystore reference and permission set.

`scopes` are the permission names the client needs (`mcp.read`, `nodes.read`, `tasks.read`, ...).
They are sorted and de-duplicated so two generations of the same request are byte-identical; that is
what makes the digest comparison meaningful.

## Keystore

The client credential is stored behind the `credclient.SecretStore` port (#37):

| Backend | Use | Persistence |
|---|---|---|
| `file` | headless Linux/macOS, default | 0700 directory, 0600 atomic files, symlink and permission checks |
| `env` | injected value in CI or a container | read-only; a rotation must be performed by whoever owns the environment |
| `external` | an OS keystore (Keychain, Credential Manager, Secret Service) or a secret-manager adapter injected by the caller | adapter-defined |
| `memory` | tests only | lost on exit |

The OS keystore is the documented first choice, but it is an adapter: this repository ships the
protected-file backend and the read-only environment backend, and an operator (or a packaging layer)
injects the platform adapter. What the repository guarantees either way is the **fail-closed rule**:
the credential is saved *before* the configuration file is written, so a locked or unavailable
keystore aborts the operation with no file written and no plaintext fallback. There is no code path
that writes a secret into a client configuration, the local state file, an audit event or a log.

Rotation follows #37's semantics and does not touch the configuration: the keystore entry name is
derived from the alias and stays stable, so `fleetopsctl mcp config rotate` replaces the value in
place. Revocation removes the entry from the client file and deletes the stored value.

## Local state

`fleetopsctl` records installations in `mcp-clients.json` under the FleetOps configuration
directory (0600 file in a 0700 directory; a group/world-readable file is refused rather than
trusted). One record holds the alias, profile, path, endpoint, authentication kind, public
credential reference, contract revision, permission set, keystore backend/name, install and update
instants, and the digest of the entry it wrote. It never holds a secret.

## Web Console and REST

The Web Console page **MCP clients** lists the account's saved configurations, edits alias, client,
endpoint, credential kind, public reference and permissions, shows the generated template with a
copy action, and marks a stale configuration.

The REST routes are provisional: the frozen contract publishes no MCP client configuration surface
yet (#3 owns it), so they are mounted by `internal/controlplane/httpapi` following the #18/#22/#23
precedent. They require a browser session and `mcp.read`.

| Route | Effect |
|---|---|
| `GET /api/v1/mcp/client-profiles` | the supported catalogue |
| `GET /api/v1/mcp/client-configs` | the caller's saved configurations |
| `GET /api/v1/users/{userId}/mcp/client-configs/{alias}` | one configuration; `me` means the caller |
| `PUT /api/v1/users/{userId}/mcp/client-configs/{alias}` | create or replace; returns the rendered entry |
| `DELETE /api/v1/users/{userId}/mcp/client-configs/{alias}` | remove |

A record belongs to one account. Any other user id — including one an Owner supplies — is refused
with `403 permission_denied` and a durable `authz.denied` audit event (`cross_user_config`,
`permission_not_granted`, `agent_principal_refused`). The endpoint is not a way to read another
operator's aliases, and the response does not distinguish "another account's alias" from "not
allowed".

The server stores metadata only. It renders the template on read from the stored record and the
current deployment contract (endpoint, issuer, MCP revision, required permissions), which is why a
contract change can mark an existing configuration stale instead of silently leaving an old entry
on disk.

## Freshness and updates

`mcpclient.Compare` returns `current`, `stale_version`, `stale_scopes`, `stale_endpoint` or
`unknown` (a rolled-back installation has no verified revision). Missing and extra permissions are
both reported; a narrowing is never applied implicitly, because reducing a client's access is the
operator's decision. The update action re-renders the entry against the current contract after
taking a backup, and refuses to proceed over a hand edit without `--force`.

## CLI

```text
fleetopsctl mcp config generate --profile codex --alias prod \
  --endpoint https://fleetops.example.com/mcp --contract-version 2026-07-28 --scope mcp.read
fleetopsctl mcp config install ... [--secret-stdin | --secret-file PATH]
fleetopsctl mcp config list
fleetopsctl mcp config show <alias>
fleetopsctl mcp config status --endpoint URL --contract-version REVISION
fleetopsctl mcp config update <alias> --endpoint URL --contract-version REVISION [--force]
fleetopsctl mcp config rollback <alias>
fleetopsctl mcp config rotate <alias> --secret-stdin
fleetopsctl mcp config remove <alias>
```

The credential is never accepted on the command line: `argv` is visible to other local processes
and lands in shell history. `--secret-stdin` reads it from a pipe and `--secret-file` requires a
0600 regular file. `--output json` emits a stable document for automation.

## Verification

The `mcpclient` GitHub Actions job runs `make mcpclient-verify`: the client-side generator, merger,
keystore, state and freshness tests, the server-side record service and provisional adapter tests,
and the CLI tests, all with the race detector, plus a re-run of the idempotence, fail-closed and
authorization cases. The Web page and its i18n keys are covered by the `web` and `i18n` jobs. Every
named acceptance test is asserted individually, so a removed or skipped case fails the gate.

## Remaining limits

- The OS keystore adapters are injected, not implemented here. A deployment that wants Keychain,
  Credential Manager or Secret Service supplies the adapter; the protected-file backend is the
  shipped headless fallback.
- The REST routes are provisional until #3 publishes the surface. They are additive and thin; the
  service is the complete implementation.
- The server records metadata, not installed state. Which machine has which file installed is local
  state on that machine; a fleet-wide installation inventory is a separate feature.
- Merging is line-oriented for TOML. It removes exactly the owned table and its sub-tables and
  preserves everything else verbatim, but it does not reformat or validate the rest of the file; a
  file this build cannot parse is refused rather than rewritten.
- Automatic (opt-in, unattended) updates are not implemented. The surface reports staleness and
  performs an explicit update; scheduling one is an operator decision with its own approval path.
- Skill update and rollback (the `Skill` part of the Issue's scope) is not part of this change:
  it depends on #38's skill installation layout and would otherwise invent a second package format.