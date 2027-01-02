# fleetopsctl

`fleetopsctl` is the FleetOps command-line client. It is an adapter over the Control Plane REST
API v1: it authenticates with a credential, calls the published operations and renders the result.
It never bypasses server-side authorization or audit, and it never decides a business rule.

Owner: Issue [#13](https://github.com/sagehou/FleetOps/issues/13).

## Commands

| Command | Operation | Contract |
|---|---|---|
| `fleetopsctl health [live\|ready]` | `GET /api/v1/health/{live,ready}` | `HealthReport` |
| `fleetopsctl nodes list` | `GET /api/v1/nodes` | `NodeList` |
| `fleetopsctl node get <nodeId>` | `GET /api/v1/nodes/{nodeId}` | `Node` |
| `fleetopsctl node metrics <nodeId>` | `GET /api/v1/nodes/{nodeId}/metrics` | `NodeMetricList` (one page; `page_info` preserved) |
| `fleetopsctl collection-policy get <nodeId>` | `GET /api/v1/nodes/{nodeId}/collection-policy` | `EffectiveCollectionPolicy` |
| `fleetopsctl tasks reconciliations <taskId>` | `GET /api/v1/tasks/{taskId}/reconciliations` | `ReconciliationList` |
| `fleetopsctl tasks reconcile --outcome O --evidence ID --note TEXT --step-up-method M --idempotency-key K <taskId>` | `POST /api/v1/tasks/{taskId}/reconciliations` | `Task` |
| `fleetopsctl login` | `GET /api/v1/auth/session` (session verification) | `AuthSession` |
| `fleetopsctl logout` | — local credential removal | — |
| `fleetopsctl status` | — reported local state | — |
| `fleetopsctl mcp config ...` | — local MCP client configuration (#39), see [MCP-CLIENT-CONFIG.md](MCP-CLIENT-CONFIG.md) | — |
| `fleetopsctl --data-dir <dir> skills ...` | — local Skill management (#38), calls the same `SkillService` as the Web routes | — |

`node collection-policy <nodeId>`, `nodes get <nodeId>` and `tasks history <taskId>` are accepted as synonyms.

Every command accepts the global flags `--server`, `--output`, `--language`, `--timeout`, `--help`
and `--version`, before or after the command name.

### Local maintenance commands

`fleetopsctl --data-dir <dir> maintenance <command>` operates on the local database rather than the
REST API, so it works when the Control Plane is down. Put `--data-dir` before the `maintenance`
command; the local dispatch resolves it before the command tree is parsed. It prints one indented JSON document and does
not localize it; scripts can read stable field names.

| Command | Purpose |
|---|---|
| `maintenance status` | database/WAL sizes, schema and health, last retention run, last backup and retained restore points |
| `maintenance checkpoint [--mode passive\|full\|restart\|truncate]` | run one WAL checkpoint |
| `maintenance integrity-check` | `PRAGMA integrity_check` and `foreign_key_check` |
| `maintenance vacuum` | rewrite the file to reclaim free pages |
| `maintenance backup [--retain N] [--skip-restore-verify]` | produce and verify one snapshot now |
| `maintenance verify-restore --backup <path>` | restore a snapshot into the isolated workspace and report the ledger and row counts |

`fleetopsctl --data-dir <dir> skills <command>` is the local Skill entry point. It opens the
Control Plane database and calls the same `SkillService` the Web HTTP routes use, so source
verification, `skills.manage`, instance scope, atomic install and the hash-chained audit are the
same code. It runs as the service user and records `"fleetopsctl-local"` as the actor; unlike the
maintenance commands below, every successful or refused Skill mutation appends an audit event.
Commands are `list`, `get`, `install`, `update`, `uninstall`, `check-update`, `download` and
`clients`. `install`/`update` accept either `--bundle-file` or `--repository`, `--ref`, `--path`
and `--sha256`; adding `--client codex|hermes|openhands|custom` renders and atomically writes the
local client package, while `clients` only detects directories and never installs.

`fleetopsctl mcp config <generate|install|list|show|status|update|rollback|rotate|remove>` manages the
MCP client configuration files on the operator's machine. It calls no REST operation: it renders the
same template the Web Console shows, merges only the FleetOps entry into the client file, stores the
credential in a 0700/0600 keystore and records the installation in a 0600 state file. The credential
is never accepted on the command line; use `--secret-stdin` or a 0600 `--secret-file`. See
[MCP-CLIENT-CONFIG.md](MCP-CLIENT-CONFIG.md) for the profiles, merge/backup/rollback rules and the
freshness comparison.

These commands must run as the same non-root service user that owns the data directory; the
filesystem permission is their authorization. They are local recovery commands, not an RBAC API:
they do not call the server, do not use an API credential and do not append to the hash-chained
audit log. Use OS-level operator access control for who ran them; use server-side audited paths for
anything that must be attributable in FleetOps audit. `vacuum` holds the writer and needs free disk
space for a second copy, so it is an operator action, never a scheduled one. See
[MAINTENANCE.md](MAINTENANCE.md) for the full authorization/audit semantics and the retention and
backup policy the server runs.

## Output

### JSON

`--output json` prints the contract DTO from `internal/api/generated` unchanged. It is:

- **byte-stable**: the same response produces the same bytes, with no indentation and no HTML
  escaping;
- **language-neutral**: `--language` and `LANG`/`LC_ALL` cannot change a single byte of a
  contract payload. The one documented exception is `fleetopsctl status`, a local diagnostics
  document that reports the resolved `language` on purpose;
- **additive-only**: field names come from Issue #3's contract, so a new optional field appears
  without breaking a consumer.

Errors are a JSON document too, on stdout, with the same exit code the human form returns:

```json
{
  "error": {
    "type": "/problems/permission_denied",
    "title": "Forbidden",
    "status": 403,
    "code": "permission_denied",
    "request_id": "req-abc123",
    "retryable": false,
    "recovery": "request_permission",
    "transport": false
  },
  "exit_code": 5
}
```

A failure that never reached the API — a rejected command line or a local configuration problem,
including a misspelled command — uses the same document with `code: internal_error` and the human
explanation in `detail`: the contract has no code for a local mistake, and the alternative would be
to invent vocabulary the API does not publish. `exit_code` is authoritative in every case (`2` for
usage, `3` for configuration), so a script can branch on it without parsing prose.

`error` mirrors the contract's RFC 9457 `Problem`; `transport` distinguishes "the server said no"
from "the server was never reached"; `exit_code` repeats the process exit code for a caller that
only reads stdout.

### Human

Human output is localized and is for reading. It is written to stdout for results and to stderr for
errors. Machine values — node status, error code, metric category, IDs, timestamps — are printed
verbatim next to the localized label so a reader can still copy them into a ticket.

Scripts must use `--output json`.

## Language

Resolution order, per Issue #1 §9 and Issue #57:

1. `--language` on the command line;
2. `FLEETOPS_LANGUAGE`;
3. `LC_ALL`, then `LANG` from the environment;
4. `en-US`.

An explicit `--language` value this build cannot render is a configuration error, never a silent
fallback: printing English to somebody who asked for Chinese would hide a missing catalog entry. An
unsupported *environment* value is ignored instead, because a machine with an unsupported system
locale must still work.

Matching is **exact on the canonical tag**, after normalization:

- POSIX forms are normalized: `zh_CN.UTF-8` and `en_US.UTF-8` become `zh-CN` and `en-US` (codeset
  and modifier dropped, `_` becomes `-`, the region upper-cased), and `C`/`POSIX` mean "no
  preference";
- case does not matter: `zh-cn` and `zh-CN` are the same tag;
- a bare language or another region is **not** expanded or approximated. `zh` does not select
  `zh-CN`, and `zh-TW` does not fall back to it: as `--language` they are rejected (exit `3`), and
  in the environment they are ignored, ending at `en-US`. Adding fuzzy matching is a change to
  Issue #57's resolver, not something this CLI layers on top.

Supported locales for this release are `zh-CN` and `en-US`; `en-US` is the fallback. The locale
affects human output only. JSON keys, enum values, error codes, IDs and exit codes never change.

## Exit codes

| Code | Name | Meaning |
|---:|---|---|
| 0 | ok | success; for `health`, the reported state is `ok` or `degraded` |
| 1 | internal_failure | unexpected local failure or an unmapped contract code |
| 2 | usage | rejected command line: unknown command, bad flag or value |
| 3 | config | rejected local configuration: no server, unreadable file, unsafe credential permissions, unsupported language |
| 4 | unauthenticated | no usable credential, or the server rejected it |
| 5 | permission_denied | authenticated but not allowed |
| 6 | not_found | the object does not exist or is not visible |
| 7 | rate_limited | quota or overload; retry later |
| 8 | version_unsupported | the server does not speak API v1 |
| 9 | request_rejected | validation, conflict, state-transition, approval or plan rule rejected the request |
| 10 | unavailable | no usable response was received |

`health` follows the *reported* state, not the HTTP status: a readiness probe that answers 503 with
`state: unavailable` exits `10`, and `degraded` still serves traffic so it exits `0`.

The mapping is total over the contract's `ErrorCode` enum and is asserted by a test, so a new code
can never be read as success.

## Configuration

Precedence: command-line flag > environment variable > config file > built-in default.

| Setting | Flag | Environment | Config file |
|---|---|---|---|
| Server | `--server` | `FLEETOPS_SERVER` | `server` |
| Output | `--output` | `FLEETOPS_OUTPUT` | `output` |
| Language | `--language` | `FLEETOPS_LANGUAGE` | `language` |
| Timeout | `--timeout` | — | `timeout_seconds` |
| Credential | — (never a flag) | `FLEETOPS_SESSION` | never printed; stored only in the 0600 credential file |

The config file lives at `$FLEETOPS_CONFIG`, else `$XDG_CONFIG_HOME/fleetops/config.json`, else
`~/.config/fleetops/config.json`.

A server URL must be `https`, or `http` on a loopback host. A URL that carries a credential, a query
or a fragment is rejected: a credential in a URL ends up in shell history and proxy logs.

## Credentials

ADR-0012 (#142) confines human REST to the browser session cookie. Issue #317 defines the CLI
credential as that same existing browser session cookie, imported by `fleetopsctl login`; no new
server credential type or endpoint is introduced, and Agent/MCP Bearer credentials are never
used or accepted for human REST.

The credential is stored in `credentials.json` next to the config file (`$FLEETOPS_CREDENTIALS`
overrides the path):

- the directory is created `0700` and the file `0600`;
- a file readable by group or others is **refused**, not silently used;
- writes are atomic, so an interrupted command cannot truncate a working credential;
- the credential contains the opaque `fleetops_session` cookie value and the session-bound CSRF
  token returned by `GET /api/v1/auth/session`; neither is parsed, printed, logged or audited;
- the credential is **bound to the server that issued it**. Each stored credential records its
  server, normalized (`https://host/` and `https://host` are the same endpoint); a request to a
  different host, port or base path is sent **without** that credential, and the CLI says so on
  stderr and in `fleetopsctl status`. A session from one deployment can never be handed to
  another, even if `--server` is pointed somewhere new mid-session. An environment credential
  (`FLEETOPS_SESSION`) is exempt on purpose: it is supplied per invocation, so the caller has
  already chosen the server it applies to.

The session cookie is issued by the existing browser native login/MFA (or OIDC) flow. Obtain it
from the browser session and pass it to `login` without putting it in argv:

- `fleetopsctl login` reads the cookie from `FLEETOPS_SESSION` or stdin — **never from a flag**,
  because an argument is visible to every user in `ps` and is written to shell history;
- `login` verifies it with `GET /api/v1/auth/session` before storing, captures the returned CSRF
  token, and never stores an unverified value;
- subsequent requests send `Cookie: fleetops_session=<value>` and, when stored, the
  `X-CSRF-Token` header; `Authorization: Bearer` is never sent by the human CLI;
- every request is re-authorized against the server-side session, so expiry, idle timeout, scope
  reduction, role change and session revocation take effect on the next command; `logout` removes
  the local credential file (revoke the browser session separately when needed).

```sh
printf '%s' "$SESSION_COOKIE" | fleetopsctl login --server https://fleetops.example.com
fleetopsctl nodes list --output json
fleetopsctl logout
```

Mutating commands such as `tasks reconcile` require the stored browser session created by
`fleetopsctl login`, including its CSRF token; `FLEETOPS_SESSION` is read-only and is refused
locally before any request is sent. The manual reconciliation command sends the caller's
`--idempotency-key` unchanged (8–128 characters from `[A-Za-z0-9_.:-]`) and never invents or retries a key.

A command run without any credential sends no cookie and reports the server's `401` as
`unauthenticated` (exit `4`). That is deliberate: `health` and `ready` are public operations, and
they are exactly what an operator runs while a credential is unavailable.

## Node metrics

`fleetopsctl node metrics <nodeId>` reads one page from `GET /api/v1/nodes/{nodeId}/metrics`.
It requires a human session with `nodes.metrics.read` and current node scope; Agent and MCP
credentials are not accepted.

The query supports `--from` and `--to` (UTC RFC 3339 bounds on `window_end`, maximum span 24
hours; omitted endpoints use the server's latest-hour default), `--series` (exact series key),
`--labels` (one JSON object mapping label names to string values; `{}` matches only unlabelled
rows), `--limit` (1–200, default 50), `--order` (`asc`/`desc`, default `desc`) and `--cursor` (the
opaque `next_cursor` from the previous page). The server binds the cursor to the caller, node,
filters, order and first resolved interval; an invalid or expired cursor returns
`422 validation_failed` with recovery `refresh_cursor`.

The command sends exactly one request and prints one page. JSON output is the generated
`NodeMetricList` document with `items` and `page_info` (including `next_cursor`); human output
prints the same rollup rows and a `page_info` line. It never follows cursors automatically and
never drops continuation metadata.

## Internationalization

The CLI consumes Issue #57's package `internal/i18n` for everything the repository shares:

- **Locale resolution** is `i18n.ResolveLocale(explicit, getenv, catalog)`: the explicit
  `--language` or `FLEETOPS_LANGUAGE` or config-file value, then `LC_ALL`, then `LANG`, then
  `en-US`. The CLI supplies the environment as a lookup function and passes
  `domain.StaticLocaleCatalog`, so the supported set comes from the domain contract rather than from
  a second list. An explicit but unsupported value is a configuration error (exit `3`), never a
  silent fallback; an unusable environment value is ignored.
- **Machine output** is `i18n.WriteJSON`, which takes no locale. That signature is the guarantee
  that a field name cannot be translated by accident.

**The CLI's own message table is still local.** `internal/cli/messages` holds the ~78 strings the
CLI prints (help, labels, status words, error sentences) because #57's catalog currently carries
only the version report. It is a temporary home, not a second localization mechanism:

- locale negotiation and JSON writing are not implemented there at all;
- the identifiers are `i18n.MessageID` values with the same dotted, stable naming #57 uses
  (`cli.login.tokenRejected`), so absorbing them is a move rather than a rename;
- every call site renders through `Catalog.T`/`Tf`, so the replacement is a constructor change in
  `command.resolveSession` and `command.messagesFor`, not a caller change;
- `messages.For` validates the whole table at construction: every message exists in every supported
  locale with an identical `{placeholder}` set, and the test suite also asserts the catalog's locale
  set equals `domain.SupportedLocales`.

TODO(#57): delete `internal/cli/messages` once `internal/i18n.Catalog` carries CLI messages. Files
touched then: `internal/cli/messages/*.go`, `internal/cli/command/{command,help,auth,errors}.go`,
`internal/cli/render/human.go`. No API client, credential or exit-code file changes.

At that point the call sites should take an interface (the two-method catalog `T`/`Tf` they already
use) instead of the concrete `*messages.Catalog`, so a test or an alternate catalog can be supplied
without another pass over every command. Keeping the concrete struct is deliberate for now: the
migration is done, the deletion list is small, and adding the interface before the replacement
exists would be a second refactor for no present benefit.

## Testing

What runs today:

- Unit and mock-server tests: `internal/cli/**` — contract parsing, problem mapping, exit codes,
  credential permissions, credential-to-server binding, log redaction, locale and placeholder
  parity, byte-stable JSON, zh-CN/en-US rendering, and read-only queries driven through the CLI's
  public entry point against an in-process HTTP server.
- `cli-integration` in `.github/workflows/ci.yml` builds the real binaries and asserts the transport
  exit code, locale-aware help, locale-identical JSON and the version documents.
- Cross-build: `fleetopsctl` is built for `linux/amd64` and `linux/arm64` and executed under QEMU.
- MCP client configuration: `internal/cli/command/mcp_test.go` covers template generation, install
  with a piped credential, the argv refusal, stale-status reporting, update refusal over a hand
  edit, rollback and removal; the `mcpclient` job in `.github/workflows/ci.yml` runs them together
  with the generator and server-side tests.
- Real Control Plane: Issue #317 imports an existing browser session cookie through
  `fleetopsctl login`; the integration case `e2e/node-metrics-query` drives the real
  `fleetopsctl` binary against the temporary Control Plane through session login, paginated JSON,
  human `page_info` output and `refresh_cursor` errors.

All required verification runs in GitHub Actions; a local `go build`/`go vet` is convenience only,
and tests and cross-builds are evidence that stays in CI.
