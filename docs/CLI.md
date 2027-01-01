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
| `fleetopsctl node metrics <nodeId>` | none yet — see [Contract gap](#contract-gap-node-metrics) | — |
| `fleetopsctl collection-policy get <nodeId>` | `GET /api/v1/nodes/{nodeId}/collection-policy` | `EffectiveCollectionPolicy` |
| `fleetopsctl login` | `GET /api/v1/profile` (verification only) | `Profile` |
| `fleetopsctl logout` | — local credential removal | — |
| `fleetopsctl status` | — reported local state | — |
| `fleetopsctl mcp config ...` | — local MCP client configuration (#39), see [MCP-CLIENT-CONFIG.md](MCP-CLIENT-CONFIG.md) | — |
| `fleetopsctl --data-dir <dir> skills ...` | — local Skill management (#38), calls the same `SkillService` as the Web routes | — |

`node collection-policy <nodeId>` and `nodes get <nodeId>` are accepted as synonyms.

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
| Credential | — (never a flag) | `FLEETOPS_TOKEN` | never stored here |

The config file lives at `$FLEETOPS_CONFIG`, else `$XDG_CONFIG_HOME/fleetops/config.json`, else
`~/.config/fleetops/config.json`.

A server URL must be `https`, or `http` on a loopback host. A URL that carries a credential, a query
or a fragment is rejected: a credential in a URL ends up in shell history and proxy logs.

## Credentials

The credential is stored in `credentials.json` next to the config file (`$FLEETOPS_CREDENTIALS`
overrides the path):

- the directory is created `0700` and the file `0600`;
- a file readable by group or others is **refused**, not silently used;
- writes are atomic, so an interrupted command cannot truncate a working credential;
- the token is opaque. The CLI never parses it, and it is never printed, logged or audited;
- the credential is **bound to the server that issued it**. Each stored credential records its
  server, normalized (`https://host/` and `https://host` are the same endpoint); a request to a
  different host, port or base path is sent **without** that credential, and the CLI says so on
  stderr and in `fleetopsctl status`. A token from one deployment can therefore never be handed to
  another, even if `--server` is pointed somewhere new mid-session. An environment credential
  (`FLEETOPS_TOKEN`) is exempt on purpose: it is supplied per invocation, so the caller has already
  chosen the server it applies to.

`fleetopsctl login` reads the token from `FLEETOPS_TOKEN` or stdin — **never from a flag**, because
an argument is visible to every user in `ps` and is written to shell history. `--token` exists only
so the mistake is answered with an explanation of the two supported channels, and no `--stdin` flag
exists at all: stdin is read when it is not a terminal. The token is verified with an authenticated
read before it is stored, so a broken credential fails at login instead of on the next command.

A command run without any credential sends no `Authorization` header and reports the server's `401`
as `unauthenticated` (exit `4`). That is deliberate: `health` and `ready` are public operations, and
they are exactly what an operator runs while a credential is unavailable.

```sh
printf '%s' "$TOKEN" | fleetopsctl login --server https://fleetops.example.com
fleetopsctl nodes list --output json
fleetopsctl logout
```

`login` stores the credential; it does not implement authentication. Issue #8 owns how a token is
obtained, and the client presents whatever that flow produces through a replaceable
`apiclient.Authorizer` interface, so changing the mechanism never touches the command tree.

ADR-0012 (#142) records that the human REST surface accepts only the browser session cookie:
Bearer and mixed Authorization headers are refused. The separate human CLI credential issuance,
MFA, storage, renewal, scope reduction and revocation flow remains unavailable until #8/#13
define it; the CLI's stored opaque credential is not a substitute for that contract.

## Contract gap: node metrics

Issue #13 lists `node metrics` among the first commands. **API v1 publishes no metric read
endpoint.** The only metrics path in Issue #3's contract is the Agent-side upload at
`/api/v1/agent/metrics/batches`; there is no node-scoped query.

Per `AGENTS.md`, a missing interface is a contract change, not something to invent in a client. The
command therefore exists and is wired end to end, but it reports the gap:

- it returns the contract's own `not_found` code and exit code `6`, which is exactly what a request
  to an unpublished endpoint returns;
- it performs **no HTTP request**, so it cannot silently look like "this node has no metrics";
- the message names the proposed operation and the Issues that own it.

**Proposed contract shape** (for #3 to accept or amend — the CLI makes no decision here):

```
GET /api/v1/nodes/{nodeId}/metrics?from=&to=&series=&limit=&cursor=
  200 -> { "items": [MetricBatchItem], "page_info": PageInfo }
```

`MetricBatchItem` already exists in `telemetry.yaml`, including `labels`, `window_start`,
`window_end`, `sample_count`, `min`/`max`/`avg`, `delta`/`rate_per_second` and
`state_value`/`transitions`, so the response needs no new schema — only the path, the filters and
the authorization rule. A rollup's identity is `(node, series_key, labels, window_end)`; the
proposed query should expose `labels` as an exact dimension filter rather than folding two
dimensions of one series into one result.

**Owners:** [#3](https://github.com/sagehou/FleetOps/issues/3) defines the operation;
[#32](https://github.com/sagehou/FleetOps/issues/32) owns the aggregation and downsampling semantics
the query would expose. When either lands the endpoint, `apiclient.MetricsReader` gets a request
implementation and `cmdNodeMetrics` starts returning rows; nothing else changes.

That seam returns generated DTOs and takes no path or method argument, so it can never become a
generic HTTP forwarder that bypasses the published contract.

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

What does **not** run yet, and why:

- **A read-only query against the real Control Plane is pending.** `cmd/fleetops-controlplane` has
  no HTTP listener yet; that arrives with Issue #4 (persistence) and Issue #8 (authentication). The
  CLI is therefore exercised against an in-process server that serves the contract's documented
  responses, not against the Control Plane process. When the listener lands, the acceptance item
  "Actions can connect to a temporary Control Plane and complete read-only queries" is satisfied by
  pointing `cli-integration` at the real binary; the assertions themselves do not change.

All required verification runs in GitHub Actions; a local `go build`/`go vet` is convenience only,
and tests and cross-builds are evidence that stays in CI.
