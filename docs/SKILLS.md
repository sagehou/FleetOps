# Skills

Owner: Issue #38. Consumers: the Web client, CLI, MCP clients and every module that exposes Skill
guidance.

A Skill is **declarative usage guidance** shared by every Agent of one FleetOps instance. It is not
an execution surface. A Skill can describe a procedure, declare a closed parameter schema and ask
for a filtered Resource context, but it cannot carry a command, script, hook or executable payload.
Changes still go through the fixed operation catalogue (#21) and the restricted helper (#52).

MCP remains fully usable when no Skill service is wired and when no Skill is installed. The Skill
tools are additive and are hidden when the deployment does not provide the service.

## Declaration format

A declaration is a single JSON document (`fleetops.skill/v1`) fetched from a configured GitHub
source or uploaded by Web/CLI after a download. The decoder is closed: unknown fields are refused,
so a `script`, `command`, `exec`, `shell`, `hooks`, `postinstall` or similar field is rejected with a
stable `skill embeds an executable script or command` reason rather than being ignored.

```json
{
  "schema": "fleetops.skill/v1",
  "name": "node-triage",
  "version": "1.0.0",
  "description": "Read-only triage guidance for one node.",
  "entry": "SKILL.md",
  "template_kind": "instance",
  "required_permissions": ["nodes.read", "resources.read"],
  "required_capabilities": ["inventory"],
  "parameters": [
    {
      "name": "node_id",
      "type": "string",
      "required": true,
      "description": "Node to triage.",
      "max_length": 64
    }
  ],
  "context": {
    "resource_kinds": ["systemd_unit", "container"],
    "node_scoped": true
  },
  "files": {
    "SKILL.md": "# Node triage\n\nReview the resources exposed for node {{node_id}} before planning a change."
  }
}
```

The accepted fields are:

| Field | Rule |
|---|---|
| `schema` | exactly `fleetops.skill/v1` |
| `name` | lowercase slug, 2-63 characters, stable identity |
| `version` | three numeric components, for example `1.2.0` |
| `entry` | relative `.md`/`.txt` file present in `files` |
| `template_kind` | `official`, `shared` or `instance` (empty means `instance`) |
| `required_permissions` | known permission names, unique, at most 16 |
| `required_capabilities` | known Agent capability kinds, unique, at most 8 |
| `parameters` | closed schema; names are lowercase identifiers |
| `context` | up to 8 declared Resource kinds and an optional `node_scoped` flag |
| `files` | 1-32 Markdown/text files, 64 KiB each and 256 KiB total |

Parameter types are `string`, `integer`, `boolean` and `enum`. A `string` may set `max_length`; an
`enum` must list 1-64 values. A parameter is substituted only through a declared `{{name}}`
placeholder. An undeclared placeholder, an unknown parameter name, a missing required value, a bad
type, an out-of-range enum value or a value that looks like a credential is refused.

`node_scoped` requires a string `node_id` parameter. Dynamic context is resolved for that node under
the caller's current scope.

## Validation and refusal

The following are refused before storage or installation:

- an executable file extension (`.sh`, `.py`, `.js`, `.ps1`, `.exe`, `.so`, and similar), a shebang,
  a fenced shell/Python/JavaScript block or `<script>` content in any declarative file;
- an absolute path, a traversal segment, a backslash, a NUL byte or an oversized/binary file;
- credential material in a declaration, file or parameter value, including a private-key block,
  bearer token, cloud/API token shape or an assignment to a credential field;
- a permission the installer does not hold, or a capability outside an Agent's effective grant;
- a source that is not configured, a fetched digest that does not match the expected SHA-256, or a
  network failure that prevents verification.

## GitHub distribution

The Control Plane is configured with a fixed raw-content base URL
(`https://raw.githubusercontent.com` by default), a trusted `owner/repository@ref` allowlist and an
injected HTTP client. The request selects one trusted source and a relative declaration path; it
never supplies a URL. The resolver builds exactly:

```
<base-url>/<owner>/<repository>/<ref>/<relative-path>
```

The `ref` must be a full 40-character commit SHA or a `refs/tags/...` tag. Owner, repository, ref
and path segments are validated before the URL is built; redirects to another origin are refused.

The Control Plane configures the source with `--skills-github-base-url`, `--skills-install-root`
and a comma-separated `--skills-github-sources owner/repository@ref,...` allowlist. An empty
allowlist keeps bundle installation available but refuses every GitHub install as untrusted.
The fetched body is bounded and its SHA-256 is compared with the expected digest using the install
or update request. A GitHub install requires an expected SHA-256.

Failure classes are distinct and are refused, not partially applied:

| Failure | Stable result |
|---|---|
| Repository/ref not in the configured allowlist | `permission_denied` with reason `source_untrusted`; no network call |
| Transport error, timeout, non-200 or redirect to another origin | `dependency_unavailable` with reason `source_unavailable` |
| Fetched content does not match the expected SHA-256 | `precondition_failed` with reason `hash_mismatch` |
| Unknown/forbidden declaration field, malformed JSON, embedded script or secret | `validation_failed` with a specific reason |

Browser requests use a session. Install, revision changes and removal also require
`X-CSRF-Token`. A read-only update check does not install a revision. The list returns
`items`, the effective `limit` (default 50, capped at 100), `has_more` and, when more entries
exist, `next_cursor`. Keep the scope and project key fixed when passing that value as `cursor`.
Verify the SHA-256 of the raw download bytes against `X-FleetOps-Content-SHA256` before use.

Web and CLI use the same verified path. The Control Plane mounts `GET/POST /api/v1/skills`,
`GET/PATCH/DELETE /api/v1/skills/{name}`, `POST /api/v1/skills/{name}/check-update`,
`GET /api/v1/skills/{name}/download` and `GET /api/v1/skills/{name}/client-package`. The local
`fleetopsctl skills install|update|uninstall|check-update|download|list|clients` command opens the
same store and calls the same `SkillService`, so `skills.manage`, scope checks, source verification
and audit are not reimplemented in either adapter. A download produces a canonical bundle; the
client submits that bundle through the same validation, permission and atomic-install code. A
bundle install may carry an expected bundle SHA-256; the declaration's recorded provenance digest
is preserved for a GitHub-origin download so update comparison still works.

## Version lock, pin and update check

Every installation records an immutable revision (version, declaration, source repository/ref/path
and SHA-256) and an installation row for its scope/target. The row is the independent version lock.
`check-update` fetches the configured GitHub source and reports the current and available version
and digest without changing anything. `update` installs a new revision only when the caller
explicitly proceeds; a pinned installation refuses the update until the caller unpins it. Installing
a different declaration under an already-installed version/target is a conflict; reinstalling the
same version and digest is idempotent.

A project installation keeps its own lock. Updating a global installation does not rewrite a
project installation's version, and the immutable revision rows retain prior versions for
provenance.

## Scopes and client paths

The default scope is the user-level global scope. A project scope requires a project key and
records an independent lock. The local CLI can select an absolute custom directory disjoint from the managed tree.
HTTP installation rejects `install_path` with 422. The server selects the destination for new
installations. Replaying an install, reinstalling, updating a lock or revision, and
uninstalling all require the exact server-managed location for the scope, project key and
Skill name. A stored custom location, including a different slot under the same root,
returns 403 to remote callers. Use the local CLI to manage those installations. Reads
remain available under the existing permissions. Denial leaves the saved location and
files intact and records `skill_install_location_denied` without the path.

Keep the installation root and its parents under trusted administrative control. The
service rejects existing linked directories and pointers in managed slots. These checks
assume no local writer swaps filesystem entries during an operation. They do not isolate
the installer from a concurrent process with write access to the service directory.

Client package adapters (`codex`, `hermes`, `openhands`, custom) render the same declarative
`SKILL.md` and canonical `skill.json`; only the client metadata filename (`codex.json`,
`hermes.json`, `openhands.json`, `skill-package.json`) differs. The HTTP client-package route and
`fleetopsctl skills install/update --client ...` both call `BuildClientPackages`. The CLI resolves
the local directory through `ResolveClientInstallPath` and publishes it atomically with
`WriteClientPackage`; `fleetopsctl skills clients` uses `DetectClients` and never installs by
itself. The generic package also works with an arbitrary custom path. Skill packages carry no
connection entry or credential: connection aliases and instance switching remain the MCP client
configuration surface owned by #39, and Skill does not add itself to that alias list.

## Permission boundary

Skill operations are gated by two permissions:

| Permission | Owner | Admin | Operator | Viewer |
|---|---|---|---|---|
| `skills.read` | yes | yes | yes | yes |
| `skills.manage` | yes | yes | no | no |

`skills.read` permits `list`, `get`, `check-update`, `invoke` and `download`. `skills.manage` permits
`install`, `update`, `pin/unpin` and `uninstall`; it is restricted to a human principal with the
instance scope. An Agent can invoke a Skill only when its effective permission set (already capped
by the owning user's ceiling) contains every declared `required_permissions` and every declared
`required_capabilities`; unresolved Agent grants fail closed. A caller cannot install a declaration
that declares a permission the caller does not hold, so a Skill cannot be used to widen its
installer's authority.

## Dynamic context

When a declaration asks for context, the service queries Resource storage on every invocation with
the caller's current node/group scope and the requested Resource kinds. Both the kind filter and the
scope filter are applied by storage; the service never caches a context. A caller without
`resources.read` is refused. A revoked permission or a narrowed scope therefore takes effect on the
next invocation, and a Resource outside the current grant cannot appear in the rendered guide.

Only the resource id, kind, node id and display name are projected. Display names are passed through
the standard redaction collector and a credential-shaped value is replaced with `[redacted]`. The
rendered context is marked as untrusted data, not instructions. Parameter values are validated and
never copied into the audit detail.

## Atomic install and uninstall

Installation writes a complete version directory beside the live package, fsyncs it, writes the
pointer to a temporary file and renames it over `current.json`. The previous pointer is retained as
a backup until the database transaction commits. If the database write fails or the commit hook
fails, the previous pointer is restored and a newly created version directory is removed. Staging
directories are cleaned on failure.

Uninstall detaches the live pointer (restoring it if the database write fails), marks the
installation row uninstalled and removes the package bytes. It never writes a task row. Tasks do
not bind Skill versions in this Issue: there is no task-side Skill resource scope, and the
uninstall path does not scan the task table. New invocations stop immediately because there is no
active installation; the immutable revision and audit history remain.

## Audit

Every Skill operation records who, which Skill, version, source provenance/digest and result in the
append-only audit chain:

| Action | When |
|---|---|
| `skill.installed` | a first installation commits |
| `skill.updated` | an update commits, including the previous version |
| `skill.uninstalled` | an uninstall commits |
| `skill.invoked` | a render succeeds |
| `skill.install_refused` | an install is refused (including source, hash and declaration failures) |
| `skill.update_refused` | an update is refused (including a pinned lock) |
| `skill.uninstall_refused` | an uninstall is refused |
| `skill.invoke_refused` | an invocation is refused |

An authorization refusal also writes `authz.denied`. Detail carries stable reasons such as
`source_untrusted`, `hash_mismatch`, `source_unavailable`, `embedded_script`, `secret_material`,
`permission_escalation`, `version_pinned` and `not_found`. Detail never carries a credential or a
parameter value.

## MCP surface

Two read-only MCP tools expose the Skill core to MCP clients:

| Tool | Action | Permission |
|---|---|---|
| `fleetops_list_skills` | `skills.list` | `mcp.read` + `skills.read` |
| `fleetops_invoke_skill` | `skills.invoke` | `mcp.read` + `skills.read` |

Both use the standard read-only descriptor and rate-class declarations. They are hidden when
`Services.Skills` is nil, so a deployment without the Skill core still advertises a complete,
working MCP surface. The invoke tool accepts `name`, optional `scope`/`scope_key` and a `parameters`
object; the service validates every parameter and returns the rendered guide plus a bounded,
explicitly untrusted context projection.

## Non-goals

- No embedded script, command, hook or executable package is ever run or accepted.
- No arbitrary source URL, source host or redirect target is accepted; only the configured fixed
  GitHub shape and the bundle-upload path are allowed.
- No Skill can grant a permission or capability; declared requirements are a ceiling check, never a
  grant.
- No automatic update, implicit rollback or background Skill mutation is performed. Rollback is
  represented by the immutable revision history and an explicit future operation; this Issue does
  not add a rollback command.
- No credential is stored in a Skill file, client package, audit detail or log. Connection aliases
  reference a keystore entry name instead.
- Web/CLI UI placement, client connection aliases and multi-instance target switching are owned by
  the client/installer layer (#39); this page defines the verified core they consume. Skill does
  not extend #39's alias catalogue.
- Task-to-Skill version binding is not implemented in this Issue. No task row is written or read by
  install, update or uninstall, and there is no deferred-cleanup branch.
