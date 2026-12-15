# MCP Evidence Export

Issue #48 delivers the MCP path for evidence export: an Agent holding an active preauthorization
can start an asynchronous export, poll its progress, cancel it at a checkpoint, and read the
strict-redacted ordinary ZIP with its complete-file SHA-256 and sidecar. The design deliberately
does not carry the AES-256 package or its one-time passphrase through MCP.

## Boundary with the adjacent Issues

| Concern | Owner | What this Issue does |
| --- | --- | --- |
| Frozen evidence snapshot | #44 | Consumes `EvidenceSnapshotService.Collect`; never invents evidence. |
| Two-stage redaction and quarantine | #45 | Consumes `EvidenceRedactionService.PrepareRedaction` with the strict profile. |
| ZIP layout, manifest and whole-file digest | #46 | Consumes `evidencepkg.Build`; only `strict_redacted_zip` is accepted. |
| Durable export jobs, temporary storage, quotas, cleanup, Range downloads | #47 | #47 now ships the durable job service. This adapter keeps its own orchestrator seam so the MCP preauthorization rules are testable in isolation; wiring the seam to #47's `ExportJobService` is a follow-up. |
| Legal Hold | #49 | Records an empty hold in the #46 manifest; a future hold check can refuse cleanup without changing this surface. |

The seam is explicit:

- `mcpexport.Packager` is the only packaging entry point. A #47 worker can implement it with durable
  job storage and attachment/log-fragment inputs, and the MCP handlers, preauthorization rules and
  delivery view stay unchanged.
- `Service` owns the asynchronous state used by the MCP tests. Its jobs are not durable across a
  restart; #47's durable store exists in this tree but is not yet bound to this adapter. This is a
  known gap, not presented as a #47 implementation.
- The HTTPS link is `GET /api/v1/evidence/exports/{exportId}/download`. #47 owns the authenticated
  download implementation; this Issue publishes the stable path and checksum and never maps a
  static directory.

## Preauthorization

A preauthorization is a durable grant to one Agent. It freezes:

- the Agent and its owning user;
- the resource scope, which must be inside the Agent's effective scope at creation;
- the evidence-category whitelist, which always contains the fixed core categories;
- the format, always `strict_redacted_zip`;
- the expiry instant and an optional operator note.

The Owner may grant over the whole instance. An Admin may grant only inside their own effective
scope. An Agent cannot create, list or revoke a grant, even if it somehow holds
`agents.manage`: the catalogue hides the management tools and the application service checks the
human role again.

Validity presets are 30, 90, 180 and 365 days; a custom value from 1 to 3650 days is accepted. The
tool resolves `validity_days` or `expires_at` against the Control Plane clock, so a client cannot
backdate a grant. Expiry is derived from the stored instant: a stale row never keeps a grant alive.
Revocation is one-way and immediate. A revoked grant refuses new starts and new downloads; a package
already produced keeps its own retention window and is not deleted by revocation. This matches the
Issue #48 rule that cleanup is a lifetime decision, not a revocation side effect.

The category whitelist is closed. A request may narrow it but cannot add a category outside the
grant, and `NormalizeExportCategories` re-adds the four core kinds
(`node_status`, `task_record`, `approval_record`, `audit_chain_position`) to every grant and every
request. A task without a plan simply does not produce the conditional approval item; the grant
still carries the category.

## Scope rules

- Every task target must be inside both the grant's frozen scope and the caller's current scope.
  One target outside either set refuses the whole export; there is no partial package.
- A node target is resolved together with its current node group, so a group-scoped grant and a
  nested group both work. A node identity that cannot be resolved fails closed.
- Every download re-checks the grant, the Agent identity, the caller's current permission set and
  every resource in the package. A package is visible only when all of it is visible.
- Same-user Agents share a package, but each one still passes its own scope check. A different
  Agent of the same owning user can read a package produced by its sibling only while the original
  grant is active and the sibling's current scope covers every resource.
- A permission reduction or an Agent revocation takes effect at the next checkpoint and at the next
  download. An in-flight build checks the grant and re-resolves the Agent before every packaging
  checkpoint. A download is a single request: the bytes are re-verified and re-authorized before
  they are returned, not served from a static path.
- The package is never re-scoped after packaging. If the scope is narrowed, the whole package
  becomes unavailable rather than disclosing the part that still matches.

## Delivery

Only `strict_redacted_zip` is produced. `aes256_zip` is refused with the stable
`format_not_supported` reason before a job exists, so no passphrase state can be created. The
ordinary ZIP is not application-encrypted at rest; the private directory is a storage boundary, not
encryption, and the disk-encryption state is reported as Enabled/Disabled/Unknown by the deployment
rather than claimed by the export.

The package bytes live in a private temporary directory:

- directory mode `0700`;
- package and sidecar files mode `0600`;
- the filename is derived from the Export ID, never from a display name or a caller path;
- no static URL or directory mapping is exposed;
- the default lifetime is 24 hours; #47 owns the configurable production cleanup.

Delivery is selected by the configured threshold (default 5 MiB):

- **At or below the threshold:** `fleetops://exports/{exportId}/package` via `resources/read`
  returns the ZIP as a base64 `blob` content block.
- **Above the threshold:** the resource returns a JSON delivery descriptor with the authenticated
  HTTPS URL, size and SHA-256. `fleetops_download_evidence_export` returns the same digest, sidecar
  and delivery reference without inlining the archive.

Every download response carries the complete-file SHA-256 and the exact `.sha256` sidecar. There are
no per-file hashes and no checksum file inside the archive: #46 defines integrity as one digest over
the complete ZIP.

## Tools

| Tool | Kind | Action | Notes |
| --- | --- | --- | --- |
| `fleetops_create_export_preauthorization` | write | `evidence.export` | Owner/Admin only; Agent grantee, scope, categories, validity. |
| `fleetops_list_export_preauthorizations` | read | `evidence.export` | Owner sees all; Admin sees grants inside its scope. |
| `fleetops_revoke_export_preauthorization` | write | `evidence.export` | One-way revocation with a reason. |
| `fleetops_start_evidence_export` | write | `evidence.export` | Asynchronous; returns an Export ID; only strict-redacted ZIP. |
| `fleetops_get_evidence_export` | read | `evidence.export` | Progress, status, digest, delivery reference. |
| `fleetops_cancel_evidence_export` | write | `evidence.export` | Cooperative stop at the next checkpoint. |
| `fleetops_download_evidence_export` | read | `evidence.export` | Re-authorizes and returns the delivery reference and checksum. |

All four mutating tools declare `Mutating: true`, so the #37 router charges them as write quota. The
read tools declare `Mutating: false`. Unknown, invisible or undeclared tools are charged as writes,
so a new mutation cannot hide in the read budget.

The tool catalogue advertises these entries only when `EvidenceExports` is wired and the Authorizer
allows the action. A Viewer never sees an export tool: `evidence.export` is not in the Viewer preset
and the authorizer refuses the catalogue action. Preauthorization management is additionally hidden
from Agents and non-Owner/Admin humans, but hiding is never treated as authorization.

## Long-task semantics

`fleetops_start_evidence_export` returns as soon as the job is admitted. It does not package inside
the request. The export progresses through the #46 export lifecycle:

`requested → queued → preparing → packaging → ready`

with `failed` and `cancelled` as terminal outcomes. The job view reports the exact lifecycle state,
the progress percentage, the current stage and the stable failure reason. Cancellation:

- from `queued` uses `cancelled_before_start`;
- from `preparing` or `packaging` uses `cancelled_at_checkpoint`;
- a `ready` package is not cancellable; it is left to expire.

The MCP Tasks extension (`tasks/get`, `tasks/cancel`, `tasks/update`) accepts an export ID. When the
Task Engine has no matching task, the core reads the MCP export job and maps it onto the same
extension view. The exact export state is also carried in `fleetopsStatus`. Once the MCP adapter is
bound to #47's durable `ExportJobService`, that service is the source of truth and this fallback
stops being selected naturally.

## Failure reasons

Every export refusal is a tool result with `isError: true`, the shared Problem document and a stable
`fleetops_reason`:

| Reason | Meaning | Typical HTTP class |
| --- | --- | --- |
| `preauthorization_required` | no active grant exists for the caller | 403 |
| `preauthorization_expired` | the grant reached its expiry | 403 |
| `preauthorization_revoked` | an Owner/Admin withdrew the grant | 403 |
| `scope_not_covered` | a task, package or current actor scope is outside the grant | 403 |
| `category_not_allowed` | a requested category is outside the grant whitelist | 422 |
| `format_not_supported` | AES-256 or another format was requested | 422 |
| `redaction_incomplete` | the #45 run or its evidence was incomplete | 422 |
| `scanner_unavailable` | the malware scanner was unreachable; export refused | 503 |
| `no_deliverable_entries` | the #46 package had nothing to deliver | 422 |
| `quota_exceeded` | a configured size or storage bound was exceeded | 429 |
| `export_not_ready` | the package is still preparing or produced nothing | 409 |
| `export_expired` | the package passed its retention window | 404 |
| `export_not_found` | the caller cannot see this export | 404 |
| `task_not_found` | the evidence task does not exist | 404 |
| `task_not_visible` | the task is outside the current scope | 403 |
| `package_integrity` | the stored bytes no longer match the recorded digest | 500 |
| `password_not_delivered` | a passphrase was supplied to a format that must not carry one | 422 |
| `export_not_cancellable` | the export already reached a terminal state | 409 |
| `export_cancelled` | the build stopped at a checkpoint | 409 |
| `internal_error` | an unclassified failure | 500 |

The reason is a fixed machine vocabulary, never formatted evidence text. The Problem detail is the
same reason; an internal cause is logged or audited, not returned.

## Audit

Every preauthorization creation, revocation, start, completion, failure, cancellation and download
appends an audit event through the shared #33 audit service. Export events record the created Agent,
the actual download Agent, Export ID, format, SHA-256, redaction profile and result. A refused start
or download records `authz.denied` with the stable reason and never includes evidence content.

## Persistence

Migration `0035_export_preauthorizations.sql` creates one additive table:

- the frozen grantee, owning user, scope JSON and category JSON;
- the fixed strict format, created-by and expiry;
- the one-way revocation triple.

A trigger permits only the revocation transition and refuses DELETE. The table has no package bytes
and no job rows; #47 owns those. The migration directory is `migrations/mcpexport/`. #47's
`0034_export_jobs.sql` merged first, so this branch took the next contiguous version, 0035.

## CI

`make mcpexport-verify` runs the domain, storage and MCP tests under the race detector and asserts
every named acceptance test:
preauthorization core/expiry/revocation, Owner/Admin and scope rules, AES refusal before job
creation, task scope all-or-nothing, asynchronous progress, cancellation at a checkpoint, revocation
blocking downloads while preserving progress reads, narrowed-scope download refusal, stable packager
failure, a real strict ZIP with complete-file digest and sidecar, catalogue mutation/write-quota
classification, stable `format_not_supported`, download digest/resource link, 5 MiB blob/HTTPS
selection, the Tasks fallback, the underprivileged catalogue refusal and migration contiguity.

The `mcpexport` GitHub Actions job is a required check in `ci-required`. It uses only temporary
directories, in-process fakes and the real SQLite driver; no VPS, credential, real ClamAV daemon or
manual step is involved.

## Known gaps and seams

- Export jobs and package files are process-local and lost on restart because the MCP adapter is
  not yet bound to #47's durable service. The 24-hour retention is enforced only for the lifetime
  of the process. #47's service is present in this tree and is the intended replacement.
- The authenticated HTTPS download route is owned by #47. The package resource is the complete
  delivery path for a package below the MCP threshold in this adapter.
- Attachment and log-fragment content is not added by this Issue. The packager consumes the frozen
  snapshot's metadata document; a #47 worker that adds attachment bytes must still call #45 and #46
  before returning a package.
- Legal Hold (#49) is recorded as inactive by this packager. A hold-aware cleanup belongs to #49.
- The MCP adapter's job record is not yet bound to #47's durable `ExportJobService`; the
  preauthorization record itself is durable and every start/download revalidates it.
- Expiry is enforced at every start, checkpoint and download, but the Owner/Admin reminder
  delivery is a #15 notification seam and is not mounted by this Issue. A grant past its expiry
  authorizes nothing even though no reminder was sent.
- A download is re-authorized before its bytes are read. Terminating an already-streaming transfer
  at the instant of revocation belongs to #47's authenticated Range handler; this Issue does not
  serve a static path or a second streaming implementation.
