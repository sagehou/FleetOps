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
| ZIP layout, manifest and whole-file digest | #46 | `evidencepkg.Build` is the normative strict layout; this build still packages through #47's `BundlePackager`, which now carries derived documents, admitted attachments and the Q294 unscanned-archive exception. The remaining #46-builder wiring gap is recorded in [EVIDENCE-JOBS.md](EVIDENCE-JOBS.md). |
| Durable export jobs, temporary storage, quotas, cleanup | #47 | Consumes `ExportJobService.Enqueue`, `GetExport`, `CancelExport` and `OpenDownload`; the MCP adapter keeps no job store of its own. |
| Legal Hold | #49 | Reads the hold state #47 records in the export row and manifest; #47's cleanup queue owns the hold-aware deletion decision. |

The seam is explicit:

- `StartExport` freezes the #44 snapshot, expands permitted log-fragment references through the
  bounded #19 log reader, merges inline MCP attachment bytes with any adapter-supplied
  `AttachmentSource`, and calls #47's `ExportJobService.Enqueue` with the strict profile. #47 owns
  redaction, packaging, storage, quotas, restart recovery and cleanup. The MCP request body is
  bounded by `--mcp-max-body-bytes` (default 1 MiB), so inline attachment bytes are useful for a
  small attachment and the per-file 50 MiB limit is the maximum the schema advertises.
- The MCP adapter never keeps a second job map. A restart reads the same durable export row through
  #47, and every start consumes #47's queue/storage quotas.
- Delivery reads #47's verified artifact through `OpenDownload`; there is no static path or second
  download route in this Issue.

## Preauthorization

A preauthorization is a durable grant to one Agent. It freezes:

- the Agent and its owning user;
- the resource scope, which must be inside the Agent's effective scope at creation;
- the evidence-category whitelist, which always contains the fixed core categories;
- the format, always `strict_redacted_zip`;
- the expiry instant, an optional operator note and the explicit `allow_unscanned` Q294 policy
  confirmation.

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

Before a grant expires, the Control Plane sends one Owner/Admin reminder through the #15
notification pipeline. The default reminder window is seven days and the background cadence is
fifteen minutes (`--mcp-export-reminder-window`, `--mcp-export-reminder-interval`; a zero interval
disables background reminders). The notification reuses the reviewed notification catalogs, locale
resolution and sender adapter, carries only the preauthorization id, Agent id, owning-user id and
expiry instant, and is recorded with the one-shot `expiry_reminded_at` marker plus the
`evidence.export_preauthorization_expiry_reminded` audit action. A retryable notifier failure leaves
the marker unset so the next pass retries; a second pass after the marker is set does nothing. The
reminder never extends, revokes or otherwise changes the grant.

The category whitelist is closed. A request may narrow it but cannot add a category outside the
grant. `allow_unscanned` is the Owner/Admin confirmation that a passphrase-protected archive may
travel unchanged and be marked `Unscanned`; it never admits an ordinary unscanned binary, because
#45 still excludes that file from the ordinary ZIP. `NormalizeExportCategories` re-adds the four core kinds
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
  checkpoint. The MCP resource stream re-authorizes at every chunk boundary and stops on
  revocation or expiry; the bytes are re-verified before they are returned, not served from a
  static path.
- The package is never re-scoped after packaging. If the scope is narrowed, the whole package
  becomes unavailable rather than disclosing the part that still matches.

## Delivery

Only `strict_redacted_zip` is produced. `aes256_zip` is refused with the stable
`format_not_supported` reason before a job exists, so no passphrase state can be created. The
ordinary ZIP is not application-encrypted at rest; the private directory is a storage boundary, not
encryption, and the disk-encryption state is reported as Enabled/Disabled/Unknown by the deployment
rather than claimed by the export.

The package bytes live in #47's private temporary storage:

- #47 owns the directory/file modes, the filename derivation and the configurable cleanup;
- no static URL or directory mapping is exposed by the MCP adapter;
- the default lifetime is #47's retention window, and #47's sweep performs the deletion.

Delivery is one bounded MCP resource (`fleetops://exports/{exportId}/package`):

- **At or below the configured MCP resource threshold (default 5 MiB):** `resources/read` returns
  the ZIP as a base64 `blob` content block.
- **Above the threshold:** `OpenExport` refuses with `quota_exceeded`; the adapter never publishes a
  URL that no handler serves. `fleetops_download_evidence_export` returns the digest, sidecar and
  resource URI only for an accepted package.

Every download response carries the complete-file SHA-256 and the exact `.sha256` sidecar. There are
no per-file hashes and no checksum file inside the archive: #46 defines integrity as one digest over
the complete ZIP.

## Tools

| Tool | Kind | Action | Notes |
| --- | --- | --- | --- |
| `fleetops_create_export_preauthorization` | write | `evidence.export` | Owner/Admin only; Agent grantee, scope, categories, validity. |
| `fleetops_list_export_preauthorizations` | read | `evidence.export` | Owner sees all; Admin sees grants inside its scope. |
| `fleetops_revoke_export_preauthorization` | write | `evidence.export` | One-way revocation with a reason. |
| `fleetops_start_evidence_export` | write | `evidence.export` | Asynchronous; returns an Export ID; only strict-redacted ZIP; optional inline attachments. |
| `fleetops_get_evidence_export` | read | `evidence.export` | Progress, status, digest, MCP resource URI. |
| `fleetops_cancel_evidence_export` | write | `evidence.export` | Cooperative stop at the next checkpoint. |
| `fleetops_download_evidence_export` | read | `evidence.export` | Re-authorizes and returns the MCP resource URI and checksum. |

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
Task Engine has no matching task, the core reads #47's durable export row and maps it onto the same
extension view. The exact export state is also carried in `fleetopsStatus`.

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

Creating or revoking an export grant uses a single SQLite writer transaction. The service calls
the shared audit service's `RecordTx` with the same repositories as the grant change. Failure
to generate or append the event or to commit the transaction returns no grant. A failed creation
leaves no usable permission. A failed revocation leaves the existing grant in force, so callers
must check the result and retry a confirmed failure. Concurrent revocations yield one success and
one conflict. The regular checkpoint loop covers these transactional events.

Creation and revocation audit details use `grant_id` for the server-generated UUID. The MCP
request field remains `preauthorization_id`. The shared redactor masks keys containing
`authorization`, so historical events may lack a readable grant ID. A caller that loses a creation
response should inspect the grant list before retrying. The creation request has no idempotency key.
Expiry notifications and their delivery markers follow the separate reminder flow.

Every preauthorization creation, revocation, start, completion, failure, cancellation and download
appends an audit event through the shared #33 audit service. Export events record the created Agent,
the actual download Agent, Export ID, format, SHA-256, redaction profile and result. A refused start
or download records `authz.denied` with the stable reason and never includes evidence content.

## Persistence

Migration `0038_export_preauthorizations.sql` creates one additive table:

- the frozen grantee, owning user, scope JSON and category JSON;
- the fixed strict format, created-by, expiry and the `allow_unscanned` Q294 policy confirmation;
- the one-way revocation triple.

A trigger permits only the revocation transition and refuses DELETE; `allow_unscanned` is frozen
after creation. The table has no package bytes and no job rows; #47 owns those. The migration
directory is `migrations/mcpexport/`. #47's `0034_export_jobs.sql` and #49's
`0035_export_legal_hold.sql`, #84's `0036_metric_aggregate_labels.sql` and #39's `0037_mcp_client_configs.sql` landed first, so this branch took the next contiguous version, 0038.

## CI

`make mcpexport-verify` runs the domain, storage and MCP tests under the race detector and asserts
every named acceptance test:
preauthorization core/expiry/revocation, Owner/Admin and scope rules, AES refusal before job
creation, task scope all-or-nothing, category narrowing, durable enqueue with log documents and
inline attachment bytes, the Q294 policy confirmation, cancellation, revocation blocking downloads
and a mid-transfer revocation, narrowed-scope refusal, expiry on read/open, all four extra failure
codes, a refused download's `authz.denied` plus 403 Problem, complete-file digest and sidecar,
catalogue mutation/write-quota classification, stable `format_not_supported`, MCP resource
blob/oversize refusal, the Tasks fallback, the underprivileged catalogue refusal, the pre-expiry
reminder (before-window silence, one-shot send, audit and marker) and migration contiguity.

The `mcpexport` GitHub Actions job is a required check in `ci-required`. It uses only temporary
directories, in-process fakes and the real SQLite driver; no VPS, credential, real ClamAV daemon or
manual step is involved.

## Known gaps and seams

- Expiry is enforced by #47's sweep and by the MCP adapter on every get/open, and the resource
  stream rechecks expiry at chunk boundaries. The Owner/Admin pre-expiry reminder is delivered
  through the #15 notification pipeline with a one-shot marker, audit event and retryable sender
  semantics; no node-scoped notification queue row is invented for this instance-scoped grant.
- Legal Hold (#49) is outside this surface. #47's cleanup owns a hold-aware deletion decision; MCP
  only reads the resulting export state.
- `start_evidence_export` accepts inline base64 attachments, bounded by the MCP request-body limit.
  A deployment with an evidence attachment store can additionally wire `AttachmentSource`; without
  either source, an MCP export carries snapshot metadata and expanded log fragments but no
  attachment bytes. An ordinary unscanned binary is excluded; a confirmed passphrase-protected
  archive is kept unchanged and marked `Unscanned`.
- The normative #46 `evidencepkg.Build` is still not wired into the production #47 packager; the
  issue-local `BundlePackager` now implements the strict attachment/Q294 rules. This is a known
  integration gap, not a claim that #46 is executing in this build.
- A package above the MCP resource limit is refused with `quota_exceeded`. It is not transferred by
  a second HTTPS route in this Issue; no download URL is published.
