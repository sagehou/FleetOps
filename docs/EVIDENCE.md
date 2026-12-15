# Evidence snapshots, core evidence and provenance

This page is owned by Issue #44. It documents the frozen evidence model the export pipeline is
built on: what a snapshot covers, which evidence is mandatory, how every record points back at the
row it came from, and how integrity is proved.

Packaging, redaction passes, ZIP writing and delivery are #45–#49 and are described in
[EVIDENCE-EXPORT.md](EVIDENCE-EXPORT.md). The two-stage redaction, attachment and quarantine
pipeline that consumes this snapshot is documented in
[EVIDENCE-REDACTION.md](EVIDENCE-REDACTION.md). This page stops at the frozen snapshot those Issues
read.

## Why a snapshot is a separate artefact

An export has a lifecycle: it is requested, queued, packaged, downloaded, expired and possibly held.
A snapshot has none of that. It is a frozen statement about a moment: *this task, this evidence, up to
this cutoff, from these sources.* One snapshot may be packaged more than once, and an export may be
created before its evidence is collected, so neither identity can own the other.

Two consequences follow, and both are structural rather than conventional:

- **Write-once.** `NewEvidenceSnapshot` is the only constructor. It freezes the scope, the cutoff and
  the collection instant together and computes the content digest. There is no method that adds,
  removes or rewrites an item. Migration 0028 installs `BEFORE UPDATE` and `BEFORE DELETE` triggers
  on every evidence table, so a direct `UPDATE` or `DELETE` — from a bug, a script or a SQLite
  shell — is refused too.
- **Re-collection is a new identity.** Collecting the same task again inserts a new snapshot id. It
  never mutates the earlier one, so an Export ID that referenced it stays meaningful.

## What a snapshot freezes

| Field | Meaning |
|---|---|
| `id` | Immutable snapshot identity. Never reused. |
| `task_id`, `plan_id`, `plan_fingerprint` | The work the evidence documents. The task-record item also freezes the execution attempt, so an unknown outcome can be resolved only against the run it belongs to (#43). |
| `scope` | The resource scopes the snapshot claims to cover. |
| `cutoff_at` | The evidence cutoff. An item collected after it can never join. |
| `collected_at` | The Control Plane instant the snapshot was frozen. This is not a source time. |
| `created_by`, `created_by_agent_id` | The principal that requested collection. |
| `audit_*` | The #33 audit-chain interval that covers the task. |
| `content_digest` | The digest over the frozen content. |

`cutoff_at` is what makes "later data does not join this snapshot" a rule. The constructor refuses
any item whose collection instant is after it, and the service refuses a cutoff that closed before
the evidence landed rather than silently collecting a partial window.

A record's collection instant is its **landing** instant — when the Control Plane last wrote the row —
not the instant the row describes. A decision taken inside the window but persisted after it belongs
to the later window, and claiming otherwise would put an approval or a node state into a snapshot that
could not have observed it. The per-kind landing instants are the task's finish, the audit interval's
last event, the approval row's `updated_at` and the node row's `updated_at`.

## Core evidence

The core set is derived from what the task actually had, not assumed:

| Kind | Required when | Why |
|---|---|---|
| `task_record` | always | The durable task row: identity, lifecycle, steps, result. |
| `audit_chain_position` | always | Every state change commits with its audit row, so a task without one is a broken chain, not a gap. |
| `approval_record` | the task was plan-bound | The approval is what authorized the plan; its absence is unrecoverable. |
| `node_status` | the collection covers at least one node | The observed lifecycle and clock trust of the covered node. |

Missing or partial core evidence blocks the snapshot: `domain.NewEvidenceSnapshot` refuses to freeze
it, so an incomplete collection can never be described as valid evidence. #46 relies on this rule to
block packaging rather than emit a package that looks complete.

A partial item never satisfies a requirement. "Incomplete" and "absent with a reason" are different
claims, and a package that presented one as the other would be lying about its coverage.

## Auxiliary evidence

Configuration fingerprints, log fragments, command output, resource snapshots and user attachments
are auxiliary. Issue #44 permits them to be partial, provided the absence is declared with a source,
a reason and a time — so a reader can tell "not applicable" from "lost".

| Reason | Meaning |
|---|---|
| `not_collected` | Collection never ran for this source. |
| `retention_elapsed` | Source retention closed before the export. |
| `collection_failed` | Collection ran and failed. |
| `excluded_by_policy` | A policy excluded it, for example a scope or a cutoff. |
| `permission_denied` | The collector was not authorized for the source. |
| `quarantined` | A scan quarantined it (#45; see [EVIDENCE-REDACTION.md](EVIDENCE-REDACTION.md)). |
| `unsupported_type` | The type is not on the allowlist. |

A configuration fingerprint is auxiliary rather than mandatory: a freshly enrolled node legitimately
has no reported baseline yet, and requiring one would block evidence for a task that is otherwise
fully documented.

## Provenance

Every item records where it came from. Provenance describes origin, never truth: "Agent reported" and
"Control Plane generated" are equally untrusted as facts until a reader checks them against the
referenced original.

| Field | Meaning |
|---|---|
| `source` | The source class. |
| `source_id` | The stable identity of the original record in its own module. Never a display name. |
| `collector` | The component that collected it: `control_plane`, or an Agent identity. |
| `collected_at` | The instant the original record landed — a task's finish, the approval row's last write, the node row's last write, an audit interval's last event. |
| `source_time` | The source-local rendering and timezone, preserved next to the UTC instant. Provenance only. |
| `clock_sync` | The node clock's trust state at collection time. It never changes a stored instant. |
| `content_digest` | The digest of the original content, for detecting a change between collection and export. Not a copy of the content. |
| `sensitivity` | Drives the export redaction profile. Not an access decision. |

The five source classes are the project baseline's vocabulary:

| Source class | Who produced it |
|---|---|
| `control_plane_generated` | The Control Plane itself: a task row, an approval decision. |
| `agent_collected` | A value the Agent actually read from the host. |
| `agent_reported` | A value the Agent asserted without host read-back. |
| `user_uploaded` | An attachment or note supplied by a human. |
| `fleetops_processed` | A derived copy produced by FleetOps processing, such as a redacted view. |

A `fleetops_processed` item must carry a processing chain, because a derived copy that cannot say
what produced it is not traceable. The chain records rule identifiers and counts only — never a
removed value — so it cannot become the leak it was meant to prevent.

An item that cannot name its source id, its collector and its collection instant is refused. Storing
unattributable evidence would make the snapshot unfalsifiable.

## References, not copies

Each item carries exactly one kind-specific reference, and it is a pointer rather than a duplicate:

| Kind | Reference |
|---|---|
| `node_status` | Node id, lifecycle state, last heartbeat, clock trust. |
| `config_fingerprint` | The #22 drift row: node, resource kind and key, fingerprint version, diff digest, field count. |
| `task_record` | Task id, type, status, plan and fingerprint, creation and finish instants. |
| `approval_record` | Approval id, plan, fingerprint, decision status and instant. |
| `audit_chain_position` | The #33 interval: first and last sequence, event count, covering checkpoint id. |
| `log_fragment` | Node, source, target, window, line count and the redacted content digest. |

Copying a value without its source would let the snapshot drift away from the record it claims to
describe. The audit position in particular is a reference: the snapshot records which interval and
which signed checkpoint covered the task, and a reader re-reads those events through the audit
service. Re-hashing the chain here would claim an integrity guarantee this module does not own.

## Retained disagreements

When two sources assert different content for the same claim, both items stay in the snapshot and a
conflict record names both sides. The model never silently keeps one: two Agents legitimately report
different unit states, and choosing the newest would make the snapshot a claim rather than a record.

Two items are the *same claim* when they share a kind, a subject and the narrowest identity their
reference provides — a node's subject alone is too coarse, because two different configuration
records on one node are different things and must not be reported as disagreeing. Only a different
content digest within one claim is a disagreement; the same content from two sources is agreement.

## Integrity

`content_digest` is a SHA-256 over a canonical encoding of the frozen identity, scope, cutoff, every
item's provenance and reference, the declared gaps and the audit position. The canonical form sorts
scopes, items, gaps and conflicts, so the digest does not depend on collection order.

`collected_at` is excluded from the digest on purpose: two collections of the same evidence describe
the same content even when they ran at different instants, so #46 can compare a manifest with a
snapshot without a false mismatch. The collection instant is still stored; it is simply not content.

The digest is recomputed at three points:

- when the snapshot is frozen, so a broken model cannot be stored;
- when it is read, so a row set that no longer hashes to the frozen value is reported as
  `ErrCorrupt` instead of being handed to a service as intact evidence;
- by `Verify`, which reports a mismatch and never repairs it. A snapshot that was altered must be
  visible as altered evidence.

## Authorization

| Operation | Permission | Scope |
|---|---|---|
| Collect | `evidence.export` | every requested scope must be covered |
| Get, List, Verify | `evidence.read` | every node the snapshot references must be covered |

Collection requires the export permission rather than only the read one because it reads task,
approval and audit evidence and freezes it for later delivery.

### One rule, three places

A snapshot is readable only when **every node it references** is inside the caller's scope. Anything
less is refused whole — the same all-or-nothing rule #48 applies to a package. The rule is applied at
each point it could be broken, because a write-once snapshot makes a wrong decision permanent:

1. **Collection is limited to the frozen scope.** `Collect` iterates the scope it is about to freeze,
   never the task's target list, so an item can only be collected for a node the snapshot will claim.
   The requested coverage must also *equal* the task's own node targets: a narrower request would
   freeze a small scope over evidence from a wider set, and a wider one would collect evidence about a
   node the task never touched. A mismatch is refused and audited rather than recorded as a gap — a
   partial collection of a task is a different, smaller claim, and a package built from it would look
   complete while covering only part of the work.
2. **The model refuses a snapshot whose contents exceed its scope.** `ValidateScope` rejects an item
   or declared gap naming a node outside the frozen scope, so a mixed snapshot cannot be constructed.
   The repository enforces the same rule, and `NewEvidenceSnapshot` records the frozen scope and the
   items together — there is no window in which one exists without the other.
3. **Every read re-checks what is actually there.** `Get` authorizes over the snapshot's node
   *identities* (the union of its scope and the nodes its items and gaps name), not over the stored
   `scope` column alone. A scope read while the rows behind it named other nodes would authorize a
   disclosure this module could never undo.

### Refusals

An out-of-scope read returns **403** and writes `authz.denied`. This differs from the Resource Graph,
which answers 404 to avoid confirming that an identity exists: a snapshot id is not an enumerable
identity and the caller supplied it, so naming the refusal reveals nothing it did not already have.
The denial record names no target for the same reason.

A list is filtered in the query before a page is cut, and a scoped caller with no grant sees nothing
rather than everything. It is **not** narrowed silently: the store never returns a partly covered
snapshot, and if the filter matched one the request is refused with 403 and `authz.denied` instead of
returning a shorter page. A short page would claim "this is everything you may see", which is a
different statement from "part of this is not yours". A snapshot that references no node at all is
invisible to a node-scoped caller, because there is nothing to authorize the read against.

## Storage

Migration 0028 (`migrations/evidence/0028_evidence_snapshot.sql`) adds five tables:

| Table | Contents |
|---|---|
| `evidence_snapshots` | Identity, frozen scope and cutoff, creator, audit position, digest, counts. |
| `evidence_items` | One row per item: kind, provenance, source time, clock trust, sensitivity, gap, subject identities and the kind-specific reference. |
| `evidence_snapshot_nodes` | Every node identity the snapshot references, so visibility is an indexed `NOT EXISTS` rather than a JSON path over `scope`. Verified against the rows on read; a disagreement is corruption. |
| `evidence_missing` | Declared absences of auxiliary evidence: kind, subject, source, reason, time, and an explicit position (one snapshot may declare the same kind for several subjects). |
| `evidence_conflicts` | Retained disagreements: kind, subject and the JSON array of every item on every side. |

Every table is `STRICT` and carries the write-once triggers. A snapshot and its items are written in
one transaction: a partially stored snapshot would be worse than none, because a reader would see a
digest covering items the database never held.

The reference is stored as one JSON document so a new #45–#49 reference shape does not require a
schema change. Its content is covered by the snapshot digest, and a stored enum this build does not
know is reported as corruption rather than coerced.

## What this Issue does not do

- No packaging, ZIP writer, encryption or checksum sidecar: #46, in [EVIDENCE-ZIP.md](EVIDENCE-ZIP.md).
- No redaction pass, attachment validation or ClamAV here: those are #45, implemented in
  [EVIDENCE-REDACTION.md](EVIDENCE-REDACTION.md).
- No export lifecycle, queue, quota or cleanup: #47.
- No MCP preauthorization or authenticated delivery: #48.
- No Legal Hold: #49.

The frozen contract publishes no evidence-snapshot route yet (#3 owns that surface), so no adapter
mounts this service. The business half — authorization, collection, freezing, integrity re-check and
denial audit — is complete and tested here, following the #18/#22 precedent: the route is a thin
mapping added by the Issue that owns the contract, not an invented schema.

## Verification

`make evidence-test` runs the domain, storage and service suites with the race detector;
`make evidence-verify` adds a repeated run and a coverage report. The `evidence` CI job asserts that
each named acceptance test actually ran, so a renamed test cannot quietly shrink the gate.

| Test | Proves |
|---|---|
| `TestEvidenceSnapshotFreezesScopeCutoffAndContent` | Scope, cutoff and digest are frozen; later evidence cannot join. |
| `TestEvidenceSnapshotContentDigestDetectsATamperedItem` | A changed item fails verification. |
| `TestEvidenceSnapshotDigestIsOrderIndependent` | The digest depends on content, not collection order. |
| `TestEvidenceSnapshotDigestIsOrderIndependentForGaps` | Declared gaps are canonicalised too, including the same kind for several subjects. |
| `TestEvidenceSnapshotDigestIgnoresTheCollectionInstant` | The freeze instant is provenance, not content. |
| `TestEvidenceSnapshotRefusesAnItemOutsideItsScope` | A mixed-scope snapshot cannot be constructed. |
| `TestEvidenceCoreKindCannotBeMissingOrPartial` | A missing or partial core blocks the snapshot. |
| `TestEvidenceOptionalKindMayBeMissingWithReason` | Auxiliary gaps need source, reason and time. |
| `TestEvidenceItemRequiresATraceableSource` | An item without provenance is refused. |
| `TestEvidenceConflictingSourcesAreBothRetained` | Disagreeing sources are kept and recorded. |
| `TestEvidenceAuditChainPositionMustBeCoherent` | The audit interval is validated. |
| `TestEvidenceSnapshotSurvivesRestartWithItsDigest` | The identity and digest survive a restart. |
| `TestEvidenceSnapshotIsWriteOnce` | The schema refuses UPDATE and DELETE. |
| `TestEvidenceSnapshotStoresEveryProvenanceField` | Every provenance field round-trips. |
| `TestEvidenceSnapshotReadRefusesTamperedRows` | A read re-verifies the digest. |
| `TestEvidenceMigrationIsAdditiveAndContiguous` | 0028 is contiguous and additive. |
| `TestEvidenceCollectFreezesACompleteCoreSnapshot` | The service freezes a complete core and audits it. |
| `TestEvidenceSnapshotRejectsACutoffBeforeTheTaskFinished` | A cutoff that closed too early is refused and audited. |
| `TestEvidenceSnapshotVerifiesAndReportsTampering` | `Verify` proves integrity and reports corruption. |
| `TestEvidenceCollectRefusesATargetOutsideTheScope` | Collection is limited to the frozen scope, and a mismatched scope is refused and audited. |
| `TestEvidenceMixedScopeSnapshotIsNotReadable` | `Get` authorizes over the nodes the rows name, not only the stored scope. |
| `TestEvidenceMixedScopeSnapshotIsNotListed` | `List` refuses rather than returning a silently shorter page. |
| `TestEvidenceSnapshotRejectsAnApprovalLandingAfterTheCutoff` | The approval cutoff uses the row's landing instant. |
| `TestEvidenceSnapshotRejectsANodeUpdatedAfterTheCutoff` | The node cutoff uses the row's landing instant. |
| `TestEvidenceReadIsForbiddenAndAudited` | An out-of-scope read returns 403 and writes `authz.denied`. |
| `TestEvidenceListIsScopeFiltered` | The list is scope-filtered and fails closed. |
| `TestEvidenceSnapshotListIsAllOrNothing` | The storage filter is all-or-nothing and counts what it withheld. |
