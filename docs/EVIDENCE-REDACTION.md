# Two-stage redaction, attachment validation, ClamAV and quarantine

This page is owned by Issue #45. It documents the export-preparation pipeline that consumes the
frozen evidence snapshot from [EVIDENCE.md](EVIDENCE.md): the two mandatory redaction passes, the
attachment allowlist, the optional ClamAV scan and the quarantine flow. Packaging, ZIP writing and
delivery are #46–#49 and are described in [EVIDENCE-EXPORT.md](EVIDENCE-EXPORT.md).

## Why there are two passes

A redaction pass is not a single event. Evidence is collected over a window, assembled by several
components and finally packaged by the Control Plane, and each of those moments can introduce a
value the earlier pass could not see: an Agent reports a log excerpt whose credential appears only
after the first scrub, a collector joins two records into one document, or a new rule is added
between collection and export.

Issue #45 therefore requires **two passes with one rule set version**:

| Pass | Runs | Recorded as |
|---|---|---|
| `collection` | while evidence is collected, before it is stored | `RedactionPass{Stage: collection}` |
| `export` | immediately before packaging, over the derived copy | `RedactionPass{Stage: export}` |

Both passes run **always**. A pass that found something is not a reason to skip the second one:
"already redacted" is a claim about a different moment, a different document set and possibly a
different rule set. The model cannot represent a one-pass record — `EvidenceRedaction.Validate`
requires exactly the two stages, in order, and refuses anything else.

A finding in either pass is enough for the document to be treated as redacted. The derived copy is
what travels onward; the original stays with its owner and is never modified here.

## The rule set version

`domain.CurrentRedactionRuleSetVersion` (`redaction-rules-v1`) identifies the catalogue this build
applies. It is part of every pass and of the run record, and it is covered by the run digest.

- A stored pass produced by another version is refused with `ErrRedactionRuleSetMismatch` rather
  than reinterpreted. Changing a pattern without bumping the version would silently change what an
  old record means, which is exactly the failure a version pin exists to prevent.
- A caller-supplied collection pass is the collector's attestation that stage one ran at collection
  time. It must be structurally valid and must carry the current version and the requested profile;
  anything else is refused and audited. The service does not repeat a count it cannot verify: it
  re-runs the collection rules on the copy it received and records what **it** did, then always runs
  the export pass over that result.

## Profiles and categories

Three profiles are implemented. The first ten categories map one-to-one onto the contract's
`RedactionRule` enum and are hidden by **every** profile, which is the baseline's "known passwords,
tokens and private keys are always hidden":

| Category | Contract rule | standard | privacy | strict |
|---|---|---|---|---|
| `credential_key_name` | `credential_key_name` | ✓ | ✓ | ✓ |
| `bearer_token` | `bearer_token` | ✓ | ✓ | ✓ |
| `basic_auth` | `basic_auth` | ✓ | ✓ | ✓ |
| `private_key_block` | `private_key_block` | ✓ | ✓ | ✓ |
| `cookie_header` | `cookie_header` | ✓ | ✓ | ✓ |
| `connection_string` | `connection_string` | ✓ | ✓ | ✓ |
| `env_secret_value` | `env_secret_value` | ✓ | ✓ | ✓ |
| `session_token` | `session_token` | ✓ | ✓ | ✓ |
| `api_key_pattern` | `api_key_pattern` | ✓ | ✓ | ✓ |
| `secret_value_field` | `secret_value_field` | ✓ | ✓ | ✓ |
| `ip_address` | — | | ✓ | ✓ |
| `domain` | — | | ✓ | ✓ |
| `username` | — | | ✓ | ✓ |
| `hostname` | — | | | ✓ |
| `business_identifier` | — | | | ✓ |
| `sensitive_path` | — | | | ✓ |

The last six categories deliberately have **no** contract rule identifier. The contract marks
`RedactionRule` extensible, but publishing a value #3 never declared would make the manifest claim a
vocabulary this build does not own. They are counted in the run record and reported as category
counts; only the ten declared rules are ever written into `rules_applied`.

## What a pass retains

A pass keeps the stage, the rule set version, the profile, the contract rule identifiers that
matched, the per-category counts, the total field count and the instant. It never keeps the removed
value, the matched text or the pre-redaction content. The run stores one record per document with
the before/after digests and the field count so a reader can prove redaction ran without retaining
what it removed.

Readable metadata deliberately survives redaction: name, size, modification instant, encoding, node
and resource identity and source time are carried on the document and copied to the derived copy
unchanged. Redaction rewrites bytes; it does not erase what a document is.

## Attachments

Binary attachments are opt-in and validated on three axes before anything is scanned:

1. **Path** — relative, forward-slash separated, max 512 characters, no `..` or `.` segment, no
   absolute path, no backslash, no NUL, no colon and only `[A-Za-z0-9._/-]`. Symlinks, devices,
   FIFOs, sockets and directories are refused, and the file is opened with `O_NOFOLLOW` and its
   identity compared with the earlier `Lstat`, so a path swapped for a symlink between the two calls
   is refused rather than followed.
2. **Type** — the declared type must be on the closed allowlist and the path's extension must match
   it. Unknown types are refused by default; the allowlist is the admission rule, not a warning.
   Detected bytes must match the declaration, so an executable renamed to `.txt` is a
   `type_mismatch`, not a text file. A candidate without bytes, or with zero bytes, is refused as
   `content_required`: there is nothing to detect, digest or scan, and accepting it would mean
   trusting the declaration by itself. The allowlist is:
   `text/plain` (`.txt`, `.log`), `text/csv` (`.csv`), `application/json` (`.json`),
   `application/pdf` (`.pdf`), `image/png` (`.png`), `image/jpeg` (`.jpg`, `.jpeg`),
   `application/gzip` (`.gz`), `application/zip` (`.zip`) and `application/x-tar` (`.tar`).
3. **Size** — 50 MB per file and a 200 MB total per package, **measured from the bytes**. A declared
   size is an assertion by an untrusted adapter: it is filled in when omitted and otherwise must
   equal the actual length exactly, or the attachment is refused as `size_mismatch`. The budget sums
   the measured lengths, so under-reporting cannot slip a package past the ceiling. The budget is
   checked before a single byte is scanned, so an oversized package is refused with one clear
   reason.

The path walk checks **every component**, not just the last one. A symlinked parent directory is
followed by every later syscall, so `notes -> /etc` would make `notes/shadow.txt` open a file outside
the root even though the final component is not a link. Each intermediate component must be a real
directory and each final component a regular file; a symlinked parent is a `path_invalid` refusal,
the same rule #19 applies to registered log files.

### Recursive archives

ZIP, TAR and GZIP attachments are walked recursively within defaults of depth 5, 500 MB expanded,
5,000 files and 60 seconds. Exceeding any bound stops the walk, records which bound was hit and
marks the attachment **Unscanned** — a partially inspected archive is never reported as clean.

The walk follows every archive type it knows at every depth, **including a gzip inside a gzip**: a
nested member is never treated as an opaque payload just because the wrapper is the same format.

A passphrase-protected archive is a specific exception: its contents are never cracked, decrypted or
scanned. It is marked Unscanned and may travel unchanged with an explicit confirmation (the Q294
exception) in **either** ZIP format. Every other unscanned state is confined to the AES-256 ZIP. The
exception does not depend on a scanner being configured: with scanning disabled, a confirmed
encrypted archive is still Unscanned rather than excluded.

## Scanning

ClamAV is **optional and disabled by default**. "Disabled" is an explicit state in the run record.
The scanner states are distinct facts and only `clean` is ever reported as scanned:

| State | Meaning | Effect on the package |
|---|---|---|
| `clean` | a configured scanner inspected the content and found nothing | included |
| `infected` | a signature matched | quarantined; never in either ZIP |
| `failed` | the scanner ran and could not finish the scan | Unscanned; excluded from the ordinary ZIP |
| `timeout` | the scan exceeded its bounded deadline | Unscanned; excluded from the ordinary ZIP |
| `unavailable` | the scanner could not be reached | **export refused** |
| `disabled` | no scanner is configured | Unscanned; excluded from the ordinary ZIP |
| `unscanned` | content deliberately not inspected (encrypted archive, archive bound) | ordinary ZIP excludes it; AES ZIP admits it only with explicit confirmation |

A timeout is not an outage. The adapter classifies it as a timeout, and the pipeline keeps that
status instead of collapsing every scanner error into `unavailable`; otherwise a slow scan would
refuse the whole export for a reason that is not true. Only a connection or dependency failure is
`unavailable`.

When the adapter returns `clean` or `infected` it must name the engine and the signature database
it used. A verdict without them is refused: "clean" with no database is indistinguishable from
"nobody looked", and a detection cannot be stored without the database version a false-positive
release compares against (the quarantine model requires it, so an unattributed hit is recorded as a
failed scan and the file is excluded, never quarantined without a version).

The ClamAV adapter parses clamd's `VERSION` reply (`ClamAV <engine>/<signatures>/<date>`), records
the engine version, the signature database version and the database date on every scan report, and
sets `signature_stale` when that date is older than `--clamav-signature-stale-after` (7 days by
default). clamd prints the date without a zone, so it is read as UTC; against a multi-day bound a
timezone offset cannot change the flag. An unknown or unparsable date is recorded stale rather than
fresh: "unknown" is not evidence of freshness. Both fields are stored with the decision and survive a
restart.

The adapter caches the `VERSION` reply for `--clamav-version-cache-ttl` (1 minute by default) so a
package of attachments does not query the database once per file. The cache is deliberately **not**
held for the process lifetime: an operator updates signatures by reloading clamd's database, and a
permanently cached version would make that update invisible — every false-positive release would
look like a rescan against an unchanged database and be refused. A hit (`FOUND`) and a quarantine
release always re-read the version, and `RefreshVersion` is the explicit invalidation entry point;
outside those, the next scan after the TTL expires sees the new database.

The ClamAV adapter speaks clamd's fixed `INSTREAM` frame over a Unix socket or a **loopback** TCP
address. A non-loopback address must be enabled explicitly, because forwarding an attachment over a
network is an operator decision. No argv is built from a filename, so an attachment name can never
become an argument to another process. The adapter never retries: a flaky scanner has to be visible
as flaky, since the export decision depends on the distinction between a miss and an outage.

## Quarantine

A malware-positive attachment is quarantined. Its bytes never enter any ZIP, and the run keeps the
path, detected type, size, SHA-256, signature name and the signature database version that flagged
it. The default retention is 7 days. Owner and Administrator can read the report, which is metadata
only; every authorized read is audited.

A false-positive release requires **all** of the following, checked server-side and recorded in an
appended release row:

- Owner role and a human principal;
- fresh MFA within the step-up window;
- a reason (1–1024 characters);
- the quarantined bytes presented for a **real rescan**: the service verifies their length and
  SHA-256 against the quarantine record before the scanner sees them, so a clean file cannot be
  substituted for the quarantined one;
- a configured scanner, and a rescan that actually comes back `clean`. The caller does not supply the
  outcome — it presents bytes, and the service derives the rescan status and signature version from
  the scanner's report. Without a configured scanner the release is refused as
  `dependency_unavailable`; a status field was never evidence;
- a rescan signature version different from the one that produced the detection (the database must
  have been updated). The release re-reads the scanner's current database version before rescanning
  (it never compares against a cached value), so the ordinary operator flow — reload signatures, then
  release — works without waiting for the cache to expire.

The original quarantine row is immutable. The release is a separate append-only record, so the
detection, the rescan and the release all remain readable.

## Handoff to packaging

Preparation returns two things: the immutable run record and the **derived copy** — the redacted
documents, each matching the `output_digest` the run stores. The copy is an explicit return value,
not a side effect: a caller that prepares evidence and drops the result does so visibly, and the run
still proves what was redacted even if packaging never happens. The bytes are not written to the
Control Plane database; the run keeps only their digests, and the #46 packaging step owns the copy's
lifetime and retention. The original stays with its owner.

## Configuration

Attachment and archive bounds are operator-adjustable within a hard ceiling:

| Flag | Default | Ceiling |
|---|---|---|
| `--archive-max-depth` | 5 | 1–32 |
| `--archive-max-expanded-bytes` | 500 MiB | 1 B–8 GiB |
| `--archive-max-files` | 5,000 | 1–1,000,000 |
| `--archive-timeout` | 60 s | 1 s–10 min |

Zero means "use the default". A value outside the ceiling fails startup: silently clamping it would
make the configured limit a lie, and silently widening it would remove the resource protection the
bound exists for. The same validation runs when the evidence service is built, so an invalid bound
cannot reach a walk. ClamAV flags are `--clamav-socket`, `--clamav-address`,
`--clamav-allow-remote`, `--clamav-timeout`, `--clamav-signature-stale-after` (7 days) and
`--clamav-version-cache-ttl` (1 minute; bounds 1 s–1 h). A quarantine release always re-reads the
signature version regardless of that TTL, and `ClamAVScanner.RefreshVersion` is the explicit
invalidation entry point for an operator-driven reconciliation.

## Authorization

| Operation | Permission | Additional rule |
|---|---|---|
| Prepare a run | `evidence.export` | every node the snapshot references must be in scope |
| Read a run | `evidence.read` | every node the snapshot references must be in scope |
| Read quarantine | `evidence.read` | Owner or Administrator preset role; scope-filtered |
| Release quarantine | — | Owner preset role, human principal, fresh MFA, reason, clean rescan, updated signatures |

An out-of-scope read is refused with 403 and a durable `authz.denied` record, following the #44
precedent. A quarantine list is filtered in the query before a page is cut and refuses rather than
returning a silently shorter page when any matching row is only partly covered.

## Persistence

Migration 0031 (`migrations/redaction/0031_evidence_redaction.sql`) adds five tables:

| Table | Contents |
|---|---|
| `evidence_redaction_runs` | Identity, snapshot/task, format, profile, rule set version, both passes as checked JSON, digest, counts, creator |
| `evidence_redaction_documents` | One row per redacted document: before/after digest and field count |
| `evidence_redaction_attachments` | One row per decision: path, declared/detected type, size, digest, status, scan engine, signature version, archive report |
| `evidence_quarantine` | Quarantined attachments: path, reason, detection, digest, size, type, retention window, flagging signature version |
| `evidence_quarantine_releases` | Appended false-positive releases: who, when, why, MFA flag, rescan result and signature version |

Every table is `STRICT` and write-once: `BEFORE UPDATE`/`BEFORE DELETE` triggers reject changes.
A re-preparation of the same snapshot is a new run id, never an edit. The run record is re-verified
against its digest on read; a mismatch is reported as corruption rather than returned as trustworthy.

## Contract gaps

The frozen OpenAPI already publishes `ExportRedactionSummary` (`profile`, `rules_applied`,
`redacted_field_count`, `second_pass_completed`, `unredacted_category_counts`, `scan_failures`),
`ManifestEntryStatus.unscanned`/`quarantined` and the `quarantined`/`unsupported_type` missing
evidence reasons, and this pipeline fills exactly those fields. It publishes **no** route for
preparation, no field for the rule set version, no per-file scan-state distinction
(failed/timeout/unavailable/disabled), and no quarantine release shape.

Following the #18/#22 precedent, the business half is complete and tested here and the contract is
not extended: the route and any new manifest fields are a thin mapping added by the Issue that owns
the contract (#3), and the internal state is documented here rather than smuggled into a published
schema. The route is expected to be added with the export lifecycle in #46–#49.

## Verification

`make redaction-test` runs the domain, catalogue, attachment, scanner, service and storage suites
with the race detector; `make redaction-verify` adds a repeated run and a coverage report. The
`redaction` CI job asserts that each named acceptance test actually ran, so a renamed test cannot
quietly shrink the gate.

| Test | Proves |
|---|---|
| `TestRedactionRequiresBothPasses` | A one-pass or out-of-order record cannot be constructed. |
| `TestRedactionRejectsAMixedRuleSetVersion` | Both passes share one version, and a stale version is refused. |
| `TestRedactionCategoriesAreProfileDependent` | Three profiles, strictly widening; credentials are always hidden. |
| `TestRedactionAlwaysRunsBothPasses` | The export pass runs after a collection pass that already redacted. |
| `TestRedactionExportPassCatchesWhatCollectionMissed` | Stage two removes a credential added after stage one. |
| `TestRedactionRuleSetVersionChangeIsDetected` | A pass from another catalogue cannot be consumed or relabelled. |
| `TestRedactionProfilesHideDifferentCategories` | standard/privacy/strict differ in what they hide. |
| `TestRedactionKeepsReadableMetadata` | Name, size, instant, encoding, node and source time survive. |
| `TestRedactionRulesCoverKnownCredentialShapes` | Every always-hidden category has a fixture and reports its rule. |
| `TestRedactionErasesATruncatedPrivateKey` | A key paste without a footer is erased whole, not half-redacted. |
| `TestRedactionPassRejectsAnotherProfile` | A profile change between stages is refused. |
| `TestRedactionPreviewCarriesNoPlaintext` | The preview is profile, counts, scan states and file statuses, with no content field. |
| `TestCollectorRunsTheCollectionStage` | The Agent-side entry point uses the same catalogue and version. |
| `TestAttachmentAllowlistAcceptsDeclaredTypes` | Every declared type validates with matching bytes. |
| `TestAttachmentUnknownTypeIsRefusedByDefault` | Unknown, mismatched, traversal, symlink, device, empty and content-less cases are refused with stable reasons. |
| `TestAttachmentSizeComesFromTheBytes` | The size is measured; a declared size that disagrees with the bytes is refused. |
| `TestAttachmentBudgetIsEnforcedBeforeScanning` | The 200 MB package budget is enforced before scanning. |
| `TestAttachmentPathRefusesTraversalAndSpecialShapes` | Traversal, absolute, backslash, alternate-stream and Unicode paths are refused. |
| `TestAttachmentInspectRefusesSymlinkAndDeviceOnDisk` | A final symlink, a symlinked parent directory, `/dev/null` and an oversized file are refused. |
| `TestArchiveInspectionIsBounded` | A files bound stops the walk and is reported. |
| `TestArchiveInspectionDetectsNestedDepthLimit` | Nested archives are followed and bounded by depth. |
| `TestArchiveInspectionRecursesIntoGzip` | A gzip inside a gzip is walked, and the recursion is bounded. |
| `TestArchiveInspectionExpandedBoundStopsABomb` | A compression bomb hits the expanded-size bound. |
| `TestArchiveInspectionMarksEncryptedMembers` | A passphrase-protected member is flagged Unscanned. |
| `TestArchiveInspectionGzipAndTar` | GZIP and TAR walks are bounded and counted. |
| `TestArchiveLimitsRejectUnsafeConfiguration` | An administrator cannot configure an unbounded walk. |
| `TestArchiveDetectionMatchesDeclaredType` | An archive declared as text is refused before walking. |
| `TestArchiveScanStatsRejectAnUndeclaredLimit` | The archive bound vocabulary is closed. |
| `TestAttachmentInfectedIsAlwaysQuarantined` | Even an explicit confirmation cannot admit malware. |
| `TestScanOutcomesAreExplicitStates` | Clean needs an engine and signatures; disabled/timeout/undeclared are distinct. |
| `TestUnscannedPolicyFollowsTheFormat` | Ordinary ZIP excludes non-archive unscanned files; AES admits only with confirmation; an encrypted archive is the confirmed exception in both. |
| `TestUnavailableScannerRefusesTheExport` | An outage blocks packaging at the model level. |
| `TestScannerUnavailableRefusesExport` | The pipeline turns a scanner error into a refusal, not a status. |
| `TestDisabledScannerReportsExplicitly` | The default is an explicit state, never a silent pass. |
| `TestScannerFailureAndTimeoutAreNotClean` | Failure and timeout are Unscanned, never clean. |
| `TestScannerInfectedIsQuarantined` | A hit becomes a quarantine decision. |
| `TestClamAVAdapterSpeaksTheInstreamFrame` | The fixed protocol frame is sent; the path never enters it. |
| `TestClamAVAdapterReportsProtocolFailure` | A malformed reply is a failed scan. |
| `TestClamAVAdapterUnreachableIsUnavailable` | A dial failure is unavailable and blocks export. |
| `TestClamAVTimeoutIsReportedAsTimeout` | A slow scan stays a timeout and excludes the file instead of refusing the export. |
| `TestScanStatusOfDistinguishesTimeout` | Timeout, failure and unreachable stay three distinct statuses. |
| `TestClamAVAdapterRequiresAnExplicitRemoteAddress` | A remote scanner address needs an explicit flag. |
| `TestClamAVSignatureStaleness` | An unknown or old signature database is flagged. |
| `TestClamAVScanRecordsTheSignatureDate` | A scan report carries the database date and applies the staleness bound in the scan flow. |
| `TestClamAVAdapterRefreshVersionDetectsAnUpdatedDatabase` | A reloaded database is visible after a refresh or cache expiry, not cached for the process lifetime. |
| `TestClamAVAdapterRefusesAHitWithoutASignatureVersion` | A detection that cannot name its database is refused at the adapter. |
| `TestEvidenceQuarantineReleaseSeesAnUpdatedSignatureDatabase` | The real adapter releases a quarantined file after an operator reloads the signature database. |
| `TestEvidenceQuarantineRefusesAHitWithoutADatabaseVersion` | A hit with no database version never becomes a quarantine row; the file is excluded as a failed scan. |
| `TestEvidenceRedactionRecordsTheSignatureDatabaseAge` | The database date and stale flag are stored with the decision and survive the round trip. |
| `TestTruncatedPrivateKeyIsErasedFromDeliveredLogs` | A log line with a truncated private key reaches the API with the key erased. |
| `TestEraseTruncatedPrivateKey` | The shared harness scrubber erases an unterminated key block. |
| `TestEraseTruncatedPrivateKeyLeavesCertificatesAlone` | A complete certificate block is not mistaken for a private key. |
| `TestScrubErasesATruncatedPrivateKey` | The shared log scrubber erases an unterminated key block. |
| `TestQuarantineReleaseRequiresEveryCondition` | Reason, MFA, clean rescan and updated signatures are mandatory in the model. |
| `TestEvidenceRedactionRunsBothStagesAndAudits` | Both passes and the run are stored and audited end to end. |
| `TestEvidenceRedactionPreviewShowsCountsNotPlaintext` | The HTTP-facing preview carries counts, statuses and metadata only. |
| `TestRedactionRunDigestIsOrderIndependent` | The run digest depends on content, not insertion order. |
| `TestRedactionRunRefusesAnUnquarantinedInfectedAttachment` | An infected attachment without its quarantine row cannot be frozen; a tampered decision is detectable. |
| `TestEvidenceRedactionReturnsTheDerivedCopy` | The redacted copy is returned to the packaging step and matches the recorded digests. |
| `TestEvidenceRedactionRefusesAMisreportedAttachmentSize` | An under-reported size is refused before any scan. |
| `TestEvidenceRedactionTreatsATimeoutAsAnExcludedFile` | A timed-out scan excludes the file and lets the run finish. |
| `TestEvidenceRedactionConfirmsAnEncryptedArchiveWithoutAScanner` | The Q294 confirmation works with scanning disabled. |
| `TestEvidenceRedactionScannerUnavailableRefusesExport` | The service refuses and audits an outage; nothing is stored. |
| `TestEvidenceRedactionQuarantinesAnInfectedAttachment` | A hit is withheld, recorded and audited; other evidence continues. |
| `TestEvidenceRedactionExcludesUnscannedFromTheOrdinaryZip` | The format policy is applied per run. |
| `TestEvidenceRedactionMarksAnEncryptedArchiveUnscanned` | A passphrase-protected archive is Unscanned and follows the format policy. |
| `TestEvidenceRedactionRefusesANonWhitelistedAttachment` | An undeclared type is refused and audited. |
| `TestEvidenceRedactionRefusesASuppliedRuleSetMismatch` | A foreign/stale collection pass is refused. |
| `TestEvidenceRedactionReadIsForbiddenAndAudited` | An out-of-scope read is 403 + `authz.denied`; a Viewer cannot prepare. |
| `TestEvidenceQuarantineReportIsOwnerOnlyAndScoped` | The report is metadata only, Owner/Admin only and scope-filtered. |
| `TestEvidenceQuarantineReleaseRescansTheQuarantinedBytes` | The release runs a real rescan of the presented bytes and refuses substituted content, stale signatures and an infected result. |
| `TestEvidenceQuarantineReleaseRequiresAScanner` | Without a configured scanner no release is possible. |
| `TestEvidenceServiceRefusesOutOfRangeArchiveLimits` | An over-ceiling bound fails at service construction. |
| `TestEvidenceRedactionRunIsWriteOnce` | UPDATE and DELETE are refused at the service level too. |
| `TestRedactionMigrationIsAdditiveAndContiguous` | 0031 is additive, creates its tables and triggers, and the merged history is contiguous. |
| `TestRedactionStoreRejectsAnUnstorableRun` | A duplicate run id is a conflict and a missing run is not a silent empty answer. |
| `TestRedactionRunSurvivesRestartWithItsDigest` | The run and its decisions survive a restart. |
| `TestRedactionRunIsWriteOnce` | The schema refuses UPDATE and DELETE. |
| `TestRedactionRunStoresEveryScanField` | Every scan and archive field round-trips. |
| `TestRedactionRunReadRefusesTamperedRows` | A read re-verifies the frozen digest. |
| `TestQuarantineListIsScopeFilteredAndAllOrNothing` | The report is filtered before a page is cut and excludes expired rows. |
| `TestQuarantineReleaseIsAppendedAndConditioned` | The release is appended, conditioned and append-only; the detection remains. |
| `TestRedactionMigrationIsRegisteredInTheStore` | The migration is applied and no decision table has a content column. |
| `TestBuildArchiveLimitsUsesTheDefaults` | An unset archive configuration keeps the baseline bounds. |
| `TestBuildArchiveLimitsAcceptsAnAdjustedConfiguration` | An in-range operator adjustment is accepted. |
| `TestBuildArchiveLimitsRefusesABoundAboveTheCeiling` | An over-ceiling bound fails startup instead of being clamped. |
