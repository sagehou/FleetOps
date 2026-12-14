# Evidence ZIP packaging

This page is owned by Issue #46. It documents how a frozen #45 redaction result becomes a
deliverable archive: the two formats, the WinZip AES-256 construction, the strict-redacted
admission gate, the manifest and the ZIP-wide digest. The contract stays
[EVIDENCE-EXPORT.md](EVIDENCE-EXPORT.md); this page records what the packager actually writes.
The redaction passes, the attachment allowlist and the ClamAV scan are
[EVIDENCE-REDACTION.md](EVIDENCE-REDACTION.md) and are **not** re-implemented here.

## Boundary

| Owner | Responsibility |
|---|---|
| #44 | Freezes the evidence snapshot, its scope, its cutoff and its provenance. |
| #45 | Runs both redaction passes, validates and scans attachments, and freezes one `EvidenceRedactionRun`. |
| **#46 (this page)** | Decides only **how** the derived copy is packaged: archive layout, AES-256, the strict-redacted gate, `manifest.json`, `README.txt`, SHA-256 and the sidecar. |
| #47 | Export identity, scheduling, temporary storage, quotas, cleanup and the durable export row. |
| #48 | Authenticated delivery, Range/ETag, the MCP preauthorization and download surface. |
| #49 | Legal Hold. |

Packaging is a pure format library (`internal/evidencepkg`). It adds no migration and no table:
the base schema's `exports` row already carries `integrity_sha256` and `integrity_size_bytes`, and
#47 owns writing it. Nothing in this package needs a database, a network or a scanner.

## Two formats, one layout

| Format | Encryption | Admission |
|---|---|---|
| `aes256_zip` | WinZip AES-256 (AE-2) for every entry | The #45 run's decisions for the AES format, including unscanned files only with an explicit confirmation |
| `strict_redacted_zip` | None | Only a #45 derived copy, under the `strict` profile, with every attachment clean or the one confirmed passphrase-protected exception |

Both formats write the same entries in the same order:

```text
README.txt
manifest.json
metadata/…
timeline/…
commands/<node>/*
logs/<node>/*
resources/<node>/*
audit/…
```

`README.txt` is the first entry so a reader sees the human summary before the evidence, and
`manifest.json` is the last one so its digest can cover everything before it. Logs, command
output and resource snapshots must be grouped under a node identity: a flat `logs/app.log` is
refused unless the document carries a `NodeID`, which the packager then inserts as the node
segment. A path that names a *different* node is refused rather than rewritten.

The source path is preserved, not renamed. #45 recorded the derived copy under that name, and a
silent rename would break the correspondence between the run record and the archive. What the
packager enforces is the layout, not the filename vocabulary.

## AES-256 ZIP

The ZIP format has no AES mode, so the packager writes the interoperable answer: the WinZip AES
specification, AE-2. Every entry — including `manifest.json` and `README.txt` — is encrypted, and
the archive carries no plaintext entry to leak the metadata the encryption exists to protect.

- **Compression method `99`** marks an AES entry; the real compression method (deflate) travels in
  the `0x9901` extra field with vendor `AE`, vendor version 2 and strength 3.
- **Entry layout**: 16-byte random salt, 2-byte passphrase verifier, ciphertext, 10-byte
  authentication code.
- **Key derivation**: PBKDF2-HMAC-SHA1 over the passphrase and the salt, 1000 iterations,
  producing a 32-byte AES-256 key, a separate 32-byte HMAC-SHA1 key and the 2-byte verifier.
- **Encryption**: AES-CTR with a 32-bit little-endian counter that starts at 1 (the remaining
  twelve bytes stay zero). `crypto/cipher`'s CTR numbers all 128 bits and starts at zero, so the
  stream is constructed here rather than borrowed.
- **Authentication**: HMAC-SHA1 over the ciphertext, truncated to 10 bytes. It is checked before
  any plaintext is produced, so a tampered entry never yields a partial result.
- **CRC**: AE-2 stores `0`. A plaintext CRC would leak information about the content; the HMAC is
  the integrity check.

### The passphrase

Each AES package uses its own passphrase: 24 CSPRNG bytes rendered as exactly **32 Base64URL
characters** (192 bits), generated in-process by `NewPassword`. It is shown once by the caller
that displays it and is never:

- written to a log, an audit record or the manifest;
- passed on a command line or through an environment variable;
- stored by this package — the `Package` result has no field able to carry it;
- embedded in the archive. `TestAES256PackageNeverCarriesThePassword` asserts the bytes, the
  sidecar and every entry do not contain it.

A lost passphrase cannot be recovered; the export must be generated again with a new one. That is
the point of generating it per package instead of deriving it from a persistent key.

`strict_redacted_zip` refuses a non-empty passphrase. Silently ignoring it would let a caller
believe the ordinary ZIP was encrypted; it is not. Redaction is not encryption.

### Interoperability

The CI `zip` job installs `p7zip-full`, sets `FLEETOPS_REQUIRE_EXTERNAL_EXTRACTOR=1`, and runs
`TestExternalExtractorOpensTheAES256Package`, which extracts a generated package with `7z` (or
`unzip`) and reads the extracted `README.txt` and `manifest.json`. The test skips on a machine with
neither tool and fails in CI when the tool is missing, so a green run means a third-party extractor
opened the archive.

## Strict-redacted admission gate

A `strict_redacted_zip` is produced only when all of the following hold. Any failure refuses the
whole package before a byte is written; there is no partial package and no "best effort" mode.

1. The run's own content digest is recomputed (`EvidenceRedactionRun.Verify`). A run record that
   was altered after #45 froze it is refused.
2. `run.Format` equals the requested format, and `run.AllowUnscanned` equals the request's value.
   A run prepared for one format cannot be relabelled into the other.
3. Both passes are present, in order, with the current rule set version, and the profile is
   `strict`. The ordinary ZIP is the strict-redacted delivery; a `standard` or `privacy` run is
   refused rather than sold as strict.
4. Every document in the request is in the run and its SHA-256 equals the `OutputDigest` the run
   recorded. A document with raw content, an unknown name or a changed byte is refused with
   `document_unredacted` or `document_digest_mismatch`.
5. Every attachment decision is **re-derived** from its scan and compared with the stored status.
   A stored status that disagrees with the scan it records is refused (`run_integrity`).
6. A `quarantined` attachment refuses the package outright. Malware never enters either format.
7. A `clean` attachment is included after its bytes are checked against the recorded SHA-256 and
   size. `excluded` attachments are omitted; their bytes may be supplied, but the run's decision
   wins.
8. An `unscanned` attachment needs `AllowUnscanned` **and**, in the strict format, must be a
   passphrase-protected archive. That is the one exception the baseline names: its contents were
   never going to be inspected, and the manifest marks it `unscanned` for the reader. Any other
   unscanned content may only enter the AES-256 format.

The AES format follows the same rules with one difference: an unscanned non-archive file is
admissible when the caller explicitly confirmed it.

## Manifest

`manifest.json` mirrors the contract's `EvidenceManifest`, `ExportPackageIntegrity` and
`ManifestFileEntry` schemas. It records:

- `schema_version` (`1.0`) and `exporter_version`, independently versioned;
- `export_id`, `format`, `generated_at`, the frozen `scope` and `cutoff_at`;
- `core_evidence` (task, plan, fingerprint, approvals, audit events, `complete: true`);
- `missing_evidence`, each with source, stable reason and time;
- `redaction`: profile, `rule_set_version`, applied rule identifiers, counts, both-passes flag and
  scan failures;
- `files`: path, size, detected type, status and provenance (source node/resource, source
  modified instant, encoding, redaction profile, redacted field count);
- `package`: the digest described below;
- `legal_hold` and `readme` metadata.

Two fields are additive, which the schema explicitly allows:

| Field | Why |
|---|---|
| `source_snapshot_id` | The contract's core block has no field for the frozen snapshot the package was built from. |
| `redaction.rule_set_version` | The rule catalogue both #45 passes used, so a reader can attribute the redaction without opening the run record. |

### No per-file hashes

`files[]` carries no digest, and the archive contains no checksum file. The baseline
(`PROJECT-BASELINE`, "ZIP-wide SHA-256 only; no per-file hashes") and the contract's
`ManifestFileEntry` ("No per-file hash is recorded") both require this, and
`CONTRACTS.md` lists adding per-file hashes as a contract change #44–#49 may not make alone.

What the packager still does is verify every entry **before** writing it: each document against the
run's `OutputDigest`, each attachment against the run's `ContentDigest`, and the total size against
the per-file and per-package bounds. Verification happens on the way in; it does not become a
per-file hash in the output.

### The package digest, and why it is the payload digest

`manifest.json` lives inside the archive, so it cannot record the SHA-256 of the complete archive:
no file can contain the hash of itself. The packager therefore records the digest of everything
written **before** `manifest.json` and names it explicitly:

```json
"package": {
  "sha256": "…64 hex…",
  "size_bytes": 12345,
  "sidecar_sha256_available": true,
  "range_requests_supported": true,
  "digest_scope": "package_payload_before_manifest"
}
```

`digest_scope` is additive and says exactly what the value covers. The **complete-file** SHA-256 is
delivered in the external `.sha256` sidecar and in the API/Web response; it is the value a user
checks with `sha256sum`. `VerifyManifest` recomputes the payload digest and refuses an archive whose
manifest records a different one.

The sidecar format is the one every checksum tool reads, and it is never stored inside the ZIP:

```text
<64 hex>  <export-id>.zip
```

## README.txt

`README.txt` is UTF-8 and records objective facts only: export id, format, generation instant,
evidence cutoff, task and plan identity, scope entry count, contents counts, redaction profile and
rule set version, both-pass confirmation, and each declared missing source with its reason and
time. It never states a cause, a diagnosis or a conclusion, and it never carries the passphrase or
a secret value.

## Bounded archive

The writer emits the small, fixed subset of ZIP an evidence package needs and does not implement
ZIP64. A package that would exceed 4 GiB-1, 65,535 entries or a 32-bit field is refused with
`package_too_large` instead of being written into an archive a reader would misparse. The #45
budgets (50 MB per file, 200 MB per package) are far below that ceiling.

Unencrypted packages are byte-for-byte reproducible for the same input: entry order is sorted,
timestamps are UTC, and deflate is deterministic. AES packages differ on every build because each
entry gets a fresh salt, which is the correct behaviour for a randomized encryption scheme.

## Verification and failure behaviour

- `Verify(data, expectedSHA256)` compares the complete-file digest in constant time and returns an
  `IntegrityError` with a stable reason on failure.
- `VerifyManifest(data, passphrase)` opens and authenticates every entry, validates the manifest,
  recomputes the payload digest and refuses any disagreement.
- `Open(data, passphrase)` is all-or-nothing. The first failed header, passphrase verifier,
  authentication code, decompression, CRC or entry name returns an error and **no** entries, so a
  caller can never consume a partly accepted package.
- A wrong passphrase is reported as a passphrase failure, not as corruption; a tampered ciphertext
  is reported as an authentication failure.

## Tests and CI

The `zip` job (required check) runs `make zip-verify`: the unit gate, a repeated deterministic/AES
round-trip run, coverage, the external-extractor interoperability test and an assertion that every
named acceptance test below actually ran. A skipped test fails the gate.

| Test | Proves |
|---|---|
| `TestAES256PackageOpensWithItsPassword` | Every entry is encrypted and round-trips. |
| `TestAES256PackageNeverCarriesThePassword` | The passphrase is absent from archive, sidecar and entries. |
| `TestAES256PackageRefusesAWrongPassword` | A wrong passphrase returns no entries. |
| `TestAES256EntryAuthenticationDetectsTampering` | The HMAC, not only the verifier, is checked. |
| `TestWinZipAESRoundTrip` | The entry layout and its two independent checks. |
| `TestPasswordHasTheDeclaredShape` | 32 Base64URL characters, 192 bits, malformed values refused. |
| `TestEntryLayoutRequiresStandardDirectoriesAndNodeGrouping` | Fixed layout, node grouping, refusals. |
| `TestManifestRejectsAnIncompleteCore` | A partial package is never described. |
| `TestStrictPackageRefusesRawContentNotInTheRun` | Raw content cannot enter the ordinary ZIP. |
| `TestStrictPackageRefusesADocumentDigestMismatch` | Bytes must equal the derived copy #45 recorded. |
| `TestStrictPackageRefusesAnUnscannedAttachment` | A forged decision cannot admit unscanned content. |
| `TestStrictPackageRefusesAQuarantinedAttachment` | Malware is never packaged. |
| `TestStrictPackageRequiresTheStrictProfile` | The ordinary ZIP cannot claim another profile. |
| `TestStrictPackageRefusesAPassword` | An unencrypted package refuses a passphrase. |
| `TestAESPackageRequiresAValidPassword` | AES never falls back to no encryption. |
| `TestUnscannedAttachmentNeedsExplicitConfirmation` | The run and request must agree on the confirmation. |
| `TestEncryptedArchiveMayEnterTheStrictPackage` | The one baseline exception works. |
| `TestAttachmentDigestMismatchIsRefused` | Attachments are verified before packaging. |
| `TestAttachmentBytesMustBeSupplied` | No manifest entry without matching bytes. |
| `TestPackageDigestSidecarAndVerifyRoundTrip` | SHA-256 and sidecar round-trip; one changed byte fails. |
| `TestManifestVerificationRejectsATamperedDigest` | A manifest with a wrong digest is refused. |
| `TestManifestRecordsSourceAndRuleVersionWithoutPerFileHashes` | Provenance and rule version, no per-file hash. |
| `TestBothFormatsShareTheSameLayout` | The formats differ only in encryption. |
| `TestPackageIsReproducibleWithoutEncryption` | The unencrypted format is deterministic. |
| `TestExternalExtractorOpensTheAES256Package` | A real extractor opens the AES archive. |
