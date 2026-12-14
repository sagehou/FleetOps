# Audit integrity: hash chain, signed checkpoints and anchoring

This page is owned by Issue #33. It describes the guarantees an operator can rely on when the
audit chain is used as evidence, and the limits that remain.

## What the chain proves

Every audit row carries `prev_hash` and `hash`. The hash is recomputed from the exact persisted
bytes of that row plus its predecessor, using the canonical encoding below. A verifier that walks
the retained rows and recomputes every hash can detect:

- an inserted row (sequence discontinuity or a hash that no predecessor supports);
- a deleted row (the next retained row's predecessor no longer matches);
- a reordered row (sequence and predecessor both participate in the hash);
- any changed persisted field (the recomputed hash differs);
- a checkpoint whose signed bytes, columns or signature no longer agree.

The chain proves **consistency of the stored record sequence**. It does not prove that the event
itself happened, that the writer was honest, or that a compromised signing key did not sign a
false checkpoint. Those are trust properties of the deployment and its key custody.

## Canonical record

`internal/audit` owns the encoding. The canonical payload is a fixed-order JSON object containing:

`schema_version`, `sequence`, `id`, `occurred_at`, `recorded_at`, `action`, `outcome`,
`actor_kind`, `actor_id`, `owning_user_id`, `agent_id`, `credential_fingerprint`, `target`,
`task_id`, `plan_id`, `export_id`, `request_id`, `transport`, `source_ip`, `user_agent`,
`sensitivity`, `redaction_profile`, `redaction_rules`, `redacted_fields`, `redacted_field_count`,
`detail`, `prev_hash` and `checkpoint_id`.

The JSON columns are hashed as their **stored text**, not as decoded maps. Decoding and
re-encoding could normalise a number or key order and produce a hash that no longer matches the
bytes a reader sees in the database. Encoding is compact with HTML escaping disabled, matching the
storage encoder.

```
hash = SHA-256("fleetops-audit-chain-v1\n" + canonical_payload)
```

The first event's `prev_hash` is 64 zeroes. The chain head, next sequence and legacy cutover live
in `audit_chain_state` (migration 0010). An append reads the head, inserts the row and advances the
state inside the caller's write transaction. SQLite's single writer plus the `BEGIN IMMEDIATE`
transaction policy serializes concurrent appends, so the chain cannot fork. A business change and
its audit row commit together or not at all.

## Redaction before persistence

The application service sanitizes `detail` before the row is hashed or written. Known credential
key names (`password`, `passwd`, `token`, `api_key`, `secret`, `private_key`, `cookie`, `authorization`, `connection_string`,
`client_secret`, `access_key`, environment values) replace their value with `[REDACTED]`. String
values matching a private-key block, Bearer/Basic credential, cookie header, credential-bearing URL
or secret query parameter are replaced in place. The persisted `redaction` record lists rule
identifiers and field paths only; it never stores the removed value.

This is a defence-in-depth filter for known shapes, not a guarantee that every possible secret
shape is recognised. Callers must still avoid putting credentials in audit detail.

## Signed checkpoints

A checkpoint commits to the chain head at one sequence:

- `sequence` and `event_hash` identify the covered head;
- `previous_checkpoint_id` and `previous_checkpoint_hash` link checkpoints into their own chain;
- `legacy_through_sequence` records the pre-v2 cutover;
- `created_at`, `signer_key_id` and `signer_algorithm` bind the statement to a moment and a key;
- `payload` is the canonical signed JSON; `payload_hash` is its SHA-256;
- `signature` and `signer_public_key` make the checkpoint verifiable offline.

Signing uses ML-DSA-65 through `internal/identity` with the separate context
`fleetops-audit-checkpoint-v1`. The checkpoint key is stored in `audit-checkpoint.key`, not the
Agent identity key. A signature made for an Agent authorization therefore cannot be replayed as a
checkpoint, and a compromised Agent key cannot forge one.

`internal/audit.VerifyCheckpoint` recomputes the payload hash, requires every duplicate column to
match the signed payload, checks the public-key fingerprint against `signer_key_id`, and verifies
the signature. A wrong key, a changed payload or a truncated signature fails closed. Verification
must also pin the expected signer key: a checkpoint that carries its own public key is only
self-consistent, so the service wraps the verifier in a key pin derived from the configured
signing key. `fleetops-controlplane --verify-audit` loads the existing checkpoint key file and pins
when it is present; if checkpoints exist and the key file is missing, the command refuses to verify
signatures against an unattested embedded key.

The store keeps checkpoints append-only: `UPDATE` and `DELETE` on `audit_checkpoints` are refused
by triggers. Checkpoints are retained even when old audit segments are removed, so the retained
chain always has an explainable signed boundary.

### Automatic creation

The control plane service creates a checkpoint when either threshold is reached:

- `--audit-checkpoint-events` (default 1000 events since the last checkpoint);
- `--audit-checkpoint-interval` (default 24h).

Setting both flags to zero is rejected at startup: the control plane must not silently run
without a checkpoint trigger. A zero `CheckpointPolicy` passed by an embedding caller is
replaced by the documented defaults.

`fleetops-controlplane` runs a checkpoint ticker and also attempts a due checkpoint after a
standalone audit record. A checkpoint failure is logged and retried; it never rolls back the
audit row that was already committed. An unchanged head returns the existing checkpoint instead of
creating a duplicate. An operator can also seal the current head explicitly:

```sh
fleetops-controlplane --data-dir /var/lib/fleetops --audit-checkpoint-now
```

## External anchoring

`internal/audit.Anchor` is the seam for an RFC 3161 timestamp authority, a remote object store or
another external witness. It has two implementations today:

- `NoopAnchor`, which records a `disabled` receipt and says so;
- `FileAnchor`, which appends the full signed checkpoint to a 0600 line-delimited JSON file and
  fsyncs it. `fleetops-controlplane --audit-anchor-file PATH` enables it.

The file anchor is a local external artefact, not a trusted timestamp. It survives a database
restore or a deleted row in the live database and gives a real timestamp authority the exact bytes
to sign later. A production deployment that needs third-party proof must implement `Anchor`
against that service; Issue #33 deliberately adds no network dependency.

An anchor failure is stored as a `failed` receipt and reported during verification. The local
checkpoint and every audit row remain durable, which is the required failure direction.

## Retention

Retention is configured per action family, for example `auth.` for authentication events and
`task.` for task events. `AuditRetentionPolicy.Default` covers unmatched actions; a zero duration
keeps data indefinitely.

`fleetops-controlplane` wires the policy through `--audit-retention-default`,
`--audit-retention-auth`, `--audit-retention-policy`, `--audit-retention-task`,
`--audit-retention-agent` and `--audit-retention-security`. The Issue #28 maintenance scheduler
drives the sweep from the same `--retention-interval` as every other category; setting that
interval to `0` disables scheduled sweeps. `SweepRetentionBackground` applies a soft event bound at
complete-segment boundaries, so one scheduler tick cannot delete an unbounded prefix. The schema's
delete trigger enforces only the sequence range, so the audit verifier additionally checks the
segment against its signed checkpoint id/hash and rejects overlap with retained rows.

A category policy never deletes one row out of the middle of the chain. Retention removes complete
segments bounded by signed checkpoints:

1. For each checkpoint in order, load the segment it newly covers.
2. The segment is eligible only when **every** record in it has expired under its own category.
3. If one record is still live, the sweep stops; later segments stay too.
4. An eligible segment is recorded in `audit_retention_segments` with its last sequence and hash,
   then the exact prefix range is deleted in the same transaction.

The schema's delete trigger accepts an `audit_events` delete only when a matching retention segment
already explains that sequence. The old blanket `DELETE` prohibition is replaced by this single,
narrow exception; `UPDATE` remains forbidden.

After a sweep, the first retained row's predecessor is the last deleted hash recorded in the
segment, and the covering checkpoint's `event_hash` matches that boundary. Verification therefore
reports `verified_after_retention` and `truncated_prefix = true` instead of a false break. An
operator can still see which checkpoint covers the removed range.

## Legacy cutover

Migration 0010 preserves every existing `audit_events` row byte-for-byte. Rows written before the
canonical v2 encoding are recorded as the legacy prefix:

- `legacy_through_sequence` is the highest existing sequence;
- `legacy_head_hash` is its stored hash;
- the first v2 event links to that preserved head;
- verification recomputes only sequence `legacy_through_sequence + 1` and later, and reports
  `verified_with_legacy_prefix` plus `legacy_prefix_events`.

The legacy rows remain append-only and are still covered by their original sequence and storage
guards, but they cannot be re-hashed under v2 because the old encoder covered fewer fields. The
report says this explicitly rather than claiming the old prefix is cryptographically verified.
A fresh database has a cutover of zero and no legacy caveat.

## Read-only verification

The library surface is `controlplaneaudit.Service.Verify` (no authorization; for a local operator
command) and `VerifyChain` (rejects non-instance human callers before doing any work). The report
contains the status, checked range, head hash, first break, checkpoint coverage and optional
anchor issues.

A local operator can run:

```sh
fleetops-controlplane --data-dir /var/lib/fleetops --verify-audit
```

It prints the JSON report and exits non-zero when the chain is broken. `--audit-verify-max-events`
bounds one run (default 50000); reaching that bound sets `truncated: true` and status `truncated`
instead of reporting a false break. The command opens the database through the normal store, so it
may apply a pending migration; it never mutates audit rows or checkpoints.

## CI evidence

The `audit` job in `.github/workflows/ci.yml` runs `make audit-verify`. Named tests cover
insertion, deletion, reorder and field tampering; concurrent appends; correct and wrong checkpoint
keys; a tampered checkpoint row; category retention leaving a verifiable retained chain; an
unavailable anchor not losing local audit; the file anchor; and redaction before persistence.
Database-backed tests use a temporary SQLite directory; checkpoint tests generate a test key.

## Limits and remaining risks

- The chain establishes record consistency, not event truth; a compromised writer or signing key
  can create a consistent but false history.
- The private checkpoint key currently lives in a 0600 file in the data directory. Issue #30's key
  lifecycle work should move it to the final sealed-key mechanism without changing the checkpoint
  format. Key rotation is not implemented: the service pins one signing key, so a future rotation
  must retain old public keys and verify each checkpoint against the key id it names.
- The local file anchor is not an external timestamp. It protects against database-level loss or
  tampering on the same host only; use the `Anchor` interface for real external evidence.
- Redaction is pattern-based. It reduces accidental credential persistence but is not a substitute
  for callers not introducing secrets.
- The legacy prefix is preserved but not v2-verifiable, as documented above.
