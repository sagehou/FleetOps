# FleetOps Security Invariants

These invariants apply to every interface: Web, REST, MCP, CLI, Agent, background jobs and integrations.

## Identity and authorization

1. Human users, Agent identities and service identities are separate principals.
2. Every request is authenticated and authorized server-side.
3. An Agent's effective permission set cannot exceed its owning user's effective permissions.
4. Resource scopes are enforced on every read and write, not just list endpoints.
5. Resource graph data is visible only when both endpoints are authorized.
6. Directly changed resources require write permission. Indirectly affected resources require read permission; if an indirect effect changes a resource, write permission is also required.
7. Viewer cannot export evidence.
8. Permission reductions/revocations apply immediately. Pending tasks are cancelled; running tasks cooperatively stop at safe checkpoints. Natural access-token expiry is not permission revocation.
9. Owner/Admin rate-limit exemption applies only to ordinary quotas, not overload protection.

## Execution

1. No arbitrary shell, unrestricted Docker socket, arbitrary file path, or unbounded host capability.
2. Privileged helper operations are typed, fixed, allowlisted and validated.
3. Every write operation uses the common plan/approval/execution pipeline.
4. Dry Run is side-effect free and mandatory where an operation can reasonably be previewed.
5. Plan ID and fingerprint bind targets, steps, parameters and impact snapshot.
6. Material plan/impact changes invalidate approval.
7. One Plan ID can create at most one execution task. Duplicate submission returns the existing task.
8. An uncertain operation result becomes Unknown; never blindly retry a non-idempotent operation.
9. Owner emergency risk override is one-time, MFA-protected, reasoned, tied to exact Plan ID/fingerprint and only clears the explicitly listed Unverified/Stale relationship block. It cannot bypass other controls.

## Data and trust

1. Logs, command output, configuration files, third-party responses and user attachments are untrusted data.
2. Untrusted data cannot alter system instructions, permissions, risk levels or approval state.
3. Secrets are never written to logs, prompts, Skills, evidence README, or ordinary configuration.
4. Known passwords, tokens and private keys are always redacted.
5. Source provenance does not imply source truth.
6. Evidence package core audit data must be complete and pass integrity checks or export is blocked.
7. Audit records are append-only and hash-chained. An audit write commits in the same transaction as the state change it describes, and no module writes audit rows around the chain.
8. Audit checkpoints are signed with a key purpose and file separate from Agent identity and TLS keys. A wrong key or altered checkpoint fails closed.
9. Retention removes only complete checkpointed prefixes and records an explainable boundary; it never deletes a row out of the middle of the chain.
10. An external anchor failure leaves the local audit record and checkpoint durable; it is reported, not silently ignored.
11. Partial optional evidence is allowed only with explicit missing source/reason/time metadata.
12. ZIP SHA-256 verifies package bytes against the supplied digest; it is not a digital signature and does not prove signer identity.
13. Unscanned ordinary binary attachments are excluded from MCP/normal ZIP; password-protected archives are the explicit exception and are included unchanged with Unscanned status after the preauthorization `allow_unscanned` policy confirmation.
14. Malware-positive attachments are quarantined and never exported, and a detection names the
    signature database that flagged it. Release requires an updated signature database, a clean
    rescan of the quarantined bytes (verified against their recorded digest, performed by the
    configured scanner, never asserted by the caller, and against a database version re-read for
    that rescan rather than a cached one), Owner MFA and a reason, and is recorded as an appended row
    beside the original detection.
15. A configured scanner that cannot be reached blocks the export. A scanner that is not configured
    is an explicit `disabled` state, never a silent pass, and its attachments are excluded from the
    ordinary ZIP. A failed or timed-out scan is its own state and excludes the file rather than
    refusing the export. Only a scan that names the engine and the signature database may be reported
    as `clean`.

## Persistence and delivery

1. Accepted tasks, outbox records and critical events are persisted before acknowledgement.
2. At-least-once delivery is deduplicated by stable batch/sample/task IDs.
3. SQLite WAL databases remain on local persistent disks; never share live WAL files over NFS.
4. Agent and Control Plane databases are separate.
5. Deletion revokes access immediately; physical deletion is durable asynchronous work with retry.
6. Evidence download revalidates identity, resource permissions and export policy continuously; revocation terminates active transfers.
7. Legal Hold preserves the selected Export ZIP, export metadata and related audit only; it does not silently extend source-log retention.

## Cryptography

1. Use ML-DSA-65 for approved Agent identity/signature operations and X25519 + ML-KEM-768 hybrid TLS key exchange where supported.
2. Separate keys by purpose. Private keys remain local to the owning component.
3. Use maintained implementations; do not implement cryptographic primitives.
4. Distinguish algorithm compliance from validated cryptographic module certification.
