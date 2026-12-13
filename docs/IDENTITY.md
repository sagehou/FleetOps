# Agent Identity, Key Lifecycle and TLS Policy (Issue #30)

This page is the operational and implementation reference for Agent signing keys, signed
operation authorizations and the Agent-side TLS policy. The normative sources remain Issue #1,
`docs/ARCHITECTURE.md`, `docs/SECURITY-INVARIANTS.md`, the frozen OpenAPI contract and
`docs/PROJECT-BASELINE.md`. The accepted architecture decision is ADR-0003.

Issue #9 owns one-time enrollment; Issue #30 owns everything after the public key arrives at the
Control Plane. Issue #33 owns audit hash-chain storage and signed checkpoints; #30 only appends
identity events through that interface.

## Cryptographic roles are separate

| Role | Key material | Where it lives | Owner |
|---|---|---|---|
| Agent signing and signed-authorization key | ML-DSA-65 | Agent host, 0600 file | #30 |
| Transport TLS identity | X.509 certificate | Reverse proxy / externally managed | Deployment |
| Control Plane signing key | Not implemented yet | Control Plane | #33 and a later Issue |
| Audit checkpoint key | Not implemented yet | Control Plane | #33 |

A TLS connection alone never authorizes a node operation. An Agent signature never authorizes a
resource outside the Agent's node scope or the owning user's ceiling.

## Algorithms and compliance

- Agent identity and operation signatures use ML-DSA-65 from Go's maintained `crypto/mldsa`
  package. Key rotation proofs use the same primitive with a different domain-separation context.
- TLS policy offers X25519MLKEM768, the hybrid X25519 + ML-KEM-768 group from Go's `crypto/tls`.
- No third-party cryptography library and no hand-written primitive is used.
- ML-DSA and ML-KEM are FIPS 204 / FIPS 203 algorithm implementations. This is **algorithm
  compliance, not a FIPS 140-3 validated module claim**. Do not describe the Go module as a
  certified cryptographic module unless a separate validation actually exists.

## Local key lifecycle

### Enrollment

`fleetops-agent enroll` generates an ML-DSA-65 key locally, writes it to
`<data-dir>/agent-identity.key` with mode 0600 inside a 0700 data directory, and sends only the
canonical public key. The Control Plane stores the public key, its SHA-256 fingerprint and the
owning user. The private seed is never sent, logged or stored in SQLite.

The key file is written with `O_EXCL`; a second concurrent enrollment reuses the existing key
instead of minting another identity. Version 1 of the file format (single key) remains readable.

### Rotation and the dual-key overlap

- An active key is rotatable after 90 days by default. The Control Plane records
  `rotation_due_at` on the identity; the Agent checks its local key age at startup and hourly.
- A rotation is a two-phase local operation. The new key is first written as **pending**; the old
  key remains the transport key. The Agent signs a canonical rotation proof with the old key,
  including the Agent id, node id, old and new fingerprints, the new public key, the requested
  instant and the Idempotency-Key, and submits it over the signed Agent transport.
- The Control Plane verifies the HTTP request signature (against the active or an overlapping
  superseded key), verifies the rotation proof with the named current key, atomically supersedes
  the old key and inserts the new active key in one transaction, and writes an audit event.
- The old public key stays verifiable only until `overlap_until`, five minutes by default. After
  that instant it is rejected for both request signatures and signed operation authorizations.
- The Agent commits the pending key only after the Control Plane responds. A lost response is
  retried with the same pending key and Idempotency-Key while the old key is still inside its
  overlap window. A process crash leaves the same pending key on disk, so the next startup resumes
  the same rotation rather than generating an unbounded sequence of keys.
- The Control Plane records the Idempotency-Key with the accepted new fingerprint. The same key
  replays the accepted result; the same key with a different new public key is an
  `idempotency_conflict`, not a second rotation.
- If the overlap window closes before a retry succeeds, the Agent must be recovered by an operator:
  the pending private key is still on the host, but the Control Plane no longer accepts the old
  key. This is deliberately a bounded failure instead of an indefinite dual-key grace period.

The key file is replaced atomically through a 0600 temporary file, `fsync` and `rename`. Expired
predecessors are pruned on the next write.

### Revocation

Revoking an identity marks the identity `revoked` and marks **every** key in its history revoked,
including a superseded key still inside its overlap window. The request-signature verifier and the
signed-authorization verifier re-read the identity and key history on every call; there is no
authorization cache, so revocation takes effect on the next request. A revoked identity cannot
rotate a key.

A node may enroll a new identity only after the previous identity is revoked. The revoked identity
and its history remain for audit.

## Control Plane storage

Migration `0009_identity_key_lifecycle.sql` is additive:

- `agent_identity_keys.overlap_until` bounds the superseded-key verifier window.
- `agent_key_rotations` binds an Idempotency-Key to the accepted new fingerprint. The same key
  with the same new key replays the result; a different new key is an `idempotency_conflict`.
- `agent_authorization_nonces` has a composite primary key `(agent_id, nonce)`. The insert itself
  is the replay check, so two concurrent requests cannot both consume the same nonce.
- Expired nonce rows are pruned on the next consume attempt.

The Control Plane never stores a private key, a seed, a bootstrap token plaintext or a raw session
credential. Public keys and fingerprints are non-secret metadata.

## Signed operation authorization

An Agent operation carries a short-lived envelope and a separate ML-DSA-65 signature. The envelope
contains:

| Field | Purpose |
|---|---|
| `agent_id`, `node_id` | Identity and node binding |
| `target` | Stable resource identifier |
| `operation` | Fixed typed operation name, never a shell command |
| `parameters_hash` | SHA-256 over canonical JSON parameters |
| `plan_fingerprint` | Approved immutable plan binding, when the operation has a plan |
| `issued_at`, `not_before`, `expires_at` | Short validity window (maximum five minutes) |
| `nonce` | Single-use replay identifier |
| `key_fingerprint` | Optional explicit signing key; when present the verifier must not fall back |

The canonical bytes are deterministic JSON in declaration order. The verifier enforces:

1. Required fields, a nonce between 16 and 128 characters, and an authorization validity of at
   most five minutes.
2. The envelope is inside `not_before`/`expires_at` plus a 30-second clock-skew allowance.
3. The expected target, operation and parameter digest match. A different target, parameter set,
   plan fingerprint or node is rejected even when the signature itself is valid.
4. The Agent identity is `active`, the signed node is the identity's node, and the signing key was
   created no later than the authorization.
5. The signing key is active or superseded inside its overlap window. A revoked key is never
   accepted.
6. The nonce has never been recorded for that Agent. The nonce is consumed only after the
   signature verifies, so a forged envelope cannot burn a valid Agent's nonce.

A rotation proof and an operation authorization use different signing contexts. A signature made
for one purpose does not verify for the other.

## TLS policy

The Agent is the TLS client; the public reverse proxy terminates TLS. The Agent cannot disable
certificate verification, and there is no CLI flag, environment variable or configuration field
that sets `InsecureSkipVerify`.

| Mode | Minimum version | Offered groups | Behaviour when the peer is not hybrid |
|---|---|---|---|
| `strict` | TLS 1.3 | X25519MLKEM768 only | Handshake fails explicitly |
| `fallback` (default) | TLS 1.2 | X25519MLKEM768, X25519, P-256 | Handshake succeeds on a classical group; the negotiated result is observable and must be documented as a compatibility exception |

Both modes verify the certificate chain after the handshake. A server certificate that is not
trusted fails in both modes.

### Compatibility matrix

| Path | Strict | Fallback |
|---|---|---|
| Go 1.27 `crypto/tls` client and server | Supported; automated test negotiates X25519MLKEM768 | Supported |
| Reverse proxy with TLS 1.3 and X25519MLKEM768 | Supported | Supported |
| Reverse proxy with TLS 1.3 but no hybrid group | Fails by design | Supported with a classical TLS 1.3 group |
| Legacy TLS 1.2 endpoint | Fails | Supported; record the exception and upgrade |
| Untrusted certificate | Fails | Fails |

`fallback` is the default because a proxy's group support is outside the Agent's control. A
deployment that requires post-quantum key exchange must select `--tls-mode strict` on both
`fleetops-agent enroll` and the long-running Agent, and verify the proxy's TLS 1.3 group list.

## Audit events

The Control Plane appends these actions through the audit interface in the same transaction as the
state change:

| Action | Trigger |
|---|---|
| `agent.identity.enrolled` | A one-time enrollment is consumed and the identity becomes active |
| `agent.identity.key_rotated` | A rotation supersedes the old key and activates the new key |
| `agent.identity.revoked` | An identity and all of its keys are revoked |

Audit detail contains ids, algorithms and fingerprints. It never contains a private key, seed,
bootstrap token or raw signature. The records are written through the audit repository; the
redaction pipeline owned by #33 is the single place that may add further filtering.

## What is intentionally left to later Issues

- mTLS client certificates and the reserved `agent_identities.mtls_certificate_fingerprint`.
- Hardware-backed keys, TPM sealing and attestation.
- Control Plane signing keys and signed audit checkpoints (#33).
- Operation authorization consumption by the plan/approval/task pipeline (#42/#43/#20); #30
  publishes the verifier and its tests, not a parallel execution path.
- Reverse-proxy configuration samples. The proxy is deployment-owned; this Issue records the
  compatibility semantics and tests the client policy rather than shipping one vendor's config.
