# Bootstrap and Agent Enrollment (Issue #9)

This page documents the one-time Agent registration path and the boundary with the later
cryptographic key lifecycle. Normative sources remain Issue #1, `docs/ARCHITECTURE.md`,
`docs/SECURITY-INVARIANTS.md` and the frozen OpenAPI contract.

## What this Issue delivers

- A pending node draft can be created by an authorized operator.
- A node-bound bootstrap token is issued with a default 15-minute lifetime (60 seconds to
  24 hours, as the contract permits). It is returned once and stored only as a SHA-256 hash.
- Reissuing a token revokes every still-issued token for that node in the same transaction,
  so a node has at most one usable bootstrap at a time.
- `POST /api/v1/agent/enroll` consumes the token atomically, creates and activates one Agent
  identity, and moves a pending node to `active`.
- An unused token can be revoked from the Web dialog. Revocation is idempotent; a consumed or
  expired token cannot be revoked.
- The Agent generates an ML-DSA-65 key locally, keeps the private seed in a 0600 file, and sends
  only the public key. The Control Plane stores the public key, a SHA-256 fingerprint and the
  owning user; the identity row reserves an mTLS certificate fingerprint for the later mTLS path.
- Re-running enrollment keeps the existing identity and key and does not consume another token.

Issue #30 completes the post-enrollment lifecycle: signed operation authorization, automatic key
rotation with a short dual-key overlap, immediate key revocation and the strict/fallback hybrid TLS
policy. See [IDENTITY.md](IDENTITY.md). mTLS client certificates, hardware-backed keys and
attestation remain later work.

Issue #16 adds the first consumer of the enrolled key: the Agent signs its telemetry,
inventory and configuration requests. The OpenAPI `agentSignature` scheme fixes the covered
fields (method, path, body digest, timestamp and nonce) but not their header names. The
current transport uses `X-FleetOps-Agent-Id`, `X-FleetOps-Agent-Timestamp`,
`X-FleetOps-Agent-Nonce` and `X-FleetOps-Agent-Signature`; the Control Plane verifies the
signature against the stored public key, requires an active identity and rejects a replayed
nonce inside a five-minute window. This transport is deliberately narrow: it grants only the
Agent's own node-scoped telemetry and configuration reads. #30 keeps the header names and
verifies against the active or overlapping key history without changing enrollment or the key
format.

## Token handling invariants

The bootstrap token is secret material. It must never appear in:

- a URL or query string,
- access logs, request logs or audit payloads,
- shell history or process arguments,
- an ordinary log line or error message,
- the database in plaintext.

The Agent accepts the token from stdin or a file whose mode is `0600`; there is deliberately no
`--token` flag. It sends the token in the JSON request body and in the `Authorization: Bearer`
header. The Control Plane stores only `sha256(token)` and never logs the request body.

A creation response is returned once. The service keeps a bounded, five-minute in-process cache
so a retry with the same `Idempotency-Key` and body can receive the same token after a lost
response. After that window, or after a restart, a replay fails with `409 idempotency_conflict`
instead of persisting or reconstructing the token. This is a deliberate trade-off: keeping the
plaintext durable would turn a database leak into a token replay.

## API surface

| Method and path | Auth | Purpose |
|---|---|---|
| `POST /api/v1/nodes` | session, `fleet.operate` | Create a `pending` node draft |
| `POST /api/v1/agents/enrollments` | session, `fleet.operate` | Issue/rotate a one-time token |
| `POST /api/v1/agents/enrollments/{enrollmentId}/revoke` | session, `fleet.operate` | Revoke an unused token |
| `POST /api/v1/agent/enroll` | bootstrap token | Consume the token and activate the identity |

Both the request body and the `Authorization` header may carry the token for enrollment. If both
are present they must match. Unknown, expired, consumed and revoked tokens all fail without
revealing which condition applies beyond the stable `401`/`409` distinction.

`Enrollment` moves only `issued -> consumed | expired | revoked`. An issued token is expired by a
consume attempt after its deadline; the record is retained for audit. A reissued token is a new
row; the old row is revoked rather than edited back to `issued`.

## Agent install and enrollment

The Agent binary is fetched from a versioned HTTPS artifact and verified before installation:

```sh
# Verify and install one published version; HTTPS verification is always on.
sudo deploy/fetch-agent.sh \
  --base-url https://downloads.example.com/fleetops \
  --version v1.2.3 --arch amd64 \
  --dest /usr/local/bin/fleetops-agent

sudo deploy/systemd/install.sh /usr/local/bin/fleetops-agent
```

The fetch script requires a matching `SHA256SUMS.txt` entry and has no insecure-skip-verify
flag. Plain HTTP is accepted only for `localhost`/`127.0.0.1`/`::1` when
`FLEETOPS_ALLOW_LOOPBACK_HTTP=1` is explicitly set for a CI or packaging test.

Enrollment itself is explicit:

```sh
# Preferred: write the token to a mode-0600 file, or pipe it on stdin.
sudo -u fleetops-agent sh -c 'umask 077; cat > /run/fleetops-bootstrap'
sudo -u fleetops-agent /usr/local/bin/fleetops-agent enroll \
  --server https://fleetops.example.com \
  --token-file /run/fleetops-bootstrap \
  --data-dir /var/lib/fleetops-agent

# Or: printf '%s\n' "$TOKEN" | fleetops-agent enroll --server ... --data-dir ...
```

`fleetops-agent enroll --dry-run --server ...` performs only the OS, architecture, root/systemd,
install-directory, TLS and clock checks. It does not read a token or create a key.

The preflight checks Linux, amd64/arm64, hostname, systemd presence, the state directory mode,
a maximum five-minute clock difference from the Control Plane's `Date`, and TLS verification.
Clock skew is fatal because a bootstrap token can expire before the request arrives. The
clock check calls the public `/api/v1/health/live` probe, which the Control Plane mounts
before setup; the probe never exposes storage paths or secrets.

## Failure recovery

| Symptom | Meaning | Recovery |
|---|---|---|
| `401` on enroll | token unknown or malformed | Do not retry the same secret; issue a new token |
| `409` on enroll | token consumed, expired or revoked | Issue a new token; if the Agent already enrolled, do not replace its identity |
| Lost create response, same process | bounded replay cache still valid | Retry with the same `Idempotency-Key` |
| Lost create response, after restart | plaintext cannot be recovered | Issue a new enrollment; the old token is revoked automatically |
| Agent crashed mid-enrollment | key file may exist but no identity | Re-run `enroll` with a valid token; the same key is reused |
| Agent already enrolled | identity exists in local state | Re-running is a no-op; revoke the identity in the Web UI before re-enrolling |
| Token revoked in Web | unused token is terminal | Issue a new token |
| Node retired | no enrollment is accepted | Create a new node; node IDs are never reused |

Re-enrollment after revocation is allowed: the old identity is terminal, the node remains active,
and a new identity is created. The private key file is never overwritten by re-running the
installer or `enroll`.

Uninstall/reinstall: stop the unit, remove `/var/lib/fleetops-agent` and
`/usr/local/bin/fleetops-agent` only after revoking the identity in the Web UI. Keeping the old
database or key file while creating a new identity is unsupported and is reported as an existing
enrollment.

## Identity and #30 boundary

| Concern | Current implementation | Later work |
|---|---|---|
| Algorithm | ML-DSA-65 via Go `crypto/mldsa` | Hardware/sealed key providers behind `identity.Provider` |
| Private key | 0600 file in the Agent data directory, atomically rotated with a pending key | TPM/KMS-backed key lifecycle |
| Public metadata | `agent_identities.public_key`, fingerprint, `agent_identity_keys` history and overlap deadline | Attestation and mTLS certificate metadata |
| Reserved field | `agent_identities.mtls_certificate_fingerprint` | Written by the later mTLS path |
| Signed authorization | `identity.SignedAuthorization` + `Signer`/`MLDSA65Verifier`, verified by `agents.Service.VerifySignedAuthorization` | Consumed by the plan/approval/task pipeline (#42/#43/#20) |
| Rotation | `RotateCredential` with proof of possession and a five-minute overlap | — |

No component implements Ed25519, a token-only device identity or a second private-key store.
The enrollment payload already has `key_algorithm` and `public_key`, so a future key provider can
change behind the same API. The extra public-key columns are additive and ignored by the REST DTO,
which continues to expose only the non-secret fingerprint.

## Verification

The `bootstrap` required check runs:

```sh
make bootstrap-verify
```

It covers issuance, hash-only lookup, atomic consumption, replay, expiry, concurrent consumption,
reissue, revocation, re-enrollment, cross-node binding, idempotency, invalid public keys,
authorization negatives, the Agent key file and the Agent preflight/HTTP client. The composed
HTTP + service + SQLite path is also the `e2e/enrollment-bootstrap` integration-harness case.
`cross-build` proves both architectures, and the `bootstrap` job additionally verifies the
versioned artifact and `SHA256SUMS.txt` path against a loopback HTTP server.

Real VPS, physical ARM hardware, production credentials and manual deployment are not required
and are not merge blockers.
