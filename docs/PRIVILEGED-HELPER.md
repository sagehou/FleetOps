# Restricted privileged helper (Issue #52)

This page records the privilege boundary the restricted helper implements, what it refuses, how
it is installed and how the Agent behaves when it is missing. The normative sources remain
Issue #1, [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md),
[OPERATIONS.md](OPERATIONS.md) and [APPROVALS.md](APPROVALS.md). This page explains the
implementation and, just as importantly, what it does **not** do.

## What it is

`fleetops-helper` is a separate program, started by its own root-owned systemd unit, that only
performs a closed set of typed lifecycle operations on behalf of one pinned Agent identity:

| Operation | Target | What the helper runs |
|---|---|---|
| `docker.container.start` | `container` | one fixed `POST /containers/{id}/start` |
| `docker.container.stop` | `container` | one fixed `POST /containers/{id}/stop` |
| `docker.container.restart` | `container` | one fixed `POST /containers/{id}/restart` |
| `systemd.unit.start` | `systemd_unit` | `systemctl start --no-ask-password -- <unit>` |
| `systemd.unit.stop` | `systemd_unit` | `systemctl stop --no-ask-password -- <unit>` |
| `systemd.unit.restart` | `systemd_unit` | `systemctl restart --no-ask-password -- <unit>` |
| `systemd.unit.enable` | `systemd_unit` | `systemctl enable --no-ask-password -- <unit>` |
| `systemd.unit.disable` | `systemd_unit` | `systemctl disable --no-ask-password -- <unit>` |
| `systemd.unit.mask` | `systemd_unit` | `systemctl mask --no-ask-password -- <unit>` |
| `systemd.unit.unmask` | `systemd_unit` | `systemctl unmask --no-ask-password -- <unit>` |
| `systemd.daemon.reload` | `systemd_unit` | `systemctl daemon-reload` (the unit is a validated plan target, not an operand) |
| `systemd.unit.dropin.apply` | `systemd_unit` | the fixed transactional drop-in writer; no path and no command in the request |

The helper executes through the same fixed adapters Issue #21 introduced — `internal/agent/docker`
issues one pinned Engine endpoint per verb and `internal/host/systemd` runs one fixed argv inside a
registered scope — so there are not two mutation implementations to drift apart. What changes is
*who* runs them.

The Agent stays unprivileged. Starting the helper does not widen the Agent: it grants the helper
the ability to perform these catalogued operations for the one Agent identity the operator pinned.

## What it is not

- It is **not** an approval authority. It has no plan store and no Control Plane connection, so it
  cannot verify that a plan was approved. It proves *who* asked, *what exactly* was asked, that the
  target is allowed, and that the plan content it executes is the content the task published: it
  recomputes the plan binding digest from the signed projection and refuses a mismatch. The
  approval itself is enforced by the Control Plane (#25/#43), which also re-verifies the approved
  plan fingerprint and the impact analysis before it creates the task (#42).
- It is **not** a general command runner. The request type has no field for a command, an argv
  slice, a path or an environment variable, and the decoder rejects unknown fields. A request that
  tries to carry one is a decode failure, not a policy decision.
- It is **not** a package-manager executor. Package upgrades stay in the Agent's own executor
  (#26) in this release; a `package.*` operation is not in the helper catalogue and is refused.
- It does **not** replace the Agent's read-only observation. The Agent still resolves an approved
  Resource ID against its own container/unit observation, and the helper re-checks the concrete
  target on its own.

## Running identity, files and IPC

| Concern | Value | Why |
|---|---|---|
| Process owner | `root` (`User=root` in the unit) | `systemctl` and the Docker socket are the privileged surfaces; the helper is the component that holds them. |
| Binary | `/usr/local/bin/fleetops-helper`, `root:root 0755` | Only root can replace it. |
| Socket | `/run/fleetops-helper/helper.sock`, mode `0660` | The kernel refuses a connection from an account outside the owning group before any protocol work happens. |
| Socket group | `fleetops-agent` (the Agent's group) | Only the Agent account can open the socket. |
| Pinned key file | `/etc/fleetops-helper/agent.pub`, `root:root 0644` | The helper never trusts a key a request supplies. It re-reads the file when it changes, so a revocation is effective on the next call. |
| Audit journal | `/var/log/fleetops-helper/audit.jsonl`, `0600`, fsynced per record | The helper's own evidence; append-only and rotated at a size bound. |
| Replay state | `/var/log/fleetops-helper/audit.jsonl.replay` and `audit.jsonl.confirmations`, 0700 | Nonce markers persist across restarts and journal rotation and are expiry-pruned; consumed confirmation-id markers persist across restarts and journal rotation and are never pruned. |

Two independent gates protect every call:

1. **Peer credentials.** `SO_PEERCRED` on the accepted Unix connection gives the kernel-attested
   uid/gid/pid of the caller. A uid outside `-agent-uid` is refused before the request is read.
2. **ML-DSA-65 signature.** The request is signed with the Agent identity key over a canonical
   document under the `fleetops-privileged-helper-v1` context. The helper verifies it with the
   pinned public key named by `key_fingerprint`. A signature made for the Control Plane does not
   verify here, and vice versa.

The request is one length-prefixed JSON frame (64 KiB request bound, 8 KiB response bound); one
request per connection. The protocol version is 5: version 2 added the signed plan projection the
helper re-binds, version 3 added the frozen impact digest and the plan binding digest it is bound
through, version 4 added the administrative verbs and the bounded drop-in envelope (file name,
content, revision, expected before digest), and version 5 requires the short-lived single-use
Control Plane write confirmation (id, binding digest, expiry, attempt, fixed sub-operation and
complete resource set). The envelope has no path field; the helper derives
`<root>/<unit>.d/<name>` and refuses a symlink or traversal.

## What every request must prove

The helper refuses, with a stable machine reason code, a request whose:

- **protocol version** is not the one this build speaks (`protocol_version_unsupported`), so an
  upgraded helper and an old Agent fail closed;
- **caller** is not the configured uid, agent id, node id or pinned key
  (`unauthorized_caller`, `unknown_agent`, `signature_invalid`);
- **validity window** is over, not started, or longer than five minutes
  (`authorization_expired`);
- **nonce** was already accepted (`nonce_replayed`) — the reservation is atomic, so two concurrent
  copies cannot both win;
- **operation** is not in the catalogue (`operation_not_allowed`);
- **target** is not syntactically usable (`target_invalid`), is outside the helper's allowlist
  (`target_not_allowed`) or is on the built-in/configured denylist (`target_protected`);
- **approved Resource identity** is not the one the helper derives from the concrete target
  (`binding_mismatch`);
- **parameter digest** does not cover exactly the declared parameter schema
  (`parameter_mismatch`);
- **plan fingerprint** is missing or not a canonical `sha256:` digest
  (`plan_fingerprint_invalid`);
- **plan binding** does not cover the plan content the request carries, or the projection is
  missing a field the digest covers — including the impact digest
  (`plan_fingerprint_mismatch`, `plan_content_mismatch`).

The resource-identity check is the one that closes the "approved identity, different object" gap:
the Agent sends the approved Resource ID and the concrete object (a container id or a unit name),
and the helper recomputes `resourceid.Container(node, id)` / `resourceid.Unit(node, name)` itself.
An approved identity therefore cannot be pointed at another object, even by a correctly signing
caller.

For containers the helper also resolves the container id to the name the Engine reports and
applies the denylist to that name. A caller cannot protect-then-swap by claiming a different
display name.

### The plan binding is recomputed, not recorded

The approved fingerprint hashes the impact snapshot body, so nothing that does not hold the body
can recompute it — and the snapshot stays on the Control Plane. What travels instead is its
`domain.ImpactSnapshotDigest` plus `domain.PlanBindingDigest`: the same canonical plan document with
the snapshot represented by that digest. The claim publishes both beside the plan fingerprint, and
the helper recomputes the binding from the signed projection:

- the parameter names come from the operation catalogue, not from the caller;
- each step's reversibility comes from the shared operation classifier;
- the approval requirement follows the declared risk, so it cannot be claimed independently;
- the risk must be at least the floor the operations and targets justify — a frozen analysis can
  only raise it (a partial snapshot or a large direct set), never lower it;
- the plan type, targets and steps come from the projection, and the impact digest is the one the
  task published.

Every field the digest covers must be present; a missing risk, target scope, step identity,
parameter hash, failure policy, impact digest or binding digest is a refusal, never a default
filled in by the helper. `domain.PlanBindingDigestFor` then recomputes the digest, and a
disagreement is a refusal with `plan_fingerprint_mismatch` (the content cannot describe the
request: `plan_content_mismatch`). `TestHelperPlanFingerprintMatchesThePlanService` pins the
derivation against the real domain function, so a drift between the two is a red test rather than a
silently refused operation.

### What the binding proves, and what it does not

The helper proves that **the content it is about to execute is the content the task bound**: the
targets, steps, parameter hashes, risk and impact digest are the ones the Control Plane published,
and none of them can be swapped without changing the recomputed digest. It does not prove that the
plan was approved, and it does not by itself prove the snapshot is fresh: the Control Plane
re-verifies the approved fingerprint, the approval binding, the target resolution and the impact
analysis at submission (`revalidatePlanForExecution`, #42), which is the only place the snapshot is
available. The two halves are complementary — the Control Plane owns approval and freshness, the
helper owns "this is that plan, executed against this target by this Agent".

Because the helper has no Resource Graph it can never re-derive the impact itself; the impact digest
is what ties the execution to the analysis the approval covered.

## Target policy

A capability is enabled only when its allowlist is non-empty. Both lists accept globs with a
literal prefix; a catch-all (`*`, `*.service`) is refused at start-up, and a pattern may not start
with `-`, carry a path separator, a traversal segment or whitespace.

```
fleetops-helper \
  -agent-uid 997 -agent-id 0b0a… -node-id 3f2c… \
  -agent-key-file /etc/fleetops-helper/agent.pub \
  -allow-unit 'nginx.*,certbot.timer' \
  -allow-container 'app-*'
```

The built-in floor from `internal/domain` always applies and cannot be removed:
`systemd-*`, `fleetops-*`, Docker/containerd, SSH, the system bus, networking and audit/log units;
`fleetops-*`, `kube-*` and `systemd-*` containers. `-deny-unit` and `-deny-container` add names.

## Execution bounds

| Bound | Default | Why |
|---|---|---|
| Operation timeout | 2m, ceiling 10m | A hung Engine or `systemctl` must not pin a worker forever. A timeout is reported as **uncertain**, because the side effect may have landed. |
| Drop-in content | 16 KiB, UTF-8, no NUL | The exact approved body is hashed before the write; `systemd-analyze verify` runs on staged bytes in a 0700 temporary directory. |
| Concurrency | 4 | A caller that arrives at the bound is refused (`helper_busy`) rather than queued behind an unbounded wait. |
| Detail | 512 bytes, single line | Host output is untrusted external data; it never becomes a multi-line log injection or an unbounded journal record. |
| Request frame | 64 KiB | A peer cannot make the helper allocate without bound. |
| Response frame | 8 KiB | The helper cannot answer with more than the caller agreed to read. |
| Nonce markers | 8192 entries, expiry-pruned | Refuses new reservations at capacity to protect unexpired nonces. |
| Confirmation markers | 8192 entries, never pruned | Refuses new reservations at capacity rather than evicting a consumed confirmation id. |

## Audit

Every attempt — accepted, refused, executed, failed or uncertain — appends one JSON line to the
journal:

```
occurred_at, audit_id, phase, outcome, reason_code, detail,
request_id, task_id, step_id, attempt, sub_operation,
confirmation_id, confirmation_binding_digest, confirmation_expires_at,
plan_fingerprint, plan_binding_digest,
impact_digest, impact_graph_version, parameters_hash,
peer_uid, peer_gid, peer_pid, agent_id, node_id, key_fingerprint,
operation, target_kind, target_id, target_name, resource_id,
nonce_sha256, request_sha256, duration_ms, helper_version
```

Two orderings are deliberate:

1. The `accepted` record is written **before** the host call. A helper that cannot record the
   decision refuses the operation (`audit_unavailable`); no privileged side effect happens without
   a durable trace.
2. The journal is append-only and fsynced per record; it is rotated at a size bound to
   `audit.jsonl.1` rather than rewritten.

The authoritative audit chain remains the Control Plane's (#33). The task transition is recorded
there, and the helper journal joins on `task_id`, `request_id`, `plan_fingerprint` and
`plan_binding_digest`.

### Signed invocation replay across Linux restarts (#291)

The production file journal reserves each host invocation in a private
`audit.jsonl.replay` directory next to the configured journal. Keep this
directory on the same local persistent volume, owned by the helper (0700).
Do not rotate, remove or restore it separately. A marker contains only the
nonce digest and the last valid instant including clock tolerance. Directory
locking serializes overlapping helpers. The helper syncs the marker and
directory before the accepted audit and rechecks validity before execution.
A crash can consume a nonce without executing the operation. If the operation
may have started, reconcile the outcome before taking any further action.

The directory holds at most 8192 markers. Each admission prunes expired
entries. Full, malformed or unavailable replay state prevents execution.
Journal rotation leaves markers intact. During the first upgrade or a loss
of replay state, stop senders and wait out the maximum signed validity plus
both clock tolerances before accepting requests again. Use a reliable UTC
clock. The in-memory test sink has no restart guarantee.

This protects the same signed invocation. An Agent can sign another request
with a fresh nonce. Protocol version 5 additionally requires the short-lived
single-use permit issued by the Control Plane through
`POST /api/v1/agent/tasks/{taskId}/steps/{stepId}/confirm`; a version-4 or
unbound request is refused. The request carries the confirmation id, binding
digest, expiry, attempt, fixed sub-operation and complete resource set; the
helper recomputes the canonical binding, checks the expiry before and after
observation, and consumes the confirmation id in its own root-owned marker
directory before the accepted audit. The marker survives restart, concurrency
and journal rotation and is never pruned, so the same confirmation id cannot
be reused even with a fresh nonce or expiry; reaching the directory bound fails
closed. Accepted, result and refusal records carry the
confirmation id and binding so they join the Control Plane's
`task.write_confirmed` audit. The Agent persists the permit before calling the
helper and refuses on a refused, expired, mismatched or lost response with zero
helper calls. `-task-polling` stays off by default; production rollout remains
a separate owner decision. Revocation committed first must deny confirmation.
An already issued permission has a bounded start window for one operation. An
unknown outcome requires manual reconciliation.

## Relationship to the Agent

The Agent's controlled-operation executor (#21) calls a lifecycle adapter. With a helper
configured, that adapter is the helper client, so the plan, task and audit contracts do not change.
The executor attaches the approved binding (task id, step id, plan fingerprint, approved Resource
ID) to each call; the helper client refuses a call without one, so a privileged mutation can never
be anonymous.

`-privileged-helper-mode` decides what happens when the helper is missing:

| Mode | Start-up | A call that fails | What it means |
|---|---|---|---|
| `off` (no `-privileged-helper`) | The Agent keeps its own adapters. | — | The pre-#52 behaviour. |
| `required` (default with a socket) | The signed handshake must succeed, otherwise the Agent refuses to start. | Reported as a definite failure; never retried with another privilege. | The Agent has no privileged path of its own. `-docker-operations`/`-systemd-operations` are refused as contradictory. |
| `preferred` | The helper is used when the handshake succeeds; otherwise the Agent keeps the adapters it was configured with, and says so in the log and in `Runtime.PrivilegedHelperStatus()`. | Reported as a definite failure; never retried locally. | A deliberate downgrade to the Agent's *own* (lower) privilege. |

There is no mode in which the Agent gains privilege: the helper is the privilege, and only the
helper performs the mutation. A mid-task helper failure is never retried through another path —
switching privilege source between two steps of one approved batch would make the task result
ambiguous.

`preferred` decides once, at start-up. That is why the handshake exists: a wrong pinned key, a
protocol mismatch or a stopped helper is reported then, instead of on the first approved task.

The decision is readable, not only logged: `Runtime.PrivilegedHelperStatus()` returns
`HelperStatus{Configured, Mode, Socket, Connected, HelperVersion, Operations, Fallback, Error}`.
The rule that `required` forbids the Agent's own lifecycle adapters is enforced by the runtime
constructor, not by the CLI, so an embedding caller through `agent.Options` cannot configure a
required helper and silently execute locally.

The Agent also narrows the capabilities it advertises to what the helper reports: an Agent whose
helper serves only unit operations does not claim container lifecycle work.

## Install and upgrade

```sh
# 1. Account and layout (the group is shared with the Agent).
install -d -m 0750 -o root -g fleetops-agent /etc/fleetops-helper /var/log/fleetops-helper
install -d -m 0755 -o root -g root          /run/fleetops-helper

# 2. Binary from the GitHub Actions artifact (never build on the host).
install -m 0755 -o root -g root fleetops-helper /usr/local/bin/fleetops-helper

# 3. Pin the Agent public key (base64url, one per line; list both keys during a rotation).
install -m 0644 -o root -g root agent.pub /etc/fleetops-helper/agent.pub

# 4. Unit and start.
install -m 0644 -o root -g root deploy/systemd/fleetops-helper.service \
  /etc/systemd/system/fleetops-helper.service
systemctl daemon-reload
systemctl enable --now fleetops-helper.service
/usr/local/bin/fleetops-helper -check -socket /run/fleetops-helper/helper.sock …   # prints the served catalogue
```

The unit runs `ExecStartPost=fleetops-helper -check …`, so a helper that would serve nothing, or
that cannot open its journal, fails the start instead of looking healthy.

**Upgrade.** Stop the Agent first (or set `-privileged-helper-mode=preferred`), stop the helper,
replace the binary, start the helper, then the Agent. The socket is recreated; an Agent call that
was in flight during the restart is reported as `unknown`, never retried.

**Key rotation and revocation (#30).** Edit `agent.pub`: add the new public key while the old one
is still listed, let the Agent rotate, then remove the old key. No restart is needed — the helper
re-reads the file when its modification time or size changes, and the next call is verified against
the new set. Removing the last key makes the store unusable, which denies every call rather than
trusting nobody silently. A key that was removed is refused on the next request, and the refusal is
journalled.

## Limits and remaining work

- **Compose service operations** are not routed through the helper: the Agent expands an approved
  service target into per-container calls whose approved identity is the *service*, and the helper
  binds each call to the identity of the object it actually mutates. In `required` mode a Compose
  step is refused (`denied`) rather than mis-bound. Compose lifecycle in helper mode is future
  work.
- **Upgrade operations are refused by the catalogue.** The #21 catalogue has no container or unit
  `upgrade` verb, and the contract's only upgrade operation is `package.upgrade` (#26). A package
  plan carries an impact snapshot (and a batch digest over the observed updates) that a task
  cannot reconstruct, so the helper cannot re-fingerprint it and will not execute it. The refusal
  is a tested property (`TestHelperRejectsAnUpgradeOperationOutsideTheCatalogue`) with an audit
  record, not an omission. Routing package upgrades through the helper needs the plan snapshot to
  reach the Agent first (#42's execution binding) and is a #26/#52 follow-up.
- **Uncertain outcomes** are reported, never resolved: reconciliation stays #43's work.
- **The plan binding digest is recomputed from the signed projection, not re-approved.** The helper
  has no Control Plane connection by design; it rebuilds the canonical plan and recomputes
  `PlanBindingDigest`, not `PlanFingerprint`. Both digests share one canonical writer: the
  fingerprint hashes the impact snapshot body, while the binding digest hashes the published
  `impact_digest` in its place, so they cannot drift in field order or encoding. The helper proves
  the content matches the binding, while the Control Plane (#25) and the Agent preflight (#21)
  remain the approval authorities.
- **A plan with a frozen impact snapshot is bound by its digest.** The projection carries the
  `impact_digest` the Control Plane published, so the helper can substitute it into the rebuild and
  compare the result with `PlanBindingDigest`; a plan with a populated snapshot is therefore
  bindable rather than refused. A missing `impact_digest`, or a digest that does not match, is
  refused. The claimed risk is checked against the floor the plan content alone justifies — a frozen
  analysis can only raise it, never lower it — so a raise is accepted as part of the binding.
  Freshness and the execution-time approval revalidation stay with the Control Plane (#42), not the
  helper.
- **The helper does not observe for the Agent.** Read-only container/unit observation is still the
  Agent's own adapter; in helper mode the Agent needs read access, not mutation access.

## Verification

`make helper-verify` runs the protocol, plan-fingerprint, authorization, key-reload, policy,
client, node-adapter and Agent-wiring tests with the race detector, and asserts each of the 74
named acceptance tests ran. CI runs it as the
`helper` job, re-checks the verified count, and separately greps the shipped helper packages for an
execution surface. Socket tests use a private Unix socket in a temporary directory, a real
ML-DSA-65 key and a fake host: no test needs root, a live `systemctl`, a Docker daemon or a
privileged runner.
