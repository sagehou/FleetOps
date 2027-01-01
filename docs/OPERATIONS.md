# Controlled Docker and systemd operations (Issue #21)

This page records the first host-mutating capability: a fixed set of container, Compose service
and systemd unit lifecycle operations executed through the plan/approval/task pipeline. The
normative sources remain Issue #1, [ARCHITECTURE.md](ARCHITECTURE.md),
[SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md), [APPROVALS.md](APPROVALS.md) and
[TASK-ENGINE.md](TASK-ENGINE.md). This page explains how the implementation satisfies them and
which parts another Issue still owns.

## Scope

Delivered:

- `internal/domain/operations.go` — the closed operation catalogue. An operation name is a fixed
  value, not a command. Each entry names exactly one target resource kind and the declared
  reversibility.
- `internal/controlplane/operations` — the application service that validates an operation, its
  node and its observed resources, then calls the same `PlanService.CreatePlan` and
  `PlanService.SubmitTask` REST uses.
- `internal/agent/operation_executor.go` — the Agent-side executor. It resolves the approved
  Resource IDs against its own current observation, invokes one typed adapter method per step,
  verifies the post-condition by reading state again, and reports the structured outcome.
- `internal/agent/docker/lifecycle.go` — fixed `POST /containers/{id}/start|stop|restart`.
- `internal/host/systemd/lifecycle.go` — fixed `systemctl start|stop|restart -- unit` inside the
  registered unit scope.
- Four MCP tools and one capability-grant operation. See the sections below.

Deliberately **not** delivered:

| Concern | Owner |
|---|---|
| Resource Graph traversal and a populated impact snapshot | #40/#41/#42 |
| MFA step-up policy beyond the existing approval window | #43 |
| Unknown-outcome reconciliation workflow and evidence package | #43 |
| Compose service lifecycle through the restricted privileged helper | #52 follow-up (see below) |
| Full systemd management: enable/disable, drop-ins, protected workflows | #54 — see [SYSTEMD-ADMIN.md](SYSTEMD-ADMIN.md) |
| Compose file editing, image updates, Watchtower replacement | out of scope for the release |
| A REST route for granting a mutating capability | #3 contract extension (see "Capability grant") |

## Operation catalogue

The catalogue is the complete list of mutating verbs this release speaks.

| Operation | Target kind | Risk floor | Reverse action declared |
|---|---|---|---|
| `docker.container.start` | `container` | medium | yes |
| `docker.container.stop` | `container` | medium | yes |
| `docker.container.restart` | `container` | medium | yes |
| `compose.service.start` | `compose_service` | medium | yes |
| `compose.service.stop` | `compose_service` | medium | yes |
| `compose.service.restart` | `compose_service` | medium | yes |
| `systemd.unit.start` | `systemd_unit` | medium | yes |
| `systemd.unit.stop` | `systemd_unit` | medium | yes |
| `systemd.unit.restart` | `systemd_unit` | medium | yes |
| `systemd.unit.enable` | `systemd_unit` | medium | yes |
| `systemd.unit.disable` | `systemd_unit` | medium | yes |
| `systemd.unit.mask` | `systemd_unit` | medium | yes |
| `systemd.unit.unmask` | `systemd_unit` | medium | yes |
| `systemd.daemon.reload` | `systemd_unit` | medium | yes |
| `systemd.unit.dropin.apply` | `systemd_unit` | high | yes (approved before/after digest and `.bak`) |

The explicit names are the only spellings in the catalogue. A shorter name such as
`systemd.restart` is still a well-formed operation for the generic plan classifier, but it is not
a controlled operation: the executor refuses it and the plan-validation layer does not treat it as
one. An operation outside the catalogue is refused before a plan exists. There is no `exec`, no
arbitrary Engine path, no arbitrary `systemctl` verb and no shell.

Risk is not supplied by a caller. `domain.AssessRisk` derives the level from the operation class
and the target set; a broad target or a large batch raises it. A medium-or-higher plan always
requires an approval, so every operation in this catalogue is human-gated.

## Target identity

A plan targets observed resources, not a textual description. The catalogue also declares the
step parameter schema: a controlled step may declare only `resource_id`, it is required, its value
must be a bounded resource identifier, and it must equal the target at the same step position.

1. The caller supplies the node and one or more stable Resource IDs (up to 10).
2. The service reads each resource from the current inventory and requires that it exists, belongs
   to the named node, and has the operation's target kind.
3. The plan targets are the node plus every resource; the fingerprint covers all of them.
4. Every step carries `resource_id` as its declared parameter. The plan service validates the
   raw value against the catalogue schema and against the target at the same position; only the
   canonical hash is stored, and the Agent recomputes that hash locally before executing.

The Agent does not receive a container ID or unit name in the task. It lists its current
containers/units, derives the same stable Resource ID with `internal/resourceid`, and mutates only
an exact match. A stale plan therefore cannot hit a renamed object that reused a display name, and
a resource that disappeared is a preflight refusal rather than a best-effort miss.

A `resource` target is authorized by resolving it to its node first. Resource-scoped grants do not
widen to a node in this release ([RBAC.md](RBAC.md) leaves that mapping to #40), so an operator
whose only grant is a resource scope can read inventory but cannot plan an operation through it.
This is the fail-closed answer, not an implied permission.

## Pipeline

```
operation request
  -> catalogue validation
  -> node + observed-resource validation, scope authorization
  -> CreatePlan (Dry Run, risk, fingerprint, empty impact snapshot)
  -> human approval with fresh MFA (#25)
  -> SubmitTask (one plan -> at most one task)
  -> Agent claim (capability, node, scope, TTL, integrity)
  -> preflight: resolve every target and the protected-target denylist
  -> one typed adapter call per step, in dependency order
  -> read back and verify the expected state
  -> structured TaskResult + step outcomes
  -> audit chain
```

The Dry Run is the plan itself: it validates, fingerprints and classifies without touching a host.
The impact snapshot is explicitly empty until #42/#40/#41 populate it; the field is still part of
the canonical fingerprint, so adding content later changes the fingerprint rule rather than adding
a second binding. No operation is executed as a side effect of planning.

There is no bypass route. `POST /api/v1/plans` and `POST /api/v1/tasks` remain the REST surface;
MCP calls `app.OperationService`, which calls those same two services. The MCP tools have no
approval operation at all, and `fleetops_execute_approved_action` only binds an already approved
plan. An Agent cannot approve: `Plans.DecideApproval` requires a human principal, a permission and
fresh MFA.

## Preflight and execution rules

Before the first mutation the executor checks:

- the task type is in the catalogue;
- the task has exactly one node target and one resource target per step;
- every resource is currently observed and derives the approved identity;
- the protected-target denylist refuses system-critical units and containers;
- every step's `resource_id` value equals the target at the same position, and the Agent
  recomputes that parameter hash from the target before executing;
- the target node has a recent heartbeat. A node that has never reported one is treated as
  offline, never as implicitly online;
- the local attempt ledger's plan fingerprint equals the task's plan fingerprint. A pre-upgrade
  local row without a fingerprint is refused rather than executed.

The default protected systemd units include `systemd-*`, `fleetops-*`, Docker/containerd, SSH,
the system bus, networking and audit/log services. The #54 administrative verbs additionally
require the unit to be adopted as `managed`; see [SYSTEMD-ADMIN.md](SYSTEMD-ADMIN.md). The default protected containers include
`fleetops-*`, `kube-*` and `systemd-*`. `-operation-denied-units` and
`-operation-denied-containers` add names; they cannot remove the defaults.

After the first mutation the executor:

- runs one step at a time, in dependency order. The service chains a batch (`target-2` depends on
  `target-1`), so the first failure skips every dependent step. This is the concurrency limit and
  the failure fuse; there is no parallel batch execution.
- checks the context at every step boundary. A cancellation between steps returns `cancelled`;
  a cancellation after a side effect began is reported `unknown` rather than pretending the stop
  was clean.
- reads state again. A failed read after a successful mutation is `unknown`; a successful read
  that disagrees with the expected state is a definite failure (`state_verification_failed`).
- never retries. A duplicate delivery is prevented by the Task Engine's attempt ledger; an
  `unknown` is left for #43's reconciliation.

Expected post-conditions:

| Operation | Docker container | Compose service | systemd unit |
|---|---|---|---|
| start | `running` | every service container `running` | `active` |
| restart | `running` | every service container `running` | `active` |
| stop | `exited` or `created` | no service container running | `inactive` or `failed` |

The executor stores a bounded structured summary per step (`observed_state`, target display name
and, for Compose, the container count/list). It never stores environment variables, file contents
or command output.

## Capability grant

Enrollment grants only the read-only capabilities. A lifecycle task is claimable only when the
Agent identity holds `docker_lifecycle` or `systemd_lifecycle`. `AgentService.SetCapabilities`
replaces the grant atomically and audits `rbac.agent.grants_changed`; a revoked capability is
removed by the same write. The product surface is
`POST /api/v1/agents/{agentId}/capabilities`: it requires `agents.manage`, checks the caller's and
owning user's permission ceilings, covers the Agent's node, and returns the effective capability
view. The MCP product-transport case grants `systemd_lifecycle` through that route, then plans,
approves, executes and reports a task.

The Agent also narrows the capabilities it advertises to the adapters actually configured: a
process started without `-docker-operations` does not claim Docker lifecycle work even if the
Control Plane granted the capability. Claiming work the process cannot perform would strand it
until the lease expired.

## Privilege boundary

Issue #52 delivered the restricted privileged helper. Operations can execute in two ways:

1. **With the Agent's own privilege** (the pre-#52 behaviour). The Agent is installed as an
   unprivileged systemd service; Docker access remains an explicit operator decision because socket
   access is root-equivalent, and systemd operations need whatever permission the host grants
   `systemctl`.
2. **Through `fleetops-helper`**, a separate root-owned program that accepts only the six
   single-object operations in the catalogue, proves the caller with `SO_PEERCRED` plus an
   ML-DSA-65 signature from the pinned Agent key, recomputes the plan binding digest from the signed
   plan projection and the published impact digest, rejects any target outside its own allowlist or on the built-in denylist, and
   records every attempt in its own append-only journal. See
   [PRIVILEGED-HELPER.md](PRIVILEGED-HELPER.md).

The executor switches its adapter implementation, not the plan, task or audit contract: the
approved binding (task id, step id, plan fingerprint, approved Resource ID) travels with each
adapter call, and the helper client refuses a call without one.

`-privileged-helper-mode` decides what a missing helper means, and neither mode can silently give
the Agent more privilege:

| Mode | Start-up | A failed call |
|---|---|---|
| `off` (no `-privileged-helper`) | the Agent keeps its own adapters | — |
| `required` (default with a socket) | the signed handshake must succeed or the Agent refuses to start | reported as a definite failure; never retried with the Agent's own privilege |
| `preferred` | falls back to the Agent's own adapters and says so | reported as a definite failure; never retried locally |

`required` refuses a configuration that also builds the Agent's own lifecycle adapters — the rule
lives in the runtime constructor, so an embedding caller through `agent.Options` cannot bypass it —
and a helper that serves only one kind narrows the capabilities the Agent advertises. The decision
is readable through `Runtime.PrivilegedHelperStatus()`.

The local flags are:

| Flag | Default | Meaning |
|---|---|---|
| `-docker-operations` | false | Build the fixed container lifecycle adapter in-process. |
| `-systemd-operations` | false | Build the fixed unit lifecycle adapter; requires `-systemd-units`. |
| `-privileged-helper` | empty | Unix socket of the restricted helper; empty keeps operations in-process. |
| `-privileged-helper-mode` | `required` | `required` refuses to start (or execute) without the helper; `preferred` keeps the Agent's own adapters when it is unavailable. |
| `-privileged-helper-timeout` | 2m | Maximum duration of one helper round trip. |
| `-task-polling` | false | Claim approved tasks through the stored signed Agent identity. Kept off by default; every executor write now requires and persists the #291 single-use confirmation, while formal production enablement remains a separate owner decision. |
| `-operation-denied-units` | empty | Additional protected unit names. |
| `-operation-denied-containers` | empty | Additional protected container names. |
| `-operation-step-timeout` | 2m | Maximum duration of one host call. |

## MCP surface

| Tool | Action | Permission | Effect |
|---|---|---|---|
| `fleetops_plan_action` | `operations.plan` | `plans.create` | Create a Dry Run plan for one operation on observed Resource IDs. |
| `fleetops_restart_service` | `operations.restart_service` | `plans.create` | Create a Dry Run restart plan for one registered unit. |
| `fleetops_restart_container` | `operations.restart_container` | `plans.create` | Create a Dry Run restart plan for one container. |
| `fleetops_execute_approved_action` | `operations.execute` | `tasks.operate` | Bind an approved plan and its fingerprint to the single execution task. |

All four require `mcp.read` and a non-empty node scope. The authorizer decides visibility; the
application service re-authorizes the node and every target. The planning tools are annotated
`readOnlyHint: false` (they persist a plan) and `destructiveHint: false`; only the execution tool
declares `destructiveHint: true`. None of them can approve, and none of them accepts a command,
an Engine path or an arbitrary unit string outside the catalogue.

The tools return the immutable plan ID, risk, fingerprint, target scopes, step identities and a
`next_action` sentence. Parameter values and host output are never returned.

## Persistence and audit

No new table is required. The plan row already stores the immutable targets, steps, parameter
hashes, risk and fingerprint; the task row already stores the same binding plus its attempt
ledger and result. The operation service writes only through those interfaces.

Every accepted step is visible in the audit chain:

- `plan.created` carries the plan ID, risk, fingerprint, operation class, approval requirement,
  the distinct operation names, the step count and the target scopes;
- `approval.requested` / `approval.granted` carry the fingerprint and decision;
- `task.created` carries the plan/fingerprint binding and task type;
- `task.transitioned` carries the actor, attempt, outcome, step count and the succeeded/failed
  step identifiers derived from the stored task (never from an Agent-supplied free-form array).

A permission refusal before a plan is recorded as `authz.denied` by the MCP authorizer or the
shared denial recorder. The Agent's result is stored on the task and remains available through the
task read surface.

## Limits

| Limit | Value | Why |
|---|---|---|
| Targets per operation | 10 | One Agent executes one step at a time; a larger batch can outlive the Task Engine attempt budget. |
| Steps per plan | 100 generic, 10 controlled | Frozen contract bound; the controlled shape limits a batch to ten. |
| Host call | 2m default, configurable | A hung Engine or `systemctl` must not pin the lease forever. |
| Node heartbeat age | 10m at execution; missing means offline | A node with no heartbeat has an unknown online state and is refused; a silent node is refused early. The claim lease remains the final gate. |
| Result summary | Step-scoped structured fields | Untrusted command output is never inlined. |

## Verification

`make ops-verify` runs the catalogue, target-kind, protected-target, plan-pipeline, execution
binding, idempotency, audit, executor success/failure/unknown/cancellation/batch-fuse,
Docker-endpoint, systemd-argv, capability-grant and MCP-tool tests with the race detector. CI runs
it as the `ops` job and asserts the named acceptance list, so a renamed or removed test fails the
gate. Every test uses a fake Engine/systemd runner or the real SQLite store in a temporary
directory; no test needs Docker, a live systemd, a privileged runner, a VPS or a production
credential.

## Remaining work

- **Impact snapshot.** The plan is explicit that the snapshot is empty. #42 must populate it and
  #40/#41 must supply graph traversal; the fingerprint already includes the empty value.
- **Unknown reconciliation.** The executor reports `unknown`, but only #43 may resolve it with
  evidence. A blind retry remains impossible by design.
- **Privileged helper coverage.** #52 delivered the helper for container and unit operations.
  Compose service steps are expanded by the Agent into per-container calls whose approved identity
  is the service, so the helper cannot bind them and refuses them in `required` mode; routing them
  through the helper is a follow-up. Package upgrades remain #26's executor and are not in the
  helper catalogue.
- **Compose membership drift.** A Compose service target identifies the service, and execution
  applies to its current containers. Scaling a service between planning and execution changes the
  affected set; #42's impact snapshot is the owner of a material-change refusal.
- **Full systemd management.** Enable, disable, drop-ins and protected workflows remain #54.
