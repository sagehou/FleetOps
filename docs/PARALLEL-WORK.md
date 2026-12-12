# Parallel Agent Work Plan

## Hard gates

- Gate A: #1 project overview and common development contract is committed.
- Gate B: #2 engineering/CI and #3 shared domain/API contract can proceed in parallel. #3 must be accepted before broad feature fan-out.
- Gate C: #4/#5/#7/#8 foundations are stable before integrated enrollment and task execution.
- Gate D: #15 first end-to-end enrollment/telemetry/Web/MCP read chain passes in GitHub Actions.
- Gate E: #19/#24/#29/#30/#32/#51 pass their invariants before mutating MCP tools or privileged operations are exposed.
- Gate F: #28 release gate passes before a V1 tag.

## Parallel lanes

| Lane | Issues | Ownership |
|---|---|---|
| Engineering/contracts | #2, #3 | CI/build foundation; shared OpenAPI/domain contracts |
| Persistence | #4, #27 | Control Plane SQLite, migrations, backup and retention |
| Agent | #5, #8, #9, #10 | runtime, enrollment, telemetry, scheduler and policy sync |
| Web | #6, #7, #11 | React shell, authentication/setup and dashboard |
| CLI/MCP/AI | #12, #13, #33–#38 | CLI, MCP transport/capabilities/Tasks, credentials and Skills |
| Operations | #16–#26, #51, #53, #54 | Docker/systemd/package adapters, helper and configuration management |
| Security/control | #19, #24, #29, #30, #32, #41, #42 | task engine, crypto, RBAC, audit, plans and approvals |
| Telemetry | #9, #10, #31 | collection, aggregation, anomaly detection |
| Resource graph | #39, #40 | stable identities, discovery, graph and impact queries |
| Evidence | #43–#48 | snapshot, redaction, scanning, packaging, lifecycle, MCP and Legal Hold |
| Backup | #49, #50 | Restic, consistency, restore and DR |
| Integration/release | #14, #15, #28, #52 | notifications, E2E harness and release gate |

## Logical file ownership

- #1 owns the canonical project overview/common development contract.
- #2 owns .github/workflows/**, root build files, lint/format config and PR template.
- #3 owns OpenAPI source, shared domain/state enums, common errors and generated API contracts.
- #4 owns Control Plane persistence interfaces and base migrations; feature migrations are additive.
- #5 owns Agent runtime/scheduler/local state; collectors use typed interfaces.
- #6/#11 own Web UI; generated API types remain owned by #3.
- #7 owns human authentication; #8 owns enrollment/device lifecycle; #29 owns cryptographic adapters and keys.
- #9/#10/#31 own telemetry, collection policy and anomaly packages; shared schema changes go through #3.
- #19 owns Task Engine. #20/#25/#51 own operation adapters and restricted privilege boundary.
- #24/#41/#42 own risk, plans, approval and Unknown reconciliation; use one shared contract.
- #32 owns AuditService and hash-chain storage; all modules call its interface.
- #33 owns MCP transport/version adapters; #34/#35/#36 own capabilities, Tasks/subscriptions and Agent credentials.
- #37 owns Skill core/client packaging; #38 owns installation/client config/keystore/update.
- #39 owns Resource Graph storage/discovery/provenance; #40 owns graph query/impact API.
- #43–#48 own evidence-specific models and workflows; they consume core identity, task, audit, authorization and storage contracts.
- #49/#50 own backup integration/restore; existing vps-backup/restic-gateway ownership is unchanged.
- #53 owns full systemd Drop-in management; #54 owns Compose snapshots/Diff/restore.

## First parallel wave

1. Agent A: #2 engineering skeleton and CI.
2. Agent B: #3 domain/API/state contract.
3. Agent C: #52 test harness foundation after #2 creates CI.
4. After #3 contract freeze, separate Agents start #4 persistence, #5 Agent runtime and #6 Web shell.
5. Start #7/#8 after persistence and shared contracts are stable.
6. #16/#17 can develop against Agent adapter interfaces; #19 can develop against the agreed task state machine.
7. #29/#30/#32/#51 can proceed in parallel after #3 defines identity, authorization and audit contracts.
8. #31/#9/#10 share telemetry schemas but own separate algorithm/collector/policy modules.
9. #33 owns MCP transport. #34/#35/#36 consume its interface.
10. #39 requires stable inventory IDs; #40 depends on #30/#39; #41 depends on #19/#20/#24/#39/#40; #42 consumes #41 and #32.
11. #43–#48 proceed in dependency order; no evidence Agent may change core task/identity schemas unilaterally.
12. #49/#50 are later-phase backup tasks and do not block initial operational V1.

## Branch/PR protocol

- One issue = one branch = one PR. Branch convention: `agent/NN-short-slug`.
- No direct pushes to main, no shared writable worktree, no force-push/rewrite of another Agent branch.
- Check open PRs and touched files before starting.
- Do not edit another issue's migration, OpenAPI schema or generated files.
- Shared contract changes must be coordinated with the owning Issue and merged first.
- Every PR links the Issue, describes scope/interfaces/migrations, includes Actions evidence and discloses security impact and remaining risks.
- Use `Closes #N` only when all acceptance criteria pass.
