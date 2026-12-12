# Parallel Agent Work Plan

## Hard gates

- Gate A: #1 project overview and common development contract is committed.
- Gate B: #2 engineering/CI and #3 shared domain/API contract can proceed in parallel. #3 must be accepted before broad feature fan-out.
- Gate B2: #57 establishes the shared locale contract after #2/#3; it can run alongside #4/#5. #6/#8/#12/#13/#14 consume it and must not create independent i18n systems.
- Gate C: #4/#5/#8/#9 foundations are stable before integrated enrollment and task execution.
- Gate D: #16 first end-to-end enrollment/telemetry/Web/MCP read chain passes in GitHub Actions.
- Gate E: #20/#25/#30/#31/#33/#52 pass their invariants before mutating MCP tools or privileged operations are exposed.
- Gate F: #29 release gate passes before a V1 tag.

## Parallel lanes

| Lane | Issues | Ownership |
|---|---|---|
| Engineering/contracts | #2, #3, #57 | CI/build, shared API contracts and localization foundation |
| Persistence | #4, #28 | Control Plane SQLite, migrations, backup and retention |
| Agent | #5, #9, #10, #11 | runtime, enrollment, telemetry, scheduler and policy sync |
| Web | #6, #8, #12 | React shell, authentication/setup and dashboard |
| CLI/MCP/AI | #13, #14, #34–#39 | CLI, MCP transport/capabilities/Tasks, credentials and Skills |
| Operations | #17–#27, #52, #54, #55 | Docker/systemd/package adapters, helper and configuration management |
| Security/control | #20, #25, #30, #31, #33, #42, #43 | task engine, crypto, RBAC, audit, plans and approvals |
| Telemetry | #10, #11, #32 | collection, aggregation, anomaly detection |
| Resource graph | #40, #41 | stable identities, discovery, graph and impact queries |
| Evidence | #44–#49 | snapshot, redaction, scanning, packaging, lifecycle, MCP and Legal Hold |
| Backup | #50, #51 | Restic, consistency, restore and DR |
| Integration/release | #15, #16, #29, #53 | notifications, E2E harness and release gate |

## Logical file ownership

- #1 owns the canonical project overview/common development contract.
- #2 owns .github/workflows/**, root build files, lint/format config and PR template.
- #3 owns OpenAPI source, shared domain/state enums, common errors, Profile locale/timezone API and generated API contracts.
- #57 owns shared locale resolver, catalog format, locale validation and translation contract. Web feature issues consume it.
- #4 owns Control Plane persistence interfaces and base migrations; feature migrations are additive.
- #5 owns Agent runtime/scheduler/local state; collectors use typed interfaces.
- #6/#12 own Web UI; generated API types remain owned by #3. They consume #57 and do not implement separate locale detection or translation stores.
- #8 owns human authentication; #9 owns enrollment/device lifecycle; #30 owns cryptographic adapters and keys.
- #10/#11/#32 own telemetry, collection policy and anomaly packages; shared schema changes go through #3.
- #20 owns Task Engine. #21/#26/#52 own operation adapters and restricted privilege boundary.
- #25/#42/#43 own risk, plans, approval and Unknown reconciliation; use one shared contract.
- #33 owns AuditService and hash-chain storage; all modules call its interface.
- #34 owns MCP transport/version adapters; #35/#36/#37 own capabilities, Tasks/subscriptions and Agent credentials.
- #38 owns Skill core/client packaging; #39 owns installation/client config/keystore/update.
- #40 owns Resource Graph storage/discovery/provenance; #41 owns graph query/impact API.
- #44–#49 own evidence-specific models and workflows; they consume core identity, task, audit, authorization and storage contracts.
- #50/#51 own backup integration/restore; existing vps-backup/restic-gateway ownership is unchanged.
- #54 owns full systemd Drop-in management; #55 owns Compose snapshots/Diff/restore.

## First parallel wave

1. Agent A: #2 engineering skeleton and CI.
2. Agent B: #3 domain/API/state contract.
3. Agent C: #53 test harness foundation after #2 creates CI.
4. After #3 contract freeze, separate Agents start #4 persistence, #5 Agent runtime and #6 Web shell.
5. Start #8/#9 after persistence and shared contracts are stable.
6. #17/#18 can develop against Agent adapter interfaces; #20 can develop against the agreed task state machine.
7. #30/#31/#33/#52 can proceed in parallel after #3 defines identity, authorization and audit contracts.
8. #32/#10/#11 share telemetry schemas but own separate algorithm/collector/policy modules.
9. #34 owns MCP transport. #35/#36/#37 consume its interface.
10. #40 requires stable inventory IDs; #41 depends on #31/#40; #42 depends on #20/#21/#25/#40/#41; #43 consumes #42 and #33.
11. #44–#49 proceed in dependency order; no evidence Agent may change core task/identity schemas unilaterally.
12. #50/#51 are later-phase backup tasks and do not block initial operational V1.

## Branch/PR protocol

- One issue = one branch = one PR. Branch convention: `agent/NN-short-slug`.
- No direct pushes to main, no shared writable worktree, no force-push/rewrite of another Agent branch.
- Check open PRs and touched files before starting.
- Do not edit another issue's migration, OpenAPI schema or generated files.
- Shared contract changes must be coordinated with the owning Issue and merged first.
- Every PR links the Issue, describes scope/interfaces/migrations, includes Actions evidence and discloses security impact and remaining risks.
- Use `Closes #N` only when all acceptance criteria pass.
