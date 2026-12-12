# FleetOps Architecture

## Runtime topology

```
Browser / MCP Clients / fleetopsctl
              |
      Reverse Proxy / TLS
              |
   +--------------------------+
   | FleetOps Control Plane   |
   | Go modular monolith      |
   | REST + MCP adapters      |
   | Application services    |
   | Policy / Task / Audit    |
   +--------------------------+
        |              |
  SQLite local     HTTPS outbound
  persistent       long polling / upload
        |              |
   backup jobs      Go Agent (systemd)
                         |
              typed OS capability adapters
              Docker / Compose / systemd
              metrics / inventory / logs
              restricted privileged helper
```

## Control Plane modules

The Control Plane is one deployable Go process with explicit internal module boundaries:

1. Identity: human accounts, MFA, OIDC providers, sessions and recovery.
2. Authorization: roles, resource scopes, group policy, Agent permission ceilings.
3. Agent Registry: enrollment, device identity, rotation, revocation and capability inventory.
4. Inventory: nodes, projects, services, containers, volumes and stable resource IDs.
5. Telemetry: metric ingestion, aggregation, anomaly baselines, events and freshness.
6. Policy: collection policy, CEL rules, risk classification and policy revisions.
7. Task Engine: durable task state machine, locks, leases, idempotency, cancellation, checkpoints and reconciliation.
8. Approval: immutable plans, fingerprints, MFA step-up, approval expiry and emergency override.
9. Resource Graph: typed directed relationships, provenance, conflict handling, impact analysis and cache invalidation.
10. Audit: append-only events, hash chain, signed checkpoints and retention.
11. MCP: protocol-version adapter, dynamic Tools/Resources/Prompts/Completion, Tasks extension and subscriptions.
12. Evidence Export: frozen evidence snapshot, redaction, scanning, ZIP packaging, checksum, storage, lifecycle and Legal Hold.
13. Backup: later-phase orchestration adapter; Restic first, with external existing backup components retaining ownership.
14. Notification: durable event delivery and adapters such as Gotify/Healthchecks where configured.
15. Web/API/CLI adapters: call the same application services; they must not reimplement business rules.

## Agent runtime

- One Go binary per supported architecture, supervised by systemd.
- Runs as an unprivileged service account.
- Local SQLite stores identity references, accepted config revision, task state, outbox, metrics buffer and acknowledgement state.
- Separate scheduler loops for heartbeat, metric sampling, inventory, upload, event delivery, task polling and health checks.
- Local capability adapters isolate OS-specific behavior and are replaceable with fakes in tests.
- A privileged helper exposes only fixed typed operations. It validates caller identity, arguments, target allowlists, authorization signature and expiry. No generic shell interface.
- Agent initiates outbound connections; no inbound management listener is required.

## Data ownership

- Control Plane SQLite is the source of truth for users, policies, authorization, tasks, approvals, resource graph, export metadata and audit.
- Agent SQLite is the durable local source for its accepted configuration, pending reports, local task execution state and bounded offline buffers.
- The two databases are never shared.
- Restic/vps-backup owns backup repositories, backup credentials and backup execution internals as previously assigned. FleetOps coordinates and observes through a narrow adapter.

## Communication

- One external hostname and certificate; reverse proxy routes Web and Agent API paths.
- HTTPS JSON APIs for enrollment, heartbeat, inventory, telemetry, event batches and task polling.
- Task results/events use durable at-least-once delivery with IDs and server idempotency.
- WebSocket is opened only for interactive log streams when required.
- Proxy trust is explicit: only configured reverse proxies may supply forwarded headers.
- Agent TLS and identity authorization are separate controls; a valid TLS connection alone does not grant a node operation.

## Storage and consistency

- Control Plane SQLite: WAL, synchronous FULL, foreign keys, bounded busy timeout/retry, short write transactions, local persistent disk.
- Agent SQLite: WAL + synchronous FULL, bounded disk usage and durable outbox.
- Database migrations are forward-only in production, versioned, backed up before migration and tested for compatibility with at least one previous Agent version.
- Online backup uses SQLite's supported backup mechanism; restore is verified against an isolated database before recovery is considered successful.
- Do not use a shared NFS path for a live SQLite WAL database.

## Execution pipeline

Every write path follows one service pipeline:

`request -> authenticate -> authorize -> validate -> dry-run -> impact analysis -> immutable plan -> approval -> preflight -> execute -> verify -> audit`

MCP, REST, Web and CLI are adapters only. A tool description, prompt, Skill or client-side approval UI is never a substitute for server-side checks.

## Deployment

- Docker Compose, one Control Plane instance, persistent local data volume.
- Reverse proxy may be Traefik, Nginx or Caddy; it terminates public TLS and forwards to the internal service.
- Initial install uses Web Setup Wizard and one-time Setup Token file; no CLI-created default administrator.
- Agent install uses one-time bootstrap and locally generated identity key.
- No Kubernetes or HA in the initial release.


## Internationalization boundary

- A shared locale resolver and catalog layer is owned by Issue #57. Web feature modules consume its provider/hooks and must not implement independent locale state.
- User Profile stores preferred locale (`auto` or BCP-47 locale tag) and IANA timezone independently. #3 owns the API contract; #4 owns persistence.
- Browser locale detection is only the initial preference. Explicit account preference wins; unsupported locale falls back to en-US. Never use IP geolocation to choose language.
- Backend services expose stable error codes/parameters, not prelocalized message strings. The Web/CLI client renders localized text.
- CLI human output may localize; JSON and all machine interfaces remain invariant.
- Locale catalogs are version-controlled and statically validated in GitHub Actions. No runtime translation service is required for the initial release.
