# FleetOps Architecture Decision Records

This is an index, not a competing specification. Normative product details are in the project baseline, architecture, security invariants, MCP profile and evidence-export specification.

| ADR | Decision | Status |
|---|---|---|
| ADR-0001 | Go modular monolith, single Control Plane, React/TypeScript, SQLite, Docker Compose | Accepted |
| ADR-0002 | Agent-initiated HTTPS, long-poll task delivery and on-demand WebSocket logs | Accepted |
| ADR-0003 | ML-DSA-65 Agent identity/signatures; X25519 + ML-KEM-768 TLS hybrid where supported; purpose-separated keys | Accepted |
| ADR-0004 | MCP 2026-07-28 stateless primary; 2025-11-25 Streamable HTTP compatibility; no HTTP+SSE | Accepted |
| ADR-0005 | One durable Task Engine and immutable Plan ID/fingerprint for all write paths; no arbitrary shell | Accepted |
| ADR-0006 | Typed Resource Graph with source precedence, bounded impact analysis and caller filtering | Accepted |
| ADR-0007 | Immutable evidence snapshots; Web AES-256 ZIP; MCP Strict ZIP; ZIP-wide SHA-256 | Accepted |
| ADR-0008 | RestFleet/vps-backup/restic-gateway retain backup execution and repository ownership | Accepted |
| ADR-0009 | Ordinary ZIP private temp directory (0700/0600) + host/volume encryption in production; no second app encryption/KMS | Accepted |
| ADR-0010 | Add the missing operator-cancellation edges to the frozen TaskLifecycle; no state added, none removed | Accepted (Issue #20) |
| [ADR-0011](ADR-0011-agent-write-authorization.md) | Agent host write authorization and grant revocation | Accepted (#149, implementation tracked in #288–#291) |
| [ADR-0012](ADR-0012-request-identities.md) | Request identities for REST, Agent rotation and MCP | Proposed (#142, pending review) |

## Engineering validation before release

1. Pin and verify a Go 1.27 patch version and ML-DSA API on AMD64/ARM64 in #2/#29.
2. Verify MCP SDK/schema against 2026-07-28 and 2025-11-25 fixtures in #33–#35.
3. Test hybrid TLS through supported reverse proxies and document strict/fallback behavior in #29.
4. Benchmark SQLite contention and synthetic fleet profiles in #4/#9/#52.
5. Verify AES ZIP compatibility with 7-Zip/WinRAR and selected Go library in #45.

## Change process

A new architectural decision requires a new ADR with Context, Decision, Alternatives, Consequences and Migration. A change to an accepted ADR must update the baseline, affected Issue acceptance criteria and tests in the same PR. Do not use ADRs to silently override the Q1–Q333 decisions.
