# Bounded logs (Issue #19)

This page records the log query and live stream guarantees, the bounds an operator can rely
on, and the places where a reviewer should look before changing them. The normative sources
remain Issue #1, [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md) and the OpenAPI contract.

## What is delivered

- `POST /api/v1/nodes/{nodeId}/logs/query` returns a bounded, redacted excerpt from one node.
- `GET /api/v1/nodes/{nodeId}/logs/stream` upgrades to WebSocket and carries a bounded live
  stream with keepalive, end and error frames.
- Docker container logs, journal units and pre-registered files are the three source kinds.
- `GET/POST /api/v1/nodes/{nodeId}/log-sources` and `DELETE .../{sourceId}` manage the file
  allowlist.
- Agent-facing `POST /api/v1/agent/log-requests/claim` and
  `POST /api/v1/agent/log-requests/{requestId}/chunks` carry the work to the node.
- Every read is authorized server-side, redacted twice and audited.

## Why the Agent is in the path

The Control Plane does not read a node's Docker socket, journal or filesystem. The Agent owns
the host capability adapters and initiates outbound HTTPS; the Control Plane stores a
short-lived request, the Agent claims it, reads the bounded source and uploads idempotent
chunks. The request registry is in memory: a query is an interactive read, not a collection
stream, and log content never enters SQLite.

The only persisted log-related state is `log_sources`, migration `0014_log_sources.sql`.
It stores a relative path, who registered it and when; it has no column for content.

## Bounds

| Bound | Value | Why |
|---|---:|---|
| Lines per request | 1,000 | One response cannot become an unbounded dump. |
| Bytes per request | 256 KiB | Bounded memory and wire size for the relay and the WebSocket. |
| Time window | 1 hour | A query cannot ask for an unbounded history. |
| Line length | 8 KiB | A very long line is marked truncated and only its prefix is returned. |
| Stream lifetime | 45 seconds | Longer than one interactive look, shorter than the HTTP write deadline. |
| Agent request lease | 30 seconds | A dead Agent releases the request; a quiet stream renews it with an empty chunk. |
| Concurrent streams per account | 2 | One operator cannot occupy the node. |
| Concurrent queries per account | 4 | Synchronous reads are bounded separately from streams. |
| Requests per Agent | 4 | The Agent's local poller uses the same ceiling. |
| Request registry | 128 | The in-memory relay has a hard global ceiling. |

The REST adapter rejects a requested value above the contract maximum with `422
validation_failed`. The Agent additionally clamps to `max_log_lines_per_request` from its
accepted configuration, so a lower server policy is effective without an Agent upgrade.

## Authorization

Reading requires `logs.read` and a node inside the caller's resource scope. Registering or
removing a file requires `nodes.write`; only a user may change the allowlist. An Agent may
claim only work addressed to it, on a node inside its own scope, and only while it holds the
`log_query` or `log_stream` capability. The capability and the owning user's permission
ceiling are rechecked on every claim and every chunk, so a revoked grant stops work already in
flight.

A node outside the caller's scope returns `403 permission_denied` (not a hidden 404), and the
HTTP adapter records an `authz.denied` audit event for that refusal.

## File safety

A registered target is relative to the Agent's `--log-root` (default `/var/log`). The service
rejects an absolute path, a traversal segment, an empty segment and a non-clean path before it
is stored. At read time the Agent repeats the check, rejects every symlink component, opens
with `O_NOFOLLOW`, and proves the result is a regular file. A file that was not registered is
not addressable: a query names a source identifier, never a client-supplied path.

The file source has no timestamp of its own, so a file line carries the zero instant rather
than a fabricated collection time. A followed file starts at the current end; use a query to
read the existing tail.

## Redaction

The Agent scrubs every line before upload and the Control Plane scrubs it again before it is
returned or audited. The shared `internal/redactlog` package covers environment and shell
assignments, `key=value` and JSON credential shapes, Bearer/Basic values, JWTs, AWS access key
IDs, GitHub tokens, private-key blocks, cookie headers and connection strings. A redacted line
is marked `truncated: true` and carries `[REDACTED]`.

Redaction is defense in depth, not the only control: the line, byte and time bounds apply to
the redacted message, and content is never written to SQLite or to a general application log.

## Transport and release rules

The human query is a normal JSON response. The live stream is WebSocket only: the first frame
is `keepalive`, line frames carry `line`, a completed stream ends with `end`, and a failure
ends with `error` and a stable `reason`. The handler sends a keepalive every 15 seconds, ends
at the 45-second lifetime, and closes the Agent request as soon as the WebSocket peer
disconnects. A slow client cannot make the relay buffer without bound: the bounded channel
ends the stream instead.

The request registry is not durable. A Control Plane restart loses pending requests; the user
sees a retryable `503` rather than stale content. That trade-off is deliberate: the alternative
is a database of log excerpts with a retention policy that this Issue does not own.

## Operational configuration

- Agent `--log-root` selects the root for registered files.
- Agent `--systemd-units` still controls systemd inventory; journal log targets are validated
  as unit names and are not required to be in that inventory scope. An operator should
  register only the units they intend to expose.
- The Control Plane flags for audit retention apply to `logs.*` events like any other action.
- Docker access remains a deliberate socket permission decision; the log read uses the same
  read-only Engine client as discovery.

## Verification

The GitHub Actions `logs` job runs the named tests for the three sources, path traversal,
symlinks, line/byte/window ceilings, redaction, the stream lease and keepalive, the WebSocket
frames, authorization and audit. It also runs the stream/lease/poller tests three times under
the race detector. No test requires a real Docker daemon, journald, systemd or VPS.
