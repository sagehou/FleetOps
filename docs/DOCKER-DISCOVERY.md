# Docker and Compose discovery

This document describes the read-only Docker observation owned by Issue #17. It records what the
Agent collects, what it deliberately never reads, how an operator grants access and what the
three unavailable states mean.

## What is collected

| Field | Source | Notes |
|---|---|---|
| Engine version, API version, OS and architecture | `GET /version` | The probe that distinguishes the unavailable states |
| Container identity, image reference, digest, ports, labels | `GET /containers/json` | Never contains environment variables |
| State, health, resource limits, mount metadata | `GET /containers/{id}/json` | A field whitelist; the response is never decoded wholesale |
| Container ID, name, image reference | `GET /containers/json` | The container ID is the stable resource identity |
| Image digest | `GET /containers/json`, `inspect` | Normalised to the `sha256:…` form |
| Container state and health | `inspect` | An absent health check is reported as empty, never as `none` |
| Published port mappings | `inspect`, `/containers/json` | Rendered `host:container/proto`, sorted, unpublished ports omitted |
| Resource limits | `inspect` | Memory, NanoCPUs, CPU shares and PID limit; limits, not usage |
| Compose project, service, working directory, config files | Container labels | References only; the files are never opened |
| Watchtower scope/instance labels | Container labels | Only the `com.centurylinklabs.watchtower` namespace is copied, for #23's instance detection; every other label stays unread |
| Mount metadata | `inspect` | Type, volume name, destination and read-only flag |

Resource usage (CPU, memory, I/O) is not part of discovery. It is a metric sample owned by #10,
and mixing a limit with a usage value in one field would make both meaningless.

## What is never read

The adapter's decode structures do not contain the fields below, so the data cannot reach
inventory even if a future Engine API adds it:

- **Container environment variables.** `Config.Env` is returned by `inspect` and is deliberately
  absent from the decode struct.
- **`.env` files and Compose secrets.** A Compose label may name a config file path; the adapter
  reports the path as a reference and never opens the file or its directory.
- **Bind-mount source paths.** A mount is reported by destination and, for a volume, by name. The
  host path is withheld because it discloses the host's directory layout and is not needed to
  identify the mount.
- **Contents of any mount.** The Engine reports mount metadata, never file bytes, and the adapter
  has no filesystem access at all.

`internal/agent/docker/docker_test.go` proves this with fixtures that contain a real `Config.Env`
array, a Compose secrets mount and a bind-mounted `.env`, then asserts that none of those values
appear in the collected state.

That test was verified in the direction that matters. Adding an `Env` field to
`adapters.ContainerState` and populating it from `Config.Env` makes it fail on every secret in the
fixture; adding a `Source` field to `adapters.MountRef` and populating it from the mount source
makes it fail on the host path. Neither field can be introduced without the test going red. The
guard is the *collected* shape — `adapters.ContainerState` and `adapters.MountRef` — not the
Engine decode structs, because the assertion serialises what the collector returns.

## Least privilege

The Agent talks to the Engine over a unix socket with an HTTP client that:

- dials the socket path directly, with no TCP fallback and no proxy lookup, so `HTTP_PROXY` cannot
  redirect Engine traffic;
- refuses redirects, so a response cannot move a request off the pinned socket;
- issues only `GET` requests against `/version`, `/containers/json` and
  `/containers/{id}/json`. `/info` is not called: the Engine version, API version, OS and
  architecture all come from `/version`, and the container and image counts `/info` adds are
  not part of the asset model, so requesting them would be collection without a consumer;
- validates the container id as an identifier before using it as a path segment, so a hostile
  daemon cannot redirect a request to another endpoint.

There is no method that starts, stops, restarts, removes, rebuilds or updates a container. The
`adapters.DockerRuntime` interface has no such method, and reflection tests in
`internal/agent/adapters` fail if one is added. Container lifecycle is a separate
`adapters.ContainerLifecycle` type implemented by `internal/agent/docker.Lifecycle` and wired only
by the controlled-operation executor (#21). That separation is deliberate: a discovery collector
cannot reach a mutation, and any future read method does not widen the mutation surface. See
[OPERATIONS.md](OPERATIONS.md).

### Granting access

Socket access is root-equivalent, so it is an explicit operator decision and never a default:

- The service account is **not** added to the `docker` group by the install layout.
- The Agent attaches the adapter on **every** host, including one without Docker. Omitting it
  would leave the Control Plane unable to tell "this host has no Docker" from "this Agent never
  read the host", which are the two facts #17 requires to be distinguishable. Constructing the
  adapter reads nothing; the first collection probes the socket and reports `not_installed`.
- Where an operator wants a narrower grant, a read-only socket proxy that exposes only the
  endpoints above is sufficient; the adapter needs nothing else.

A remote Agent must never be given an unrestricted Docker socket. Discovery runs on the node it
observes, over the local socket, and reports inventory through the signed Agent transport.

## Unavailable states

The six availability states are reported distinctly, because they call for different action:

| State | Meaning | Action |
|---|---|---|
| `available` | The daemon answered; the container list is the whole truth | None |
| `not_installed` | No Engine socket, or the daemon is not listening | None; a normal host |
| `permission_denied` | The socket exists but this account may not open it | Fix the service account or grant the socket |
| `restricted` | A proxy or sandbox in front of the daemon refused the call | Confirm the deployment's intent |
| `unsupported_version` | The Engine API major version is incompatible | Upgrade or downgrade the Engine |
| `query_failed` | A reachable daemon returned an error | Retry; investigate the Engine |

Only `available` permits the conclusion "this host has no containers". Every other state means
the container list is unknown, and the inventory snapshot is sent with `incomplete: true` so the
Control Plane never reads an unreadable host as an empty one. A failed discovery never fails the
process: the node resource is still real and is still reported.

Issue #40 keys missing detection on this same state: only a Docker collector reported
`available` may tombstone a container/Compose resource or age its edges. An unavailable Docker
collector keeps the previous graph values. A program with no Docker adapter at all reports no
collector entry, which likewise claims nothing and never deletes Docker resources. If the
capability probe succeeded but the container read failed, the collector is reported as
`query_failed` rather than `available`, so a partial read cannot age the graph.

### Where the state is reported

The state is carried in the snapshot's `collectors` array, one entry per attempted collector,
and persisted per `(node, collector)` in `collector_status`. It is readable through
`GET /api/v1/nodes/{nodeId}/collectors`, so an operator sees the reason rather than inferring
"no containers" from an empty inventory:

```json
{"items": [{"collector": "docker", "state": "permission_denied",
            "observed_at": "2026-12-13T10:00:00Z"}]}
```

Identity fields (`server_version`, `api_version`, `os_type`, `architecture`) are present only
when the Engine was actually read. Ingestion refuses a report that attaches a version to an
unavailable collector, because nobody read one.

The read-back is the evidence that the states are distinguishable end to end: a test ingests
each of the six values through the real telemetry service and reads it back through the real
discovery service, so a state that were collapsed on the way in or dropped on the way out
would fail.

## Discovery lifecycle

A Compose project discovered by an Agent is `discovered` and is not managed. The lifecycle is
declared in `api/openapi/components/discovery.yaml` and implemented in
`internal/agent/discovery`:

| From | Trigger | To | Who |
|---|---|---|---|
| `discovered` | `confirmed` | `managed` | Operator |
| `discovered` | `ignored` | `ignored` | Operator |
| `discovered` | `classified_system` | `system` | Operator |
| `managed` | `reopened` | `discovered` | Operator |
| `managed` | `ignored` | `ignored` | Operator |
| `ignored` | `reopened` | `discovered` | Operator |
| `system` | `reopened` | `discovered` | Operator |

Every transition requires a user principal. The service refuses an Agent principal outright, so
"managed only after human confirmation" holds at the service boundary rather than only in the
Agent. An `ignored` or `system` project is still reported: "this exists and was deliberately
excluded" is a fact an operator needs.

### How the decision reaches the node

The Agent never derives a state; it is told. Each inventory acknowledgement carries
`discovery_projects`, the decided state per project, and the Agent persists it in
`agent_discovery_project` (its own database) before reporting it on the next snapshot:

```
Agent: inventory (shop=discovered) ──► Control Plane
                                        human confirms shop
Agent: ◄── ack (shop=managed) ──────────
Agent: persists shop=managed, reports it on the next snapshot
```

Two properties follow from this being the only channel:

- A decision survives a restart, because the node stores it rather than remembering it.
- A node that has not yet acknowledged a decision keeps reporting the state it has, instead of
  guessing. `agent_discovery_project` is the node's copy, not its opinion.

Adoption is stored in `discovery_decisions`, keyed by `(node, project)`. It is a separate table
from `resources` because an observed resource may be replaced by a newer snapshot while a human
decision must survive every observation.

The state an Agent reports travels on the resource itself (`discovery_state`) and is persisted
in `resources.discovery_state`, so the Control Plane reads back what the node observed rather
than recomputing it. That reported value is **not** the decision: the decision table stays
authoritative, and `GET .../discovery` shows both. When they differ, the Agent has not picked
the decision up yet, which is exactly the drift an operator needs to see.

## Identity

A resource identity is a name-based UUID derived from the observation, not a random value:

- container: node + container ID
- Compose project: node + project name
- Compose service: node + project name + service name

The node participates because container IDs and Compose project names are only unique per host.
Deriving the identity makes a rename a metadata change: the display name moves, the identity does
not, so history stays attached. A container rebuild produces a new container identity while the
project identity survives.

## Relationships

The same snapshot now carries typed directed edges (Issue #40) alongside the resources:

- `node contains container`, `node contains compose_project`, `node contains compose_service`
- `compose_project contains compose_service`
- `compose_service contains container`
- `container runs_on node`, `compose_service runs_on node`

They are reported with `source = agent_discovery` and `visibility = unverified`; an Agent
observation cannot confirm an edge. `depends_on`, `mounts`, `exposes` and `managed_by` are not
derived here because the required evidence belongs to Compose configuration (#55), volume
management (#55) or operation declarations (#21/#26). See
[RESOURCE-GRAPH.md](RESOURCE-GRAPH.md) for precedence, conflicts and the presence lifecycle.

## Validation

`make docker-test` runs the discovery package tests. CI runs them in the `docker` job, which also
asserts the named acceptance tests ran, so a skipped test cannot look like a pass. The tests use
recorded Engine fixtures and an `httptest` transport; no test needs a Docker daemon, a privileged
runner or a socket.
