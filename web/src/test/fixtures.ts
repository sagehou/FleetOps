/**
 * Test fixtures and API doubles.
 *
 * These helpers are test-only (the coverage config excludes `src/test`). They keep fixtures in
 * the generated contract shape and record every call, so a page test can assert the request
 * path, body and idempotency header without a network or a second DTO.
 */

import type { ApiClient, FetchLike, RequestOptions } from '../api/client'
import { ApiError } from '../api/client'
import type {
  AgentIdentity,
  CollectionPolicy,
  EffectiveCollectionPolicy,
  EnrollmentCreated,
  Event,
  Node,
  NodeGroup,
  Problem,
  Task,
} from '../api/schema.gen.js'

/** An ISO instant relative to now, used so freshness rules are deterministic per test run. */
export function nowIso(offsetSeconds = 0): string {
  return new Date(Date.now() + offsetSeconds * 1000).toISOString()
}

/** Builds a stable Problem document for an API double. */
export function problem(code: Problem['code'], status: number): Problem {
  return {
    type: `/problems/${code}`,
    title: code,
    status,
    code,
    request_id: 'req-test',
  }
}

/** Builds a node fixture. */
export function makeNode(overrides: Partial<Node> = {}): Node {
  return {
    id: 'node-1',
    display_name: 'edge-1',
    hostname: 'edge-1.example.test',
    status: 'active',
    agent_registered: true,
    tags: ['prod'],
    platform: {
      os: 'linux',
      os_version: '6.8',
      kernel: '6.8.0',
      architecture: 'amd64',
      virtualization: 'kvm',
    },
    last_heartbeat_at: nowIso(-60),
    clock_sync: { synchronized: true, confidence: 'high', offset_seconds: 0 },
    created_at: nowIso(-86400),
    updated_at: nowIso(-60),
    ...overrides,
  }
}

/** Builds a node group fixture. */
export function makeGroup(overrides: Partial<NodeGroup> = {}): NodeGroup {
  return {
    id: 'group-1',
    name: 'Production',
    status: 'active',
    member_count: 1,
    created_at: nowIso(-86400),
    updated_at: nowIso(-86400),
    ...overrides,
  }
}

/** Builds an Agent identity fixture. */
export function makeAgent(overrides: Partial<AgentIdentity> = {}): AgentIdentity {
  return {
    id: 'agent-1',
    node_id: 'node-1',
    display_name: 'edge-1 agent',
    status: 'active',
    key_algorithm: 'ml-dsa-65',
    public_key_fingerprint: 'SHA256:abc',
    agent_version: '1.2.3',
    last_seen_at: nowIso(-60),
    created_at: nowIso(-86400),
    updated_at: nowIso(-60),
    ...overrides,
  }
}

/** Builds a collection policy fixture. */
export function makePolicy(overrides: Partial<CollectionPolicy> = {}): CollectionPolicy {
  return {
    id: 'policy-1',
    name: 'Global default',
    scope: 'global',
    revision: 1,
    revision_id: 'revision-1',
    categories: ['basic', 'cpu', 'memory'],
    sampling: { normal_seconds: 60, anomaly_seconds: 15, severe_anomaly_seconds: 5 },
    upload: {
      normal_seconds: 900,
      anomaly_seconds: 300,
      severe_anomaly_initial_seconds: 60,
      critical_events_immediate: true,
    },
    anomaly_detection: {
      enabled: true,
      window_samples: 1440,
      learning_paused_during_anomaly: true,
      mad_multiplier_warning: 3,
      mad_multiplier_critical: 6,
      consecutive_confirmation_samples: 3,
      recovery_threshold_ratio: 0.6,
    },
    created_at: nowIso(-86400),
    updated_at: nowIso(-86400),
    ...overrides,
  }
}

/** Builds an effective policy fixture. */
export function makeEffective(
  overrides: Partial<EffectiveCollectionPolicy> = {},
): EffectiveCollectionPolicy {
  return {
    resolved_from: 'global',
    policy_id: 'policy-1',
    revision: 1,
    revision_id: 'revision-1',
    categories: ['basic', 'cpu', 'memory'],
    sampling: { normal_seconds: 60, anomaly_seconds: 15, severe_anomaly_seconds: 5 },
    upload: {
      normal_seconds: 900,
      anomaly_seconds: 300,
      severe_anomaly_initial_seconds: 60,
      critical_events_immediate: true,
    },
    anomaly_detection: { enabled: true, window_samples: 1440 },
    ...overrides,
  }
}

/** Builds an event fixture. */
export function makeEvent(overrides: Partial<Event> = {}): Event {
  return {
    id: 'event-1',
    type: 'node.recovered',
    severity: 'info',
    occurred_at: nowIso(-120),
    node_id: 'node-1',
    source: 'control_plane',
    payload: {},
    ...overrides,
  }
}

/** Builds a task fixture. */
export function makeTask(overrides: Partial<Task> = {}): Task {
  return {
    id: 'task-1',
    type: 'systemd.restart',
    status: 'succeeded',
    risk: 'medium',
    created_by: { kind: 'user', id: 'user-1' },
    targets: [{ scope_type: 'node', scope_id: 'node-1' }],
    steps: [],
    created_at: nowIso(-300),
    updated_at: nowIso(-240),
    ...overrides,
  }
}

/** Builds an enrollment result fixture. */
export function makeEnrollment(overrides: Partial<EnrollmentCreated> = {}): EnrollmentCreated {
  return {
    enrollment: {
      id: 'enrollment-1',
      node_id: 'node-1',
      status: 'issued',
      expires_at: nowIso(900),
      created_at: nowIso(0),
    },
    bootstrap_token: 'bootstrap-token-secret',
    ...overrides,
  }
}

/** One recorded call on a mock client. */
export interface ApiMockCall {
  readonly method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
  readonly path: string
  readonly body: unknown
  readonly options: RequestOptions | undefined
}

/** A mock client that records calls. */
export interface ApiMockClient extends ApiClient {
  readonly calls: readonly ApiMockCall[]
}

type RouteHandler = (call: ApiMockCall) => unknown | Promise<unknown>
type MethodRoutes = Readonly<Record<string, RouteHandler>>
type ApiRoutes = Partial<Record<ApiMockCall['method'], MethodRoutes>>

/** Creates an API client backed by path handlers. Unknown paths fail with `404 not_found`. */
export function createMockApiClient(routes: ApiRoutes): ApiMockClient {
  const calls: ApiMockCall[] = []

  async function call<T>(
    method: ApiMockCall['method'],
    path: string,
    body: unknown,
    options: RequestOptions | undefined,
  ): Promise<T> {
    const record: ApiMockCall = { method, path, body, options }
    calls.push(record)

    const pathname = path.split('?')[0] ?? path
    const handler = routes[method]?.[pathname]
    if (handler === undefined) throw new ApiError(404, problem('not_found', 404))
    return (await handler(record)) as T
  }

  return {
    calls,
    get: <T>(path: string, options?: RequestOptions) => call<T>('GET', path, undefined, options),
    post: <T>(path: string, body: unknown, options?: RequestOptions) =>
      call<T>('POST', path, body, options),
    put: <T>(path: string, body: unknown, options?: RequestOptions) =>
      call<T>('PUT', path, body, options),
    patch: <T>(path: string, body: unknown, options?: RequestOptions) =>
      call<T>('PATCH', path, body, options),
    delete: <T>(path: string, options?: RequestOptions) =>
      call<T>('DELETE', path, undefined, options),
  }
}

/** One recorded fetch call. */
export interface FetchMockCall {
  readonly method: string
  readonly path: string
  readonly search: string
  readonly body: unknown
  readonly init: RequestInit | undefined
}

type FetchHandler = (
  call: FetchMockCall,
) =>
  | { readonly status: number; readonly body?: unknown }
  | Promise<{ readonly status: number; readonly body?: unknown }>

/** A fetch double that routes `${method} ${pathname}` and builds minimal response objects. */
export interface FetchMock extends FetchLike {
  readonly calls: readonly FetchMockCall[]
}

function responseOf(status: number, body: unknown): Response {
  const text = body === undefined ? '' : JSON.stringify(body)
  return {
    ok: status >= 200 && status < 300,
    status,
    text: () => Promise.resolve(text),
  } as unknown as Response
}

/** Creates a fetch double for full-App (mocked API) tests. */
export function createMockFetch(routes: Readonly<Record<string, FetchHandler>>): FetchMock {
  const calls: FetchMockCall[] = []

  const fetchImpl: FetchLike = async (input, init) => {
    const url = new URL(input, 'http://fleetops.test')
    const pathname = url.pathname.replace(/^\/api\/v1/, '')
    const method = init?.method ?? 'GET'
    const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as unknown) : undefined
    const call: FetchMockCall = {
      method,
      path: pathname,
      search: url.search,
      body,
      init,
    }
    calls.push(call)

    const handler = routes[`${method} ${pathname}`]
    if (handler === undefined) {
      return responseOf(404, problem('not_found', 404))
    }
    const result = await handler(call)
    return responseOf(result.status, result.body)
  }

  return Object.assign(fetchImpl, { calls })
}
