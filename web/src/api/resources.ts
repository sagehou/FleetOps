/**
 * Typed reads and writes for the dashboard, node and policy pages.
 *
 * Every payload is the Issue #3 generated contract type and every path is the frozen v1
 * operation. Pages call these functions instead of building URLs, which keeps query
 * encoding, cursor shape and optional request options in one place.
 */

import type { ApiClient, RequestOptions } from './client'
import { ApiError } from './client'
import type {
  AgentIdentityList,
  AgentRevocationRequest,
  CollectionPolicy,
  CollectionPolicyCreate,
  CollectionPolicyList,
  CollectionPolicyScope,
  EffectiveCollectionPolicy,
  Enrollment,
  EnrollmentCreate,
  EnrollmentCreated,
  EventList,
  Node,
  NodeCreate,
  NodeGroupList,
  NodeList,
  NodeStatus,
  ReconciliationList,
  ReconciliationRequest,
  Task,
  TaskList,
  TaskStatus,
} from './schema.gen.js'

/** Options for {@link listNodes}. */
export interface NodeListFilter {
  readonly query?: string | undefined
  readonly statuses?: readonly NodeStatus[] | undefined
  readonly groupId?: string | undefined
  readonly limit?: number | undefined
  readonly cursor?: string | undefined
}

/** Options for {@link listEvents}. */
export interface EventListFilter {
  readonly nodeId?: string | undefined
  readonly limit?: number | undefined
  readonly cursor?: string | undefined
}

/** Options for {@link listTasks}. */
export interface TaskListFilter {
  readonly status?: TaskStatus | undefined
  readonly nodeId?: string | undefined
  readonly limit?: number | undefined
  readonly cursor?: string | undefined
}

function requestOptions(signal: AbortSignal | undefined): RequestOptions {
  return signal === undefined ? {} : { signal }
}

/** Appends a value only when the caller supplied one. */
function setOptional(params: URLSearchParams, name: string, value: string | undefined): void {
  if (value !== undefined && value !== '') params.set(name, value)
}

/** Builds `path?query`, or the bare path when no parameter is set. */
function withQuery(path: string, params: URLSearchParams): string {
  const query = params.toString()
  return query === '' ? path : `${path}?${query}`
}

/** Lists nodes with the declared filter and cursor parameters. */
export function listNodes(
  client: ApiClient,
  filter: NodeListFilter = {},
  signal?: AbortSignal,
): Promise<NodeList> {
  const params = new URLSearchParams()
  params.set('limit', String(filter.limit ?? 200))
  setOptional(params, 'q', filter.query)
  setOptional(params, 'node_group_id', filter.groupId)
  setOptional(params, 'cursor', filter.cursor)
  for (const status of filter.statuses ?? []) params.append('status', status)
  return client.get<NodeList>(withQuery('/nodes', params), requestOptions(signal))
}

/** Reads one node. */
export function getNode(client: ApiClient, nodeId: string, signal?: AbortSignal): Promise<Node> {
  return client.get<Node>(`/nodes/${encodeURIComponent(nodeId)}`, requestOptions(signal))
}

/** Creates a pending node. Nodes become active only through enrollment. */
export function createNode(
  client: ApiClient,
  input: NodeCreate,
  idempotencyKey: string,
): Promise<Node> {
  return client.post<Node>('/nodes', input, { idempotencyKey })
}

/** Lists node groups for labels, filters and the create form. */
export function listNodeGroups(client: ApiClient, signal?: AbortSignal): Promise<NodeGroupList> {
  return client.get<NodeGroupList>('/node-groups?limit=200', requestOptions(signal))
}

/** Lists collection policies, optionally narrowed to one scope. */
export function listCollectionPolicies(
  client: ApiClient,
  scope?: CollectionPolicyScope,
  signal?: AbortSignal,
): Promise<CollectionPolicyList> {
  const params = new URLSearchParams()
  params.set('limit', '200')
  setOptional(params, 'scope', scope)
  return client.get<CollectionPolicyList>(
    withQuery('/collection-policies', params),
    requestOptions(signal),
  )
}

/** Reads the server-resolved effective policy for one node. */
export function getEffectivePolicy(
  client: ApiClient,
  nodeId: string,
  signal?: AbortSignal,
): Promise<EffectiveCollectionPolicy> {
  return client.get<EffectiveCollectionPolicy>(
    `/nodes/${encodeURIComponent(nodeId)}/collection-policy`,
    requestOptions(signal),
  )
}

/**
 * Reads the effective policy, treating "no policy defined at any tier" as an empty preview.
 *
 * The API answers `404 not_found` until the first policy exists. That is a normal first-run
 * state, not a page failure, so the caller receives `null` and renders the create action.
 */
export async function readEffectivePolicy(
  client: ApiClient,
  nodeId: string,
  signal?: AbortSignal,
): Promise<EffectiveCollectionPolicy | null> {
  try {
    return await getEffectivePolicy(client, nodeId, signal)
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) return null
    throw error
  }
}

/** Creates a policy revision at one scope. */
export function createCollectionPolicy(
  client: ApiClient,
  input: CollectionPolicyCreate,
  idempotencyKey: string,
): Promise<CollectionPolicy> {
  return client.post<CollectionPolicy>('/collection-policies', input, { idempotencyKey })
}

/** Revises a policy; the API appends an immutable revision and advances the head. */
export function reviseCollectionPolicy(
  client: ApiClient,
  policyId: string,
  input: CollectionPolicyCreate,
): Promise<CollectionPolicy> {
  return client.put<CollectionPolicy>(`/collection-policies/${encodeURIComponent(policyId)}`, input)
}

/** Lists recent events, optionally for one node. */
export function listEvents(
  client: ApiClient,
  filter: EventListFilter = {},
  signal?: AbortSignal,
): Promise<EventList> {
  const params = new URLSearchParams()
  params.set('limit', String(filter.limit ?? 10))
  setOptional(params, 'node_id', filter.nodeId)
  setOptional(params, 'cursor', filter.cursor)
  return client.get<EventList>(withQuery('/events', params), requestOptions(signal))
}

/** Lists recent tasks, optionally for one node. */
export function listTasks(
  client: ApiClient,
  filter: TaskListFilter = {},
  signal?: AbortSignal,
): Promise<TaskList> {
  const params = new URLSearchParams()
  params.set('limit', String(filter.limit ?? 10))
  setOptional(params, 'status', filter.status)
  setOptional(params, 'node_id', filter.nodeId)
  setOptional(params, 'cursor', filter.cursor)
  return client.get<TaskList>(withQuery('/tasks', params), requestOptions(signal))
}

/** Lists Agent identities, used to show the reported Agent version per node. */
export function listAgents(client: ApiClient, signal?: AbortSignal): Promise<AgentIdentityList> {
  return client.get<AgentIdentityList>('/agents?limit=200', requestOptions(signal))
}

/** Lists Agent identities bound to one node. */
export function listAgentsForNode(
  client: ApiClient,
  nodeId: string,
  signal?: AbortSignal,
): Promise<AgentIdentityList> {
  const params = new URLSearchParams()
  params.set('limit', '50')
  params.set('node_id', nodeId)
  return client.get<AgentIdentityList>(withQuery('/agents', params), requestOptions(signal))
}

/** Issues a one-time bootstrap token for a node. */
export function createEnrollment(
  client: ApiClient,
  input: EnrollmentCreate,
  idempotencyKey: string,
): Promise<EnrollmentCreated> {
  return client.post<EnrollmentCreated>('/agents/enrollments', input, { idempotencyKey })
}

/** Revokes an unused one-time bootstrap token. */
export function revokeEnrollment(client: ApiClient, enrollmentId: string): Promise<Enrollment> {
  return client.post<Enrollment>(
    `/agents/enrollments/${encodeURIComponent(enrollmentId)}/revoke`,
    {},
  )
}

/** Revokes an Agent identity. Revocation is immediate and terminal. */
export function revokeAgent(
  client: ApiClient,
  agentId: string,
  input: AgentRevocationRequest,
  idempotencyKey: string,
): Promise<unknown> {
  return client.post<unknown>(`/agents/${encodeURIComponent(agentId)}/revoke`, input, {
    idempotencyKey,
  })
}

/** Reads the append-only reconciliation history for one task. */
export function listTaskReconciliations(
  client: ApiClient,
  taskId: string,
  signal?: AbortSignal,
): Promise<ReconciliationList> {
  return client.get<ReconciliationList>(
    `/tasks/${encodeURIComponent(taskId)}/reconciliations`,
    requestOptions(signal),
  )
}

/** Submits one manual evidence-backed decision for an Unknown task. */
export function reconcileTask(
  client: ApiClient,
  taskId: string,
  request: ReconciliationRequest,
  idempotencyKey: string,
): Promise<Task> {
  return client.post<Task>(`/tasks/${encodeURIComponent(taskId)}/reconciliations`, request, {
    idempotencyKey,
  })
}
