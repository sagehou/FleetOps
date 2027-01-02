import { describe, expect, it } from 'vitest'

import {
  createCollectionPolicy,
  createEnrollment,
  createNode,
  getEffectivePolicy,
  getNode,
  listAgents,
  listAgentsForNode,
  listCollectionPolicies,
  listEvents,
  listNodeGroups,
  listNodes,
  listTaskReconciliations,
  listTasks,
  readEffectivePolicy,
  reconcileTask,
  revokeAgent,
  reviseCollectionPolicy,
} from './resources'
import { ApiError } from './client'
import {
  createMockApiClient,
  makeEffective,
  makeEnrollment,
  makeNode,
  makePolicy,
  problem,
} from '../test/fixtures'

const nodeList = { items: [makeNode()], page_info: {} }
const policyList = { items: [makePolicy()], page_info: {} }

describe('node reads', () => {
  it('builds the declared list filter and cursor parameters', async () => {
    const client = createMockApiClient({ GET: { '/nodes': () => nodeList } })
    await listNodes(client, {
      query: 'edge',
      statuses: ['active', 'degraded'],
      groupId: 'group-1',
      limit: 50,
      cursor: 'next',
    })

    const path = client.calls[0]?.path ?? ''
    expect(path).toContain('/nodes?limit=50')
    expect(path).toContain('q=edge')
    expect(path).toContain('node_group_id=group-1')
    expect(path).toContain('status=active')
    expect(path).toContain('status=degraded')
    expect(path).toContain('cursor=next')
  })

  it('uses the default limit and encodes the node id', async () => {
    const client = createMockApiClient({
      GET: {
        '/nodes': () => nodeList,
        '/nodes/node%201': () => makeNode(),
      },
    })

    await listNodes(client)
    expect(client.calls[0]?.path).toBe('/nodes?limit=200')
    await getNode(client, 'node 1')
    expect(client.calls[1]?.path).toBe('/nodes/node%201')
  })

  it('creates a node with its idempotency key', async () => {
    const client = createMockApiClient({ POST: { '/nodes': () => makeNode() } })
    await createNode(client, { display_name: 'edge' }, 'key-1')
    expect(client.calls[0]).toMatchObject({
      method: 'POST',
      path: '/nodes',
      body: { display_name: 'edge' },
      options: { idempotencyKey: 'key-1' },
    })
  })
})

describe('group and policy reads', () => {
  it('lists groups and policies', async () => {
    const client = createMockApiClient({
      GET: {
        '/node-groups': () => ({ items: [], page_info: {} }),
        '/collection-policies': () => policyList,
      },
    })
    await listNodeGroups(client)
    await listCollectionPolicies(client, 'node')
    expect(client.calls[0]?.path).toBe('/node-groups?limit=200')
    expect(client.calls[1]?.path).toBe('/collection-policies?limit=200&scope=node')
  })

  it('reads the effective policy and treats not_found as no policy', async () => {
    const client = createMockApiClient({
      GET: {
        '/nodes/node-1/collection-policy': () => makeEffective(),
      },
    })
    await expect(getEffectivePolicy(client, 'node-1')).resolves.toMatchObject({ revision: 1 })

    const missing = createMockApiClient({ GET: {} })
    await expect(readEffectivePolicy(missing, 'node-1')).resolves.toBeNull()

    const denied = createMockApiClient({
      GET: {
        '/nodes/node-1/collection-policy': () => {
          throw new ApiError(403, problem('permission_denied', 403))
        },
      },
    })
    await expect(readEffectivePolicy(denied, 'node-1')).rejects.toMatchObject({ status: 403 })
  })

  it('creates and revises a policy', async () => {
    const client = createMockApiClient({
      POST: { '/collection-policies': () => makePolicy() },
      PUT: { '/collection-policies/policy-1': () => makePolicy({ revision: 2 }) },
    })
    const input = {
      name: 'Policy',
      scope: 'global' as const,
      categories: ['basic' as const],
      sampling: { normal_seconds: 60, anomaly_seconds: 15, severe_anomaly_seconds: 5 },
      upload: { normal_seconds: 900, anomaly_seconds: 300, severe_anomaly_initial_seconds: 60 },
    }

    await createCollectionPolicy(client, input, 'key-1')
    await reviseCollectionPolicy(client, 'policy-1', input)
    expect(client.calls[0]?.options).toEqual({ idempotencyKey: 'key-1' })
    expect(client.calls[1]).toMatchObject({ method: 'PUT', path: '/collection-policies/policy-1' })
  })
})

describe('events, tasks and agents', () => {
  it('builds node filters', async () => {
    const client = createMockApiClient({
      GET: {
        '/events': () => ({ items: [], page_info: {} }),
        '/tasks': () => ({ items: [], page_info: {} }),
      },
    })
    await listEvents(client, { nodeId: 'node-1', limit: 5 })
    await listTasks(client, { nodeId: 'node-1' })
    expect(client.calls[0]?.path).toBe('/events?limit=5&node_id=node-1')
    expect(client.calls[1]?.path).toBe('/tasks?limit=10&node_id=node-1')
  })

  it("lists all agents and one node's agents", async () => {
    const client = createMockApiClient({
      GET: { '/agents': () => ({ items: [], page_info: {} }) },
    })
    await listAgents(client)
    await listAgentsForNode(client, 'node-1')
    expect(client.calls[0]?.path).toBe('/agents?limit=200')
    expect(client.calls[1]?.path).toBe('/agents?limit=50&node_id=node-1')
  })

  it('issues an enrollment and revokes an agent with idempotency keys', async () => {
    const client = createMockApiClient({
      POST: {
        '/agents/enrollments': () => makeEnrollment(),
        '/agents/agent-1/revoke': () => makeNode(),
      },
    })
    await createEnrollment(client, { node_id: 'node-1', expires_in_seconds: 900 }, 'enroll-key')
    await revokeAgent(client, 'agent-1', { reason_code: 'operator_revoked' }, 'revoke-key')
    expect(client.calls[0]?.options).toEqual({ idempotencyKey: 'enroll-key' })
    expect(client.calls[1]).toMatchObject({
      method: 'POST',
      path: '/agents/agent-1/revoke',
      body: { reason_code: 'operator_revoked' },
      options: { idempotencyKey: 'revoke-key' },
    })
  })

  it('reads task reconciliation history and submits a manual decision', async () => {
    const client = createMockApiClient({
      GET: {
        '/tasks/task-1/reconciliations': () => ({
          items: [
            {
              id: 'recon-1',
              task_id: 'task-1',
              sequence: 1,
              kind: 'automatic',
              decision: 'unresolved',
              from_status: 'unknown',
              to_status: 'unknown',
              attempt: 1,
              evidence_snapshot_id: 'snapshot-1',
              reason: 'automatic_evidence_inconclusive',
              actor_kind: 'service',
              actor_id: 'task_engine',
              correction: false,
              created_at: new Date().toISOString(),
            },
          ],
        }),
      },
      POST: {
        '/tasks/task-1/reconciliations': () => ({ id: 'task-1' }),
      },
    })
    await expect(listTaskReconciliations(client, 'task-1')).resolves.toMatchObject({
      items: [{ decision: 'unresolved' }],
    })
    await reconcileTask(
      client,
      'task-1',
      {
        outcome: 'succeeded',
        evidence_snapshot_id: 'snapshot-1',
        note: 'checked',
        step_up_method: 'totp',
      },
      'reconcile-key-1',
    )
    const post = client.calls.find((call) => call.method === 'POST')
    expect(post?.path).toBe('/tasks/task-1/reconciliations')
    expect(post?.options?.idempotencyKey).toBe('reconcile-key-1')
  })
})
