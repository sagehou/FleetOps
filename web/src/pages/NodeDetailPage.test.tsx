import { fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { ApiError } from '../api/client'
import type { Node } from '../api/schema.gen.js'
import {
  createMockApiClient,
  makeAgent,
  makeEffective,
  makeEnrollment,
  makeEvent,
  makeGroup,
  makeNode,
  makePolicy,
  makeTask,
  nowIso,
  problem,
} from '../test/fixtures'
import { renderWithProviders } from '../test/render'
import { NodeDetailPage } from './NodeDetailPage'

function detailRoutes(node: Node = makeNode({ node_group_id: 'group-1' })) {
  return {
    GET: {
      '/nodes/node-1': () => node,
      '/node-groups': () => ({ items: [makeGroup()], page_info: {} }),
      '/events': () => ({ items: [makeEvent()], page_info: {} }),
      '/tasks': () => ({ items: [makeTask()], page_info: {} }),
      '/agents': () => ({ items: [makeAgent()], page_info: {} }),
      '/collection-policies': () => ({
        items: [makePolicy({ id: 'policy-1', scope: 'global' })],
        page_info: {},
      }),
      '/nodes/node-1/collection-policy': () => makeEffective(),
    },
    POST: {
      '/agents/enrollments': () => makeEnrollment(),
      '/agents/agent-1/revoke': () => makeAgent({ status: 'revoked' }),
    },
  }
}

function renderDetail(node: Node = makeNode({ node_group_id: 'group-1' })) {
  const client = createMockApiClient(detailRoutes(node))
  const view = renderWithProviders(<NodeDetailPage params={{ nodeId: 'node-1' }} />, {
    client,
    path: '/nodes/node-1',
  })
  return { client, ...view }
}

describe('NodeDetailPage', () => {
  it('renders identity, platform and Agent details and switches tabs', async () => {
    renderDetail()

    expect(await screen.findByRole('heading', { name: 'edge-1' })).toBeInTheDocument()
    expect(screen.getByText('Production')).toBeInTheDocument()
    expect(screen.getByText('linux')).toBeInTheDocument()
    expect(screen.getByText('kvm')).toBeInTheDocument()
    expect(screen.getByText('1.2.3')).toBeInTheDocument()
    expect(screen.getByText('SHA256:abc')).toBeInTheDocument()
    expect(screen.getAllByText('Active').length).toBeGreaterThanOrEqual(2)

    fireEvent.click(screen.getByRole('tab', { name: 'Metrics' }))
    expect(
      await screen.findByText('Metric history is not available in this console build yet.'),
    ).toBeInTheDocument()

    fireEvent.click(screen.getByRole('tab', { name: 'Inventory' }))
    expect(
      await screen.findByText(
        'Detailed resource inventory is not available in this console build yet.',
      ),
    ).toBeInTheDocument()

    fireEvent.click(screen.getByRole('tab', { name: 'Events' }))
    expect(await screen.findByText('node.recovered')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('tab', { name: 'Tasks' }))
    expect(await screen.findByText('systemd.restart')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('tab', { name: 'Collection policy' }))
    expect(await screen.findByText('Effective policy')).toBeInTheDocument()
    expect(screen.getAllByText('In use').length).toBeGreaterThan(0)
  })

  it('warns when the node is offline and when a heartbeat is missing', async () => {
    const offline = renderDetail(
      makeNode({ status: 'unreachable', last_heartbeat_at: nowIso(-60 * 40) }),
    )
    expect(
      await screen.findByText('This node is offline. Last known data is shown below.'),
    ).toBeInTheDocument()
    offline.unmount()

    renderDetail(
      makeNode({
        status: 'active',
        agent_registered: false,
        last_heartbeat_at: undefined,
      }),
    )
    expect(
      await screen.findByText('This node is active but has not reported a heartbeat.'),
    ).toBeInTheDocument()
  })

  it('issues a bootstrap token for a pending node', async () => {
    const pending = makeNode({
      status: 'pending',
      agent_registered: false,
      last_heartbeat_at: undefined,
      platform: undefined,
      clock_sync: undefined,
    })
    const client = createMockApiClient({
      ...detailRoutes(pending),
      GET: {
        ...detailRoutes(pending).GET,
        '/agents': () => ({ items: [], page_info: {} }),
      },
    })
    renderWithProviders(<NodeDetailPage params={{ nodeId: 'node-1' }} />, {
      client,
      path: '/nodes/node-1',
    })

    fireEvent.click(await screen.findByRole('button', { name: 'Issue bootstrap token' }))
    fireEvent.click(screen.getByRole('button', { name: 'Issue token' }))
    expect(await screen.findByTestId('bootstrap-token')).toBeInTheDocument()
    expect(client.calls.some((call) => call.path === '/agents/enrollments')).toBe(true)
  })

  it('revokes an active Agent from the detail page', async () => {
    const { client } = renderDetail()
    expect(await screen.findByText('SHA256:abc')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Revoke Agent' }))
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }))

    expect(await screen.findByText('The Agent identity was revoked.')).toBeInTheDocument()
    expect(client.calls.some((call) => call.path === '/agents/agent-1/revoke')).toBe(true)
  })

  it('renders not-found and permission states', async () => {
    const missing = createMockApiClient({ GET: {} })
    const first = renderWithProviders(<NodeDetailPage params={{ nodeId: 'node-1' }} />, {
      client: missing,
      path: '/nodes/node-1',
    })
    expect(await screen.findByText('Not found')).toBeInTheDocument()
    first.unmount()

    const denied = createMockApiClient({
      GET: {
        '/nodes/node-1': () => {
          throw new ApiError(403, problem('permission_denied', 403))
        },
      },
    })
    renderWithProviders(<NodeDetailPage params={{ nodeId: 'node-1' }} />, {
      client: denied,
      path: '/nodes/node-1',
    })
    expect(await screen.findByText('You do not have access')).toBeInTheDocument()
  })

  it('refreshes every panel', async () => {
    const { client } = renderDetail()
    expect(await screen.findByRole('heading', { name: 'edge-1' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    await waitFor(() => {
      expect(client.calls.filter((call) => call.path === '/nodes/node-1').length).toBe(2)
    })
  })
})
