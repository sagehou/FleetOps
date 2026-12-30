import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { ApiError } from '../api/client'
import type { Node } from '../api/schema.gen.js'
import {
  createMockApiClient,
  makeAgent,
  makeGroup,
  makeNode,
  problem,
  type ApiMockCall,
} from '../test/fixtures'
import { renderWithProviders } from '../test/render'
import { NodesPage } from './NodesPage'

function nodeList(items: Node[] = [makeNode()]) {
  return { items, page_info: {} }
}

function baseRoutes(items: Node[] = [makeNode()]) {
  return {
    GET: {
      '/nodes': () => nodeList(items),
      '/node-groups': () => ({ items: [makeGroup()], page_info: {} }),
      '/agents': () => ({ items: [makeAgent()], page_info: {} }),
    },
    POST: {
      '/nodes': () => makeNode({ id: 'new-node', display_name: 'new-edge' }),
    },
  }
}

describe('NodesPage', () => {
  it('renders node metadata, platform, Agent version and heartbeat', async () => {
    const client = createMockApiClient(baseRoutes())
    renderWithProviders(<NodesPage />, { client })

    expect(await screen.findByRole('link', { name: 'edge-1' })).toBeInTheDocument()
    expect(screen.getByText('Production')).toBeInTheDocument()
    expect(screen.getByText('linux and amd64')).toBeInTheDocument()
    expect(screen.getByText('1.2.3')).toBeInTheDocument()
    expect(screen.getByText('prod')).toBeInTheDocument()
    expect(screen.getAllByText('Active').length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText('Online')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'edge-1' })).toHaveAttribute('href', '/nodes/node-1')
  })

  it('follows opaque cursors and refetches earlier pages', async () => {
    const paths: string[] = []
    const client = createMockApiClient({
      GET: {
        ...baseRoutes().GET,
        '/nodes': ({ path }: ApiMockCall) => {
          paths.push(path)
          if (path.includes('cursor=last')) return nodeList([makeNode({ display_name: 'third' })])
          if (path.includes('cursor='))
            return {
              items: [makeNode({ display_name: 'second' })],
              page_info: { next_cursor: 'last' },
            }
          return { items: [makeNode()], page_info: { next_cursor: 'a+/=' } }
        },
      },
    })
    renderWithProviders(<NodesPage />, { client })
    expect(await screen.findByText('1 node on this page')).toBeInTheDocument()
    expect(screen.getByText('Sort within this page')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Next page' }))
    expect(await screen.findByText('second')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Next page' }))
    expect(await screen.findByText('third')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Next page' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Previous page' }))
    expect(await screen.findByText('second')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'First page' }))
    expect(await screen.findByText('edge-1')).toBeInTheDocument()
    const first = '/nodes?limit=200'
    const second = first + '&cursor=a%2B%2F%3D'
    expect(paths.slice(-5)).toEqual([first, second, first + '&cursor=last', second, first])
  })

  it('drops old nodes on a denied page and allows a fresh first page', async () => {
    const client = createMockApiClient({
      GET: {
        ...baseRoutes().GET,
        '/nodes': ({ path }: ApiMockCall) => {
          if (path.includes('cursor=')) throw new ApiError(403, problem('permission_denied', 403))
          return { items: [makeNode()], page_info: { next_cursor: 'more' } }
        },
      },
    })
    renderWithProviders(<NodesPage />, { client })
    fireEvent.click(await screen.findByRole('button', { name: 'Next page' }))
    expect(await screen.findByText('You do not have access')).toBeInTheDocument()
    expect(screen.queryByText('edge-1')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'First page' }))
    expect(await screen.findByText('edge-1')).toBeInTheDocument()
  })

  it('sends search, status and group filters to the API and clears them', async () => {
    let lastPath = ''
    const list = vi.fn((call: ApiMockCall) => {
      lastPath = call.path
      return call.path.includes('cursor=')
        ? nodeList([makeNode({ display_name: 'second' })])
        : { items: [makeNode()], page_info: { next_cursor: 'more' } }
    })
    const client = createMockApiClient({
      ...baseRoutes(),
      GET: {
        ...baseRoutes().GET,
        '/nodes': list,
      },
    })
    renderWithProviders(<NodesPage />, { client })
    expect(await screen.findByRole('link', { name: 'edge-1' })).toBeInTheDocument()

    const advance = async () => {
      fireEvent.click(await screen.findByRole('button', { name: 'Next page' }))
      expect(await screen.findByText('second')).toBeInTheDocument()
      expect(lastPath).toContain('cursor=more')
    }
    await advance()
    fireEvent.change(screen.getByLabelText('Search'), { target: { value: ' edge ' } })
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }))
    await waitFor(() => {
      expect(lastPath).toContain('q=edge')
      expect(lastPath).not.toContain('cursor=')
    })
    await advance()

    fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'degraded' } })
    await waitFor(() => {
      expect(lastPath).toContain('status=degraded')
      expect(lastPath).not.toContain('cursor=')
    })
    await advance()

    fireEvent.change(screen.getByLabelText('Group'), { target: { value: 'group-1' } })
    await waitFor(() => {
      expect(lastPath).toContain('node_group_id=group-1')
      expect(lastPath).not.toContain('cursor=')
    })
    await advance()

    expect(lastPath).toContain('q=edge')
    expect(lastPath).toContain('status=degraded')
    expect(lastPath).toContain('node_group_id=group-1')
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    await waitFor(() => {
      expect(lastPath).toBe('/nodes?limit=200')
    })
  })

  it('creates a node with a validated draft and an idempotency key', async () => {
    const client = createMockApiClient(baseRoutes())
    const { history } = renderWithProviders(<NodesPage />, { client })
    expect(await screen.findByRole('link', { name: 'edge-1' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Create node' }))
    fireEvent.click(screen.getByRole('button', { name: 'Create' }))
    expect(await screen.findByText('Enter a display name.')).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Display name'), { target: { value: ' new-edge ' } })
    fireEvent.change(screen.getByLabelText('Hostname'), {
      target: { value: 'new.example.test' },
    })
    fireEvent.change(screen.getByLabelText('Node group'), { target: { value: 'group-1' } })
    fireEvent.change(screen.getByLabelText('Tags'), { target: { value: 'edge, staging' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create' }))

    await waitFor(() => {
      expect(history.location().pathname).toBe('/nodes/new-node')
    })
    const createCall = client.calls.find((call) => call.method === 'POST')
    expect(createCall).toMatchObject({
      path: '/nodes',
      body: {
        display_name: 'new-edge',
        hostname: 'new.example.test',
        node_group_id: 'group-1',
        tags: ['edge', 'staging'],
      },
    })
    expect(createCall?.options?.idempotencyKey).toBeTruthy()
  })

  it('keeps the draft when the dialog is cancelled and reopened', async () => {
    const client = createMockApiClient(baseRoutes())
    renderWithProviders(<NodesPage />, { client })
    expect(await screen.findByRole('link', { name: 'edge-1' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Create node' }))
    fireEvent.change(screen.getByLabelText('Display name'), { target: { value: 'draft-edge' } })
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Create node' }))
    expect(screen.getByLabelText('Display name')).toHaveValue('draft-edge')
  })

  it('shows a localized conflict when creation fails', async () => {
    const client = createMockApiClient({
      ...baseRoutes(),
      POST: {
        '/nodes': () => {
          throw new ApiError(409, problem('conflict', 409))
        },
      },
    })
    renderWithProviders(<NodesPage />, { client })
    expect(await screen.findByRole('link', { name: 'edge-1' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Create node' }))
    fireEvent.change(screen.getByLabelText('Display name'), { target: { value: 'edge' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create' }))

    expect(
      await screen.findByText('The item changed since you loaded it. Reload and try again.'),
    ).toBeInTheDocument()
  })

  it('renders an empty state and a permission state', async () => {
    const empty = createMockApiClient(baseRoutes([]))
    const first = renderWithProviders(<NodesPage />, { client: empty })
    expect(await screen.findByText('No nodes have been added yet.')).toBeInTheDocument()
    first.unmount()

    const denied = createMockApiClient({
      ...baseRoutes(),
      GET: {
        ...baseRoutes().GET,
        '/nodes': () => {
          throw new ApiError(403, problem('permission_denied', 403))
        },
      },
    })
    renderWithProviders(<NodesPage />, { client: denied })
    expect(await screen.findByText('You do not have access')).toBeInTheDocument()
  })

  it('renders an unknown Agent as a muted value', async () => {
    const client = createMockApiClient({
      ...baseRoutes(),
      GET: {
        ...baseRoutes().GET,
        '/agents': () => ({ items: [], page_info: {} }),
      },
    })
    const { container } = renderWithProviders(<NodesPage />, { client })
    expect(await screen.findByRole('link', { name: 'edge-1' })).toBeInTheDocument()

    const table = screen.getByRole('table', { name: 'Node list' })
    expect(within(table).getByText('No Agent')).toBeInTheDocument()
    expect(container.querySelector('.badge-stack')).not.toBeNull()
  })
})
