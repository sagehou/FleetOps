import { fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { ApiError } from '../api/client'
import type { CollectionPolicy } from '../api/schema.gen.js'
import {
  createMockApiClient,
  makeEffective,
  makeGroup,
  makeNode,
  makePolicy,
  problem,
} from '../test/fixtures'
import { renderWithProviders } from '../test/render'
import { CollectionPoliciesPage } from './CollectionPoliciesPage'

interface RoutesOptions {
  readonly policies?: readonly CollectionPolicy[]
  readonly nodes?: ReturnType<typeof makeNode>[]
  readonly effective?: ReturnType<typeof makeEffective> | null
  readonly post?: () => CollectionPolicy
  readonly put?: () => CollectionPolicy
}

function routes(options: RoutesOptions = {}) {
  const policies = options.policies ?? []
  const nodes = options.nodes ?? [makeNode()]
  return {
    GET: {
      '/collection-policies': () => ({ items: policies, page_info: {} }),
      '/node-groups': () => ({ items: [makeGroup()], page_info: {} }),
      '/nodes': () => ({ items: nodes, page_info: {} }),
      ...(options.effective === null
        ? {}
        : {
            '/nodes/node-1/collection-policy': () =>
              options.effective ?? makeEffective({ policy_id: 'global-policy' }),
          }),
    },
    POST: {
      '/collection-policies': () =>
        options.post?.() ?? makePolicy({ id: 'new-policy', scope: 'global' }),
    },
    PUT: {
      '/collection-policies/global-policy': () =>
        options.put?.() ?? makePolicy({ id: 'global-policy', scope: 'global', revision: 2 }),
      '/collection-policies/node-policy': () =>
        options.put?.() ?? makePolicy({ id: 'node-policy', scope: 'node', revision: 2 }),
    },
  }
}

const globalPolicy = makePolicy({ id: 'global-policy', scope: 'global', name: 'Global default' })
const nodePolicy = makePolicy({
  id: 'node-policy',
  scope: 'node',
  scope_id: 'node-1',
  name: 'Node default',
})

function clickFirstButton(name: string): void {
  const button = screen.getAllByRole('button', { name })[0]
  if (button === undefined) throw new Error(`button ${name} not found`)
  fireEvent.click(button)
}

describe('CollectionPoliciesPage', () => {
  it('shows the global policy and the effective tier for a selected node', async () => {
    const client = createMockApiClient(
      routes({
        policies: [globalPolicy, nodePolicy],
        effective: makeEffective({ resolved_from: 'node', policy_id: 'node-policy' }),
      }),
    )
    renderWithProviders(<CollectionPoliciesPage />, { client })

    expect(await screen.findByRole('heading', { name: 'Global policy' })).toBeInTheDocument()
    expect(screen.getAllByText('Global default').length).toBeGreaterThanOrEqual(1)
    fireEvent.change(await screen.findByLabelText('Node'), { target: { value: 'node-1' } })

    expect(await screen.findByText('Effective policy')).toBeInTheDocument()
    expect(screen.getAllByText('Node default').length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText('In use')).toBeInTheDocument()
    expect(screen.getAllByText('Overridden').length).toBeGreaterThanOrEqual(1)
  })

  it('revises the global policy', async () => {
    const client = createMockApiClient(routes({ policies: [globalPolicy] }))
    renderWithProviders(<CollectionPoliciesPage />, { client })
    expect(await screen.findByRole('heading', { name: 'Global policy' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Edit global policy' }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Global v2' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save revision' }))

    expect(await screen.findByText('The collection policy was saved.')).toBeInTheDocument()
    expect(client.calls.some((call) => call.method === 'PUT')).toBe(true)
  })

  it('creates a global policy and a node override', async () => {
    const client = createMockApiClient(
      routes({ policies: [], effective: makeEffective({ policy_id: 'global-policy' }) }),
    )
    renderWithProviders(<CollectionPoliciesPage />, { client })

    expect(await screen.findByText('No global policy has been created.')).toBeInTheDocument()
    clickFirstButton('Create global policy')
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Fleet default' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create policy' }))
    expect(await screen.findByText('The collection policy was saved.')).toBeInTheDocument()

    fireEvent.change(await screen.findByLabelText('Node'), { target: { value: 'node-1' } })
    expect(await screen.findByText('Effective policy')).toBeInTheDocument()
    clickFirstButton('Override for this node')
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Node override' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create policy' }))

    await waitFor(() => {
      const posts = client.calls.filter((call) => call.method === 'POST')
      expect(posts.length).toBe(2)
      expect(posts[1]?.body).toMatchObject({ scope: 'node', scope_id: 'node-1' })
    })
  })

  it('validates the form before sending a request', async () => {
    const client = createMockApiClient(routes({ policies: [globalPolicy] }))
    renderWithProviders(<CollectionPoliciesPage />, { client })
    expect(await screen.findByRole('heading', { name: 'Global policy' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Edit global policy' }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: '' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save revision' }))

    expect(await screen.findByText('Enter a value.')).toBeInTheDocument()
    expect(client.calls.some((call) => call.method === 'PUT')).toBe(false)
  })

  it('renders the empty node state and a permission failure', async () => {
    const empty = createMockApiClient(routes({ nodes: [] }))
    const first = renderWithProviders(<CollectionPoliciesPage />, { client: empty })
    expect(await screen.findByText('No nodes have been added yet.')).toBeInTheDocument()
    first.unmount()

    const denied = createMockApiClient({
      ...routes(),
      GET: {
        ...routes().GET,
        '/collection-policies': () => {
          throw new ApiError(403, problem('permission_denied', 403))
        },
      },
    })
    renderWithProviders(<CollectionPoliciesPage />, { client: denied })
    expect(await screen.findByText('You do not have access')).toBeInTheDocument()
  })
})
