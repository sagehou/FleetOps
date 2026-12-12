import { fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { ApiError } from '../../api/client'
import type { CollectionPolicy } from '../../api/schema.gen.js'
import {
  createMockApiClient,
  makeEffective,
  makeGroup,
  makeNode,
  makePolicy,
  problem,
} from '../../test/fixtures'
import { renderWithProviders } from '../../test/render'
import { NodePolicyPanel } from './NodePolicyPanel'

const node = makeNode({ node_group_id: 'group-1' })
const group = makeGroup()

function policyRoutes(options: {
  policies?: CollectionPolicy[]
  effectivePolicyId?: string
  mutate?: () => CollectionPolicy
  missingEffective?: boolean
}) {
  const policies = options.policies ?? [makePolicy({ id: 'global', scope: 'global' })]
  return {
    GET: {
      '/collection-policies': () => ({ items: policies, page_info: {} }),
      ...(options.missingEffective === true
        ? {}
        : {
            '/nodes/node-1/collection-policy': () =>
              makeEffective({
                resolved_from: options.effectivePolicyId === 'node' ? 'node' : 'global',
                policy_id: options.effectivePolicyId ?? 'global',
              }),
          }),
    },
    POST: { '/collection-policies': () => options.mutate?.() ?? makePolicy() },
    PUT: {
      '/collection-policies/node-policy': () =>
        options.mutate?.() ?? makePolicy({ id: 'node-policy', scope: 'node' }),
    },
  }
}

describe('NodePolicyPanel', () => {
  it('shows the effective revision and marks the winning tier', async () => {
    const policies = [
      makePolicy({ id: 'global', name: 'Global default', scope: 'global' }),
      makePolicy({
        id: 'node-policy',
        name: 'Node default',
        scope: 'node',
        scope_id: 'node-1',
      }),
      makePolicy({
        id: 'group-policy',
        name: 'Group default',
        scope: 'node_group',
        scope_id: 'group-1',
      }),
    ]

    const client = createMockApiClient(policyRoutes({ policies, effectivePolicyId: 'node-policy' }))
    renderWithProviders(<NodePolicyPanel node={node} groups={[group]} />, { client })

    expect(await screen.findByText('Effective policy')).toBeInTheDocument()
    expect(screen.getByText('Node default')).toBeInTheDocument()
    expect(screen.getByText('Production group')).toBeInTheDocument()
    expect(screen.getByText('In use')).toBeInTheDocument()
    expect(screen.getAllByText('Overridden').length).toBeGreaterThanOrEqual(2)
    expect(screen.getAllByText('Revision 1').length).toBeGreaterThan(0)
  })

  it('creates a node override from the inherited values', async () => {
    const client = createMockApiClient(
      policyRoutes({
        mutate: () => makePolicy({ id: 'node-policy', scope: 'node', scope_id: 'node-1' }),
      }),
    )
    renderWithProviders(<NodePolicyPanel node={node} groups={[]} />, { client })
    expect(await screen.findByText('Effective policy')).toBeInTheDocument()

    const override = screen.getAllByRole('button', { name: 'Override for this node' })[0]
    if (override === undefined) throw new Error('override button missing')
    fireEvent.click(override)
    expect(screen.getByRole('dialog', { name: 'Create node policy' })).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Edge override' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create policy' }))

    expect(await screen.findByText('The collection policy was saved.')).toBeInTheDocument()
    const createCall = client.calls.find((call) => call.method === 'POST')
    expect(createCall?.body).toMatchObject({
      name: 'Edge override',
      scope: 'node',
      scope_id: 'node-1',
    })
    expect(createCall?.options?.idempotencyKey).toBeTruthy()
  })

  it('revises an existing node policy', async () => {
    const existing = makePolicy({
      id: 'node-policy',
      name: 'Node default',
      scope: 'node',
      scope_id: 'node-1',
    })
    const client = createMockApiClient(
      policyRoutes({
        policies: [makePolicy({ id: 'global', scope: 'global' }), existing],
        effectivePolicyId: 'node-policy',
        mutate: () => ({ ...existing, revision: 2 }),
      }),
    )
    renderWithProviders(<NodePolicyPanel node={node} groups={[]} />, { client })
    expect(await screen.findByText('Effective policy')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Edit node policy' }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Node default v2' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save revision' }))

    expect(await screen.findByText('The collection policy was saved.')).toBeInTheDocument()
    const putCall = client.calls.find((call) => call.method === 'PUT')
    expect(putCall).toMatchObject({
      path: '/collection-policies/node-policy',
      body: { name: 'Node default v2', scope: 'node', scope_id: 'node-1' },
    })
  })

  it('renders an empty policy state when no tier is defined', async () => {
    const client = createMockApiClient(policyRoutes({ policies: [], missingEffective: true }))
    renderWithProviders(<NodePolicyPanel node={node} groups={[]} />, { client })

    expect(
      await screen.findByText('No collection policy is defined for this node yet.'),
    ).toBeInTheDocument()
    expect(screen.getAllByText('Not set').length).toBeGreaterThanOrEqual(1)
    const override = screen.getAllByRole('button', { name: 'Override for this node' })[0]
    if (override === undefined) throw new Error('override button missing')
    fireEvent.click(override)
    expect(screen.getByRole('dialog', { name: 'Create node policy' })).toBeInTheDocument()
  })

  it('shows a permission failure', async () => {
    const client = createMockApiClient({
      GET: {
        '/collection-policies': () => {
          throw new ApiError(403, problem('permission_denied', 403))
        },
      },
    })
    renderWithProviders(<NodePolicyPanel node={node} groups={[]} />, { client })
    expect(await screen.findByText('You do not have access')).toBeInTheDocument()
  })

  it('shows an error while saving and keeps the editor open', async () => {
    const client = createMockApiClient({
      ...policyRoutes({}),
      POST: {
        '/collection-policies': () => {
          throw new ApiError(422, problem('validation_failed', 422))
        },
      },
    })
    renderWithProviders(<NodePolicyPanel node={node} groups={[]} />, { client })
    expect(await screen.findByText('Effective policy')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Override for this node' }))
    fireEvent.click(screen.getByRole('button', { name: 'Create policy' }))
    expect(
      await screen.findByText(
        'Some fields are invalid. Check the highlighted values and try again.',
      ),
    ).toBeInTheDocument()
    expect(screen.getByRole('dialog', { name: 'Create node policy' })).toBeInTheDocument()
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Create policy' })).toBeEnabled()
    })
  })
})
