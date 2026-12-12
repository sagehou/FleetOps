/**
 * Locale coverage for the primary Issue #12 workflows.
 *
 * These are page-level assertions, not translator unit tests: they prove the dashboard and
 * node list render their real feature copy and `Intl` output in both shipped locales. The
 * catalog validator proves parity; this test proves the pages actually consume it.
 */

import { screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { DashboardPage } from '../pages/DashboardPage'
import { NodesPage } from '../pages/NodesPage'
import {
  createMockApiClient,
  makeAgent,
  makeEvent,
  makeGroup,
  makeNode,
  makeTask,
} from '../test/fixtures'
import { renderWithProviders } from '../test/render'

function client() {
  return createMockApiClient({
    GET: {
      '/nodes': () => ({
        items: [makeNode({ node_group_id: 'group-1' })],
        page_info: {},
      }),
      '/node-groups': () => ({ items: [makeGroup()], page_info: {} }),
      '/agents': () => ({ items: [makeAgent()], page_info: {} }),
      '/events': () => ({ items: [makeEvent()], page_info: {} }),
      '/tasks': () => ({ items: [makeTask()], page_info: {} }),
    },
  })
}

describe.each([
  ['en-US', 'Fleet summary', 'Create node', 'Online'],
  ['zh-CN', '集群概览', '创建节点', '在线'],
] as const)('%s feature workflows', (locale, summary, createNode, online) => {
  it('renders the dashboard summary', async () => {
    renderWithProviders(<DashboardPage />, { client: client(), locale })
    expect(await screen.findByText(summary)).toBeInTheDocument()
    expect(await screen.findByText(online)).toBeInTheDocument()
  })

  it('renders the node list and its actions', async () => {
    renderWithProviders(<NodesPage />, { client: client(), locale })
    expect(await screen.findByRole('link', { name: 'edge-1' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: createNode })).toBeInTheDocument()
  })
})
