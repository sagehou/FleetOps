import { fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { ApiError } from '../api/client'
import type { Event, Node } from '../api/schema.gen.js'
import {
  createMockApiClient,
  makeEvent,
  makeNode,
  makeTask,
  nowIso,
  problem,
} from '../test/fixtures'
import { renderWithProviders } from '../test/render'
import { DashboardPage } from './DashboardPage'

function metricText(label: string): string {
  const card = screen.getByText(label).closest('.metric-card')
  if (card === null) throw new Error(`metric card ${label} not found`)
  return card.textContent ?? ''
}

describe('DashboardPage', () => {
  it('summarizes nodes and shows recent events and tasks', async () => {
    const nodes: Node[] = [
      makeNode({ id: 'online', display_name: 'online', last_heartbeat_at: nowIso(-30) }),
      makeNode({ id: 'degraded', display_name: 'degraded', status: 'degraded' }),
      makeNode({ id: 'offline', display_name: 'offline', status: 'unreachable' }),
      makeNode({ id: 'stale', display_name: 'stale', last_heartbeat_at: nowIso(-60 * 40) }),
      makeNode({ id: 'pending', display_name: 'pending', status: 'pending' }),
    ]
    const events: Event[] = [
      makeEvent({ id: 'event-1', type: 'metric.anomaly.detected', severity: 'warning' }),
      makeEvent({ id: 'event-2', severity: 'info' }),
    ]

    const client = createMockApiClient({
      GET: {
        '/nodes': () => ({ items: nodes, page_info: {} }),
        '/events': () => ({ items: events, page_info: {} }),
        '/tasks': () => ({
          items: [makeTask({ id: 'task-1', status: 'failed', type: 'package.upgrade' })],
          page_info: {},
        }),
      },
    })

    renderWithProviders(<DashboardPage />, { client })

    expect(await screen.findByRole('heading', { name: 'Fleet summary' })).toBeInTheDocument()
    expect(metricText('Nodes')).toContain('5')
    expect(metricText('Online')).toContain('1')
    expect(metricText('Needs attention')).toContain('1')
    expect(metricText('Offline')).toContain('2')
    expect(metricText('Inactive')).toContain('1')
    expect(metricText('Recent alerts')).toContain('1')
    expect(screen.getByText('metric.anomaly.detected')).toBeInTheDocument()
    expect(screen.getByText('Failed')).toBeInTheDocument()
    expect(screen.getByText('package.upgrade')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'View all' })).toHaveAttribute('href', '/tasks')
  })

  it('offers the nodes page when the fleet is empty', async () => {
    const client = createMockApiClient({
      GET: {
        '/nodes': () => ({ items: [], page_info: {} }),
        '/events': () => ({ items: [], page_info: {} }),
        '/tasks': () => ({ items: [], page_info: {} }),
      },
    })

    const { history } = renderWithProviders(<DashboardPage />, { client })
    expect(await screen.findByText('No nodes have been added yet.')).toBeInTheDocument()
    expect(screen.getByText('No events have been recorded yet.')).toBeInTheDocument()
    expect(screen.getByText('No tasks have run yet.')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Go to nodes' }))
    expect(history.location().pathname).toBe('/nodes')
  })

  it('shows a permission state for a denied node read', async () => {
    const client = createMockApiClient({
      GET: {
        '/nodes': () => {
          throw new ApiError(403, problem('permission_denied', 403))
        },
        '/events': () => ({ items: [], page_info: {} }),
        '/tasks': () => ({ items: [], page_info: {} }),
      },
    })

    renderWithProviders(<DashboardPage />, { client })
    expect(await screen.findByText('You do not have access')).toBeInTheDocument()
  })

  it('shows a localized error for a failed events read without hiding the summary', async () => {
    const client = createMockApiClient({
      GET: {
        '/nodes': () => ({ items: [makeNode()], page_info: {} }),
        '/events': () => {
          throw new ApiError(503, problem('dependency_unavailable', 503))
        },
        '/tasks': () => ({ items: [], page_info: {} }),
      },
    })

    renderWithProviders(<DashboardPage />, { client })
    expect(await screen.findByText('Fleet summary')).toBeInTheDocument()
    expect(
      await screen.findByText('A required service is unavailable. Try again shortly.'),
    ).toBeInTheDocument()
  })

  it('retries every panel from the refresh action', async () => {
    const loadNodes = vi.fn(() => ({ items: [makeNode()], page_info: {} }))
    const loadEvents = vi.fn(() => ({ items: [], page_info: {} }))
    const loadTasks = vi.fn(() => ({ items: [], page_info: {} }))
    const client = createMockApiClient({
      GET: {
        '/nodes': loadNodes,
        '/events': loadEvents,
        '/tasks': loadTasks,
      },
    })

    renderWithProviders(<DashboardPage />, { client })
    expect(await screen.findByText('Fleet summary')).toBeInTheDocument()
    const refresh = screen.getAllByRole('button', { name: 'Refresh' })[0]
    if (refresh === undefined) throw new Error('refresh button missing')
    fireEvent.click(refresh)

    await waitFor(() => {
      expect(loadNodes).toHaveBeenCalledTimes(2)
      expect(loadEvents).toHaveBeenCalledTimes(2)
      expect(loadTasks).toHaveBeenCalledTimes(2)
    })
  })
})
