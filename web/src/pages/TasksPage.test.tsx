import { fireEvent, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { createMockApiClient, makeTask } from '../test/fixtures'
import { renderWithProviders } from '../test/render'
import { TasksPage } from './TasksPage'

describe('TasksPage', () => {
  it('lists tasks, selects a row into the inspector and flags unknown outcomes', async () => {
    const client = createMockApiClient({
      GET: {
        '/tasks': () => ({
          items: [
            makeTask({
              id: 'task-1',
              type: 'package.upgrade',
              status: 'succeeded',
              risk: 'medium',
            }),
            makeTask({
              id: 'task-2',
              type: 'systemd.stop',
              status: 'unknown',
              risk: 'high',
              plan_id: 'plan-9',
            }),
          ],
          page_info: {},
        }),
      },
    })

    renderWithProviders(<TasksPage />, { client })

    expect(await screen.findByRole('table', { name: 'Tasks' })).toBeInTheDocument()
    expect(screen.getByText('Task details')).toBeInTheDocument()
    expect(screen.getAllByText('task-1').length).toBeGreaterThan(0)

    fireEvent.click(screen.getByText('systemd.stop'))
    expect(screen.getByText('Outcome unknown')).toBeInTheDocument()
    expect(screen.getByText('plan-9')).toBeInTheDocument()
  })

  it('shows the empty state when no tasks exist', async () => {
    const client = createMockApiClient({
      GET: {
        '/tasks': () => ({ items: [], page_info: {} }),
      },
    })

    renderWithProviders(<TasksPage />, { client })
    expect(await screen.findByText('No tasks have run for this node.')).toBeInTheDocument()
  })
})
