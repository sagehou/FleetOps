import { fireEvent, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'

import { ApiError } from '../api/client'
import { createMockApiClient, makeTask, problem } from '../test/fixtures'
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
        '/tasks/task-1/reconciliations': () => ({ items: [] }),
        '/tasks/task-2/reconciliations': () => ({ items: [] }),
      },
    })

    renderWithProviders(<TasksPage />, { client })

    expect(await screen.findByRole('table', { name: 'Tasks' })).toBeInTheDocument()
    expect(screen.getByText('Task details')).toBeInTheDocument()
    expect(screen.getAllByText('task-1').length).toBeGreaterThan(0)

    expect(screen.getByRole('alert')).toHaveTextContent('Outcome unknown')
    expect(screen.queryByText('plan-9')).not.toBeInTheDocument()
    const select = screen.getByRole('button', { name: 'systemd.stop task-2' })
    select.focus()
    await userEvent.setup().keyboard('{Enter}')
    expect(select).toHaveAttribute('aria-pressed', 'true')
    expect(screen.getByText('Outcome unknown')).toBeInTheDocument()
    expect(screen.getByText('plan-9')).toBeInTheDocument()
  })

  it('refetches each cursor and starts a new search for unknown outcomes', async () => {
    const client = createMockApiClient({
      GET: {
        '/tasks': ({ path }) => {
          const query = new URL(path, 'https://example.test').searchParams
          if (query.get('status') === 'unknown') {
            expect(query.has('cursor')).toBe(false)
            return { items: [], page_info: {} }
          }
          const id = query.get('cursor') ?? 'first'
          const next = id === 'first' ? 'second+/' : 'third'
          return {
            items: [makeTask({ id })],
            page_info: id === 'third' ? {} : { has_more: true, next_cursor: next },
          }
        },
        '/tasks/first/reconciliations': () => ({ items: [] }),
        '/tasks/second%2B%2F/reconciliations': () => ({ items: [] }),
        '/tasks/third/reconciliations': () => ({ items: [] }),
      },
    })
    renderWithProviders(<TasksPage />, { client })
    const next = () => screen.findByRole('button', { name: 'Next page' })
    fireEvent.click(await next())
    expect(await screen.findAllByText('second+/')).toHaveLength(2)
    fireEvent.click(await next())
    expect(await screen.findAllByText('third')).toHaveLength(2)
    expect(screen.queryByRole('button', { name: 'Next page' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Previous page' }))
    expect(await screen.findAllByText('second+/')).toHaveLength(2)
    fireEvent.click(screen.getByRole('checkbox', { name: 'Unknown outcomes only' }))
    expect(await screen.findByText('No unknown outcomes.')).toBeInTheDocument()
    expect(screen.queryByText('second+/')).not.toBeInTheDocument()
  })

  it('clears the inspector on denial and can restart from the first page', async () => {
    const client = createMockApiClient({
      GET: {
        '/tasks': ({ path }) => {
          if (path.includes('cursor=')) throw new ApiError(403, problem('permission_denied', 403))
          return {
            items: [makeTask({ id: 'previous-task', status: 'succeeded' })],
            page_info: { has_more: true, next_cursor: 'next' },
          }
        },
        '/tasks/previous-task/reconciliations': () => ({ items: [] }),
      },
    })
    renderWithProviders(<TasksPage />, { client })
    fireEvent.click(await screen.findByRole('button', { name: 'Next page' }))
    expect(await screen.findByRole('alert')).toBeInTheDocument()
    expect(screen.queryByText('previous-task')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'First page' }))
    expect(await screen.findAllByText('previous-task')).toHaveLength(2)
  })

  it('shows the empty state when no tasks exist', async () => {
    const client = createMockApiClient({
      GET: {
        '/tasks': () => ({ items: [], page_info: {} }),
      },
    })

    renderWithProviders(<TasksPage />, { client })
    expect(await screen.findByText('No tasks have run yet.')).toBeInTheDocument()
  })

  it('shows reconciliation history and submits an evidence-backed manual decision', async () => {
    const record = {
      id: 'recon-1',
      task_id: 'task-u',
      sequence: 1,
      kind: 'automatic' as const,
      decision: 'unresolved' as const,
      from_status: 'unknown' as const,
      to_status: 'unknown' as const,
      attempt: 1,
      evidence_snapshot_id: 'snapshot-1',
      reason: 'automatic_evidence_inconclusive',
      actor_kind: 'service' as const,
      actor_id: 'task_engine',
      correction: false,
      created_at: new Date().toISOString(),
    }
    let historyCalls = 0
    const client = createMockApiClient({
      GET: {
        '/tasks': () => ({
          items: [makeTask({ id: 'task-u', status: 'unknown', risk: 'high' })],
          page_info: {},
        }),
        '/tasks/task-u/reconciliations': () => {
          historyCalls += 1
          return { items: [record] }
        },
      },
      POST: {
        '/tasks/task-u/reconciliations': () =>
          makeTask({ id: 'task-u', status: 'succeeded', risk: 'high' }),
      },
    })
    renderWithProviders(<TasksPage />, { client })
    expect(await screen.findByText('Reconciliation history')).toBeInTheDocument()
    expect(await screen.findByText('automatic_evidence_inconclusive')).toBeInTheDocument()
    expect(screen.getByText('snapshot-1')).toBeInTheDocument()
    await userEvent.selectOptions(screen.getByLabelText('Outcome'), 'succeeded')
    await userEvent.type(screen.getByLabelText('Evidence snapshot'), 'snapshot-2')
    await userEvent.type(screen.getByLabelText('Reason'), 'checked the host receipt')
    await userEvent.selectOptions(screen.getByLabelText('MFA method'), 'totp')
    await userEvent.click(screen.getByRole('button', { name: 'Record decision' }))
    expect(await screen.findByText('Decision recorded.')).toBeInTheDocument()
    const post = client.calls.find((call) => call.method === 'POST')
    expect(post?.path).toBe('/tasks/task-u/reconciliations')
    expect(post?.body).toEqual({
      outcome: 'succeeded',
      evidence_snapshot_id: 'snapshot-2',
      note: 'checked the host receipt',
      step_up_method: 'totp',
    })
    expect(post?.options?.idempotencyKey?.length).toBeGreaterThanOrEqual(8)
    expect(historyCalls).toBeGreaterThanOrEqual(2)
  })

  it('shows the translated error when a manual decision is refused', async () => {
    const client = createMockApiClient({
      GET: {
        '/tasks': () => ({
          items: [makeTask({ id: 'task-u', status: 'unknown', risk: 'high' })],
          page_info: {},
        }),
        '/tasks/task-u/reconciliations': () => ({ items: [] }),
      },
      POST: {
        '/tasks/task-u/reconciliations': () => {
          throw new ApiError(409, problem('idempotency_conflict', 409))
        },
      },
    })
    renderWithProviders(<TasksPage />, { client })
    await userEvent.type(await screen.findByLabelText('Evidence snapshot'), 'snapshot-1')
    await userEvent.type(screen.getByLabelText('Reason'), 'checked')
    await userEvent.click(screen.getByRole('button', { name: 'Record decision' }))
    expect(await screen.findByText(/already used|idempotency/i)).toBeInTheDocument()
  })
})
