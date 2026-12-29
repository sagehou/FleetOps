/**
 * Mocked-API end-to-end flow.
 *
 * This test boots the real console composition (session gateway, API client, router, catalog)
 * against an in-process HTTP double. It is the closest automated equivalent to clicking
 * through a Control Plane: every page request goes through `createApiClient`, the session
 * bootstrap probes the same routes, and navigation uses the real link table.
 */

import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { App } from '../App'
import { createApiClient } from '../api/client'
import type { AuthSession } from '../api/schema.gen.js'
import { createHttpSessionGateway } from '../api/session'
import { createMemoryHistory } from '../router/history'
import {
  createMockFetch,
  makeAgent,
  makeEffective,
  makeEnrollment,
  makeEvent,
  makeGroup,
  makeNode,
  makePolicy,
  makeTask,
  nowIso,
} from './fixtures'

const session: AuthSession = {
  user: {
    id: 'user-1',
    username: 'admin',
    display_name: 'Administrator',
    role: 'owner',
    status: 'active',
    mfa_enrolled: true,
    created_at: '2026-01-02T03:04:05Z',
    updated_at: '2026-01-03T04:05:06Z',
  },
  session: {
    id: 'session-1',
    created_at: '2026-01-02T03:04:05Z',
    last_seen_at: '2026-01-02T03:04:05Z',
    idle_expires_at: '2026-01-02T03:34:05Z',
    absolute_expires_at: '2026-01-02T15:04:05Z',
    current: true,
  },
  csrf_token: 'csrf-token',
}

function routes() {
  return {
    'GET /auth/setup/status': () => ({ status: 200, body: { setup_required: false } }),
    'GET /auth/session': () => ({ status: 200, body: session }),
    'GET /nodes': () => ({ status: 200, body: { items: [makeNode()], page_info: {} } }),
    'GET /nodes/node-1': () => ({ status: 200, body: makeNode() }),
    'GET /node-groups': () => ({ status: 200, body: { items: [makeGroup()], page_info: {} } }),
    'GET /agents': () => ({
      status: 200,
      body: { items: [makeAgent()], page_info: {} },
    }),
    'GET /events': () => ({
      status: 200,
      body: {
        items: [makeEvent({ occurred_at: nowIso(-300) })],
        page_info: {},
      },
    }),
    'GET /tasks': () => ({
      status: 200,
      body: { items: [makeTask()], page_info: {} },
    }),
    'GET /collection-policies': () => ({
      status: 200,
      body: {
        items: [makePolicy({ id: 'policy-1', scope: 'global' })],
        page_info: {},
      },
    }),
    'GET /nodes/node-1/collection-policy': () => ({
      status: 200,
      body: makeEffective({ policy_id: 'policy-1' }),
    }),
    'POST /agents/enrollments': () => ({ status: 201, body: makeEnrollment() }),
  }
}

describe('mocked API end-to-end', () => {
  it('shows the saved account language on a fresh device after a Settings change', async () => {
    let language = 'en-US'
    const profile = () => ({
      user_id: session.user.id,
      username: session.user.username,
      created_at: session.user.created_at,
      updated_at: session.user.updated_at,
      locale_settings: {
        preferred_locale: language,
        timezone: 'Asia/Shanghai',
        time_format: 'h24',
      },
    })
    const fetchImpl = createMockFetch({
      ...routes(),
      'GET /profile': () => ({ status: 200, body: profile() }),
      'PATCH /profile': (call) => {
        if (JSON.stringify(call.body) !== '{"preferred_locale":"zh-CN"}') return { status: 422 }
        language = 'zh-CN'
        return { status: 200, body: profile() }
      },
    })
    const openSettings = () => {
      const client = createApiClient({ fetchImpl })
      return render(
        <App
          sessionGateway={createHttpSessionGateway(client)}
          apiClient={client}
          history={createMemoryHistory('/settings')}
          localeStorage={null}
          themeStorage={null}
          acceptedLanguages={['en-US']}
        />,
      )
    }
    const first = openSettings()
    expect(await screen.findByRole('heading', { name: 'Settings' })).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Language'), { target: { value: 'zh-CN' } })
    await waitFor(() => expect(language).toBe('zh-CN'))
    first.unmount()
    openSettings()
    expect(await screen.findByRole('heading', { name: '设置' })).toBeInTheDocument()
    expect(fetchImpl.calls.filter((call) => call.method === 'PATCH')).toHaveLength(1)
  })

  it('walks dashboard, node list, node detail and policy pages', async () => {
    const fetchImpl = createMockFetch(routes())
    const client = createApiClient({ fetchImpl })
    const history = createMemoryHistory('/')

    render(
      <App
        sessionGateway={createHttpSessionGateway(client)}
        apiClient={client}
        history={history}
        localeStorage={null}
        themeStorage={null}
        acceptedLanguages={['en-US']}
      />,
    )

    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
    expect(await screen.findByText('Fleet summary')).toBeInTheDocument()
    expect(fetchImpl.calls.some((call) => call.path === '/nodes')).toBe(true)

    fireEvent.click(screen.getByRole('link', { name: 'Nodes' }))
    expect(await screen.findByRole('heading', { name: 'Nodes' })).toBeInTheDocument()
    expect(await screen.findByRole('link', { name: 'edge-1' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('link', { name: 'edge-1' }))
    expect(await screen.findByRole('heading', { name: 'edge-1' })).toBeInTheDocument()
    expect(history.location().pathname).toBe('/nodes/node-1')

    fireEvent.click(screen.getByRole('tab', { name: 'Collection policy' }))
    expect(await screen.findByText('Effective policy')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('link', { name: 'Collection Policies' }))
    expect(await screen.findByRole('heading', { name: 'Collection Policies' })).toBeInTheDocument()
    fireEvent.change(await screen.findByLabelText('Node'), { target: { value: 'node-1' } })
    expect(await screen.findByText('Effective policy')).toBeInTheDocument()

    expect(fetchImpl.calls.some((call) => call.path === '/nodes/node-1/collection-policy')).toBe(
      true,
    )
  })
})
