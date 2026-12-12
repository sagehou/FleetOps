import { describe, expect, it, vi } from 'vitest'

import { createApiClient, type FetchLike } from './client'
import { clearCsrfToken, getCsrfToken } from './csrf'
import type { AuthSession, Profile } from './schema.gen.js'
import { createHttpSessionGateway } from './session'

function fakeResponse(status: number, body?: string): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: () => Promise.resolve(body ?? ''),
  } as unknown as Response
}

function resolved(status: number, body?: string): Promise<Response> {
  return Promise.resolve(fakeResponse(status, body))
}

const authSession: AuthSession = {
  user: {
    id: 'user-1',
    username: 'admin',
    display_name: 'Administrator',
    role: 'owner',
    status: 'active',
    mfa_enrolled: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
  session: {
    id: 'session-1',
    created_at: '2026-01-01T00:00:00Z',
    last_seen_at: '2026-01-01T00:00:00Z',
    idle_expires_at: '2026-01-01T00:30:00Z',
    absolute_expires_at: '2026-01-01T08:00:00Z',
    current: true,
  },
  csrf_token: 'csrf-token',
}

const mappedProfile: Profile = {
  user_id: 'user-1',
  username: 'admin',
  display_name: 'Administrator',
  roles: ['owner'],
  locale_settings: { preferred_locale: 'auto', timezone: 'auto' },
  mfa_enrolled: true,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}

const unauthorized = {
  type: '/problems/unauthenticated',
  title: 'Unauthenticated',
  status: 401,
  code: 'unauthenticated',
  request_id: 'req-1',
}

function gatewayWith(fetchImpl: FetchLike) {
  return createHttpSessionGateway(createApiClient({ fetchImpl }))
}

describe('createHttpSessionGateway', () => {
  it('routes an uninitialized instance to setup without asking for a session', async () => {
    const fetchImpl = vi.fn<FetchLike>(() => resolved(200, '{"setup_required":true}'))

    await expect(gatewayWith(fetchImpl).load()).resolves.toEqual({ kind: 'setup_required' })
    expect(fetchImpl).toHaveBeenCalledTimes(1)
    expect(fetchImpl.mock.calls[0]?.[0]).toBe('/api/v1/auth/setup/status')
  })

  it.each([404, 405, 501])(
    'treats a %i setup probe as an initialized instance and loads the session',
    async (status) => {
      const fetchImpl = vi.fn<FetchLike>((input) => {
        if (input.endsWith('/auth/setup/status')) return resolved(status)
        return resolved(200, JSON.stringify(authSession))
      })

      await expect(gatewayWith(fetchImpl).load()).resolves.toEqual({
        kind: 'authenticated',
        profile: mappedProfile,
      })
    },
  )

  it('reads the auth session and maps it onto the shell profile', async () => {
    const fetchImpl = vi.fn<FetchLike>((input) => {
      if (input.endsWith('/auth/setup/status')) return resolved(200, '{"setup_required":false}')
      return resolved(200, JSON.stringify(authSession))
    })

    const state = await gatewayWith(fetchImpl).load()
    expect(state.kind).toBe('authenticated')
    if (state.kind === 'authenticated') {
      expect(state.profile.username).toBe('admin')
      expect(state.profile.roles).toEqual(['owner'])
      expect(state.profile.locale_settings.timezone).toBe('auto')
    }
    expect(getCsrfToken()).toBe('csrf-token')
    clearCsrfToken()
  })

  it('maps a 401 session response to the anonymous state', async () => {
    const fetchImpl = vi.fn<FetchLike>((input) => {
      if (input.endsWith('/auth/setup/status')) return resolved(200, '{"setup_required":false}')
      return resolved(401, JSON.stringify(unauthorized))
    })

    await expect(gatewayWith(fetchImpl).load()).resolves.toEqual({ kind: 'anonymous' })
    expect(getCsrfToken()).toBe('')
  })

  it('does not swallow a setup probe failure', async () => {
    const fetchImpl = vi.fn<FetchLike>(() => resolved(500, '{"boom":true}'))

    const error: unknown = await gatewayWith(fetchImpl)
      .load()
      .catch((reason: unknown) => reason)
    expect(error).toMatchObject({ status: 500 })
  })

  it('does not swallow a session failure other than 401', async () => {
    const fetchImpl = vi.fn<FetchLike>((input) => {
      if (input.endsWith('/auth/setup/status')) return resolved(200, '{"setup_required":false}')
      return resolved(403, '{"code":"permission_denied"}')
    })

    const error: unknown = await gatewayWith(fetchImpl)
      .load()
      .catch((reason: unknown) => reason)
    expect(error).toMatchObject({ status: 403 })
  })

  it('rejects an empty session success body instead of claiming authentication', async () => {
    const fetchImpl = vi.fn<FetchLike>((input) => {
      if (input.endsWith('/auth/setup/status')) return resolved(200, '{"setup_required":false}')
      return resolved(200, '')
    })

    await expect(gatewayWith(fetchImpl).load()).rejects.toMatchObject({ status: 0 })
  })

  it('passes the caller cancellation signal to both requests', async () => {
    const controller = new AbortController()
    const fetchImpl = vi.fn<FetchLike>((input) => {
      if (input.endsWith('/auth/setup/status')) return resolved(200, '{"setup_required":false}')
      return resolved(200, JSON.stringify(authSession))
    })

    await gatewayWith(fetchImpl).load({ signal: controller.signal })
    expect(fetchImpl.mock.calls[0]?.[1]?.signal).toBe(controller.signal)
    expect(fetchImpl.mock.calls[1]?.[1]?.signal).toBe(controller.signal)
  })
})
