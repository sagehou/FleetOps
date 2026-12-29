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

  it('propagates cancellation through the profile request', async () => {
    const controller = new AbortController()
    const fetchImpl = vi.fn<FetchLike>((input) => {
      if (input.endsWith('/auth/setup/status')) return resolved(200, '{"setup_required":false}')
      return resolved(200, JSON.stringify(authSession))
    })

    await gatewayWith(fetchImpl).load({ signal: controller.signal })
    expect(fetchImpl.mock.calls[0]?.[1]?.signal).toBe(controller.signal)
    expect(fetchImpl.mock.calls[1]?.[1]?.signal).toBe(controller.signal)
    controller.abort()
    expect(fetchImpl.mock.calls[2]?.[1]?.signal?.aborted).toBe(true)
  })
})

describe('account language preferences', () => {
  const settings = { preferred_locale: 'zh-CN', timezone: 'Asia/Shanghai', time_format: 'h24' }
  const account = { ...mappedProfile, roles: ['viewer'], locale_settings: settings }

  function withProfile(read: () => Promise<Response>, write = read) {
    const fetchImpl = vi.fn<FetchLike>((input, init) => {
      if (input.endsWith('/auth/setup/status')) return resolved(200, '{"setup_required":false}')
      if (input.endsWith('/auth/session')) return resolved(200, JSON.stringify(authSession))
      if (input !== '/api/v1/profile') throw new Error('unexpected request')
      return init?.method === 'PATCH' ? write() : read()
    })
    return { gateway: gatewayWith(fetchImpl), fetchImpl }
  }

  const read = () => resolved(200, JSON.stringify(account))

  it('handles session expiry while reading preferences', async () => {
    const { gateway } = withProfile(() => resolved(401))
    await expect(gateway.load()).resolves.toEqual({ kind: 'anonymous' })
    expect(getCsrfToken()).toBe('')
  })

  it('invalidates the queue after an in-flight write loses authentication', async () => {
    const { gateway, fetchImpl } = withProfile(read, () => resolved(401))
    const state = await gateway.load()
    if (state.kind !== 'authenticated' || !state.saveLocale) throw new Error('missing profile')
    const first = state.saveLocale('auto')
    await Promise.resolve()
    expect(fetchImpl).toHaveBeenCalledTimes(4)
    const next = state.saveLocale('en-US')
    await expect(first).rejects.toMatchObject({ status: 401 })
    await next
    expect(getCsrfToken()).toBe('')
    expect(fetchImpl).toHaveBeenCalledTimes(4)
  })

  it('patches only language with session CSRF', async () => {
    const { gateway, fetchImpl } = withProfile(read)
    const state = await gateway.load()
    if (state.kind !== 'authenticated' || !state.saveLocale) throw new Error('missing profile')
    expect(state.profile).toEqual({ ...mappedProfile, locale_settings: settings })
    await state.saveLocale('zh-CN')
    await state.saveLocale('invalid')
    expect(fetchImpl).toHaveBeenCalledTimes(3)
    await state.saveLocale('auto')
    expect(fetchImpl).toHaveBeenCalledTimes(4)
    expect(fetchImpl.mock.calls[3]?.[1]).toMatchObject({
      method: 'PATCH',
      credentials: 'same-origin',
      headers: { 'X-CSRF-Token': authSession.csrf_token },
      body: '{"preferred_locale":"auto"}',
    })
  })

  it.each([
    () => resolved(403),
    () => resolved(404),
    () => resolved(200, JSON.stringify({ ...account, user_id: 'someone-else' })),
    () => resolved(200, JSON.stringify({ ...account, locale_settings: {} })),
    () => {
      const locale_settings = { ...settings, timezone: 'Mars/Olympus' }
      return resolved(200, JSON.stringify({ ...account, locale_settings }))
    },
  ])('disables writes on unavailable or invalid data', async (get) => {
    const { gateway } = withProfile(get)
    await expect(gateway.load()).resolves.toEqual({ kind: 'authenticated', profile: mappedProfile })
  })

  it('coalesces queued selections and allows resetting after a lost response', async () => {
    const { gateway, fetchImpl } = withProfile(read, () => resolved(503))
    const state = await gateway.load()
    if (state.kind !== 'authenticated' || !state.saveLocale) throw new Error('missing profile')
    const first = state.saveLocale('en-US')
    await Promise.resolve()
    await Promise.all([first, state.saveLocale('auto'), state.saveLocale('zh-CN')])
    expect(fetchImpl.mock.calls.slice(3).map((call) => call[1]?.body)).toEqual([
      '{"preferred_locale":"en-US"}',
      '{"preferred_locale":"zh-CN"}',
    ])
  })

  it('drops queued writes when the session ends or the request is cancelled', async () => {
    for (const abort of [true, false]) {
      const controller = new AbortController()
      const { gateway, fetchImpl } = withProfile(read)
      const state = await gateway.load({ signal: controller.signal })
      if (state.kind !== 'authenticated' || !state.saveLocale) throw new Error('missing profile')
      const pending = state.saveLocale('auto')
      if (abort) controller.abort()
      else clearCsrfToken()
      await pending
      expect(fetchImpl).toHaveBeenCalledTimes(3)
    }
  })
})
