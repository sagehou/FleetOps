import { describe, expect, it, vi } from 'vitest'

import { createApiClient, type FetchLike } from './client'
import type { Profile } from './schema.gen.js'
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

const profile: Profile = {
  user_id: 'user-1',
  username: 'admin',
  locale_settings: { preferred_locale: 'en-US', timezone: 'UTC' },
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

describe('createHttpSessionGateway', () => {
  it('routes an uninitialized instance to setup without asking for a profile', async () => {
    const fetchImpl = vi.fn<FetchLike>(() => resolved(200, '{"setup_required":true}'))
    const gateway = createHttpSessionGateway(createApiClient({ fetchImpl }))

    await expect(gateway.load()).resolves.toEqual({ kind: 'setup_required' })
    expect(fetchImpl).toHaveBeenCalledTimes(1)
    expect(fetchImpl.mock.calls[0]?.[0]).toBe('/api/v1/setup/status')
  })

  it.each([404, 405, 501])(
    'treats a %i setup probe as an initialized instance and loads the profile',
    async (status) => {
      const fetchImpl = vi.fn<FetchLike>((input) => {
        const url = input
        if (url.endsWith('/setup/status')) return resolved(status)
        return resolved(200, JSON.stringify(profile))
      })
      const gateway = createHttpSessionGateway(createApiClient({ fetchImpl }))

      await expect(gateway.load()).resolves.toEqual({ kind: 'authenticated', profile })
    },
  )

  it('reads the profile with the generated contract type', async () => {
    const fetchImpl = vi.fn<FetchLike>((input) => {
      const url = input
      if (url.endsWith('/setup/status')) return resolved(200, '{"setup_required":false}')
      return resolved(200, JSON.stringify(profile))
    })
    const gateway = createHttpSessionGateway(createApiClient({ fetchImpl }))

    const state = await gateway.load()
    expect(state.kind).toBe('authenticated')
    if (state.kind === 'authenticated') {
      expect(state.profile.username).toBe('admin')
      expect(state.profile.locale_settings.timezone).toBe('UTC')
    }
  })

  it('maps a 401 profile response to the anonymous state', async () => {
    const fetchImpl = vi.fn<FetchLike>((input) => {
      const url = input
      if (url.endsWith('/setup/status')) return resolved(200, '{"setup_required":false}')
      return resolved(401, JSON.stringify(unauthorized))
    })
    const gateway = createHttpSessionGateway(createApiClient({ fetchImpl }))

    await expect(gateway.load()).resolves.toEqual({ kind: 'anonymous' })
  })

  it('does not swallow a setup probe failure', async () => {
    const fetchImpl = vi.fn<FetchLike>(() => resolved(500, '{"boom":true}'))
    const gateway = createHttpSessionGateway(createApiClient({ fetchImpl }))

    const error: unknown = await gateway.load().catch((reason: unknown) => reason)
    expect(error).toMatchObject({ status: 500 })
  })

  it('does not swallow a profile failure other than 401', async () => {
    const fetchImpl = vi.fn<FetchLike>((input) => {
      const url = input
      if (url.endsWith('/setup/status')) return resolved(200, '{"setup_required":false}')
      return resolved(403, '{"code":"permission_denied"}')
    })
    const gateway = createHttpSessionGateway(createApiClient({ fetchImpl }))

    const error: unknown = await gateway.load().catch((reason: unknown) => reason)
    expect(error).toMatchObject({ status: 403 })
  })

  it('rejects an empty profile success body instead of claiming authentication', async () => {
    const fetchImpl = vi.fn<FetchLike>((input) => {
      const url = input
      if (url.endsWith('/setup/status')) return resolved(200, '{"setup_required":false}')
      return resolved(200, '')
    })
    const gateway = createHttpSessionGateway(createApiClient({ fetchImpl }))

    await expect(gateway.load()).rejects.toMatchObject({ status: 0 })
  })

  it('passes the caller cancellation signal to both requests', async () => {
    const controller = new AbortController()
    const fetchImpl = vi.fn<FetchLike>((input) => {
      const url = input
      if (url.endsWith('/setup/status')) return resolved(200, '{"setup_required":false}')
      return resolved(200, JSON.stringify(profile))
    })
    const gateway = createHttpSessionGateway(createApiClient({ fetchImpl }))

    await gateway.load({ signal: controller.signal })
    expect(fetchImpl.mock.calls[0]?.[1]?.signal).toBe(controller.signal)
    expect(fetchImpl.mock.calls[1]?.[1]?.signal).toBe(controller.signal)
  })
})
