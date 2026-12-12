import { describe, expect, it } from 'vitest'

import type { SessionState } from '../api/session'
import { resolveRedirect } from './guards'

const setup: SessionState = { kind: 'setup_required' }
const anonymous: SessionState = { kind: 'anonymous' }
const authenticated: SessionState = {
  kind: 'authenticated',
  profile: {
    user_id: 'user-1',
    username: 'admin',
    locale_settings: { preferred_locale: 'en-US', timezone: 'UTC' },
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
}

describe('resolveRedirect', () => {
  it('keeps an uninitialized instance on setup and sends every other route there', () => {
    expect(resolveRedirect('/setup', setup)).toBeNull()
    expect(resolveRedirect('/setup/', setup)).toBeNull()
    expect(resolveRedirect('/login', setup)).toBe('/setup')
    expect(resolveRedirect('/', setup)).toBe('/setup')
    expect(resolveRedirect('/nodes', setup)).toBe('/setup')
  })

  it('sends an initialized but signed-out session to login', () => {
    expect(resolveRedirect('/login', anonymous)).toBeNull()
    expect(resolveRedirect('/setup', anonymous)).toBe('/login')
    expect(resolveRedirect('/', anonymous)).toBe('/login')
    expect(resolveRedirect('/tasks', anonymous)).toBe('/login')
  })

  it('moves an authenticated session out of the auth routes', () => {
    expect(resolveRedirect('/login', authenticated)).toBe('/')
    expect(resolveRedirect('/setup', authenticated)).toBe('/')
    expect(resolveRedirect('/setup/', authenticated)).toBe('/')
    expect(resolveRedirect('/', authenticated)).toBeNull()
    expect(resolveRedirect('/nodes/one', authenticated)).toBeNull()
  })
})
