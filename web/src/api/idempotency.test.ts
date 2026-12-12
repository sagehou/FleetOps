import { afterEach, describe, expect, it, vi } from 'vitest'

import { newIdempotencyKey } from './idempotency'

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('newIdempotencyKey', () => {
  it('uses crypto.randomUUID when available', () => {
    vi.stubGlobal('crypto', { randomUUID: () => 'uuid-123' })
    expect(newIdempotencyKey()).toBe('uuid-123')
  })

  it('falls back to a time and random suffix when randomUUID is unavailable', () => {
    vi.stubGlobal('crypto', {})
    const key = newIdempotencyKey()
    expect(key).toMatch(/^idem-[a-z0-9]+-[a-z0-9]+$/)
  })
})
