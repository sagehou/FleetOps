import { describe, expect, it } from 'vitest'

import {
  OFFLINE_AFTER_SECONDS,
  STALE_AFTER_SECONDS,
  bucketOf,
  connectivityOf,
  heartbeatAgeSeconds,
  parseTimestamp,
  relativeAge,
  summarizeNodes,
} from './nodeHealth'

const now = Date.parse('2026-12-12T12:00:00Z')

function ago(seconds: number): string {
  return new Date(now - seconds * 1000).toISOString()
}

describe('parseTimestamp', () => {
  it('parses a valid UTC instant and rejects missing or malformed values', () => {
    expect(parseTimestamp('2026-12-12T12:00:00Z')?.toISOString()).toBe('2026-12-12T12:00:00.000Z')
    expect(parseTimestamp(undefined)).toBeNull()
    expect(parseTimestamp('')).toBeNull()
    expect(parseTimestamp('not-a-date')).toBeNull()
  })
})

describe('heartbeatAgeSeconds', () => {
  it('returns whole seconds and clamps a future heartbeat to zero', () => {
    expect(heartbeatAgeSeconds(ago(90), now)).toBe(90)
    expect(heartbeatAgeSeconds(ago(-30), now)).toBe(0)
    expect(heartbeatAgeSeconds(undefined, now)).toBeNull()
    expect(heartbeatAgeSeconds('bad', now)).toBeNull()
  })
})

describe('connectivityOf', () => {
  it('maps lifecycle and freshness to one connectivity value', () => {
    expect(connectivityOf({ status: 'unreachable', last_heartbeat_at: ago(10) }, now)).toBe(
      'offline',
    )
    expect(connectivityOf({ status: 'pending', last_heartbeat_at: ago(10) }, now)).toBe('unknown')
    expect(connectivityOf({ status: 'disabled', last_heartbeat_at: ago(10) }, now)).toBe('unknown')
    expect(connectivityOf({ status: 'retired', last_heartbeat_at: ago(10) }, now)).toBe('unknown')
    expect(connectivityOf({ status: 'active' }, now)).toBe('unknown')
    expect(connectivityOf({ status: 'active', last_heartbeat_at: ago(10) }, now)).toBe('online')
    expect(
      connectivityOf({ status: 'active', last_heartbeat_at: ago(STALE_AFTER_SECONDS + 1) }, now),
    ).toBe('stale')
    expect(
      connectivityOf({ status: 'active', last_heartbeat_at: ago(OFFLINE_AFTER_SECONDS + 1) }, now),
    ).toBe('offline')
  })
})

describe('bucketOf', () => {
  it('places each node in exactly one dashboard bucket', () => {
    expect(bucketOf({ status: 'retired', last_heartbeat_at: ago(10) }, now)).toBe('inactive')
    expect(bucketOf({ status: 'pending', last_heartbeat_at: ago(10) }, now)).toBe('inactive')
    expect(bucketOf({ status: 'disabled', last_heartbeat_at: ago(10) }, now)).toBe('inactive')
    expect(bucketOf({ status: 'unreachable', last_heartbeat_at: ago(10) }, now)).toBe('offline')
    expect(bucketOf({ status: 'degraded', last_heartbeat_at: ago(10) }, now)).toBe('attention')
    expect(bucketOf({ status: 'active' }, now)).toBe('attention')
    expect(bucketOf({ status: 'active', last_heartbeat_at: ago(10) }, now)).toBe('online')
    expect(
      bucketOf({ status: 'active', last_heartbeat_at: ago(STALE_AFTER_SECONDS + 1) }, now),
    ).toBe('attention')
    expect(
      bucketOf({ status: 'active', last_heartbeat_at: ago(OFFLINE_AFTER_SECONDS + 1) }, now),
    ).toBe('offline')
  })
})

describe('summarizeNodes', () => {
  it('counts every bucket once', () => {
    const summary = summarizeNodes(
      [
        { status: 'active', last_heartbeat_at: ago(10) },
        { status: 'degraded', last_heartbeat_at: ago(10) },
        { status: 'unreachable', last_heartbeat_at: ago(10) },
        { status: 'pending', last_heartbeat_at: ago(10) },
        { status: 'active', last_heartbeat_at: ago(OFFLINE_AFTER_SECONDS + 1) },
      ],
      now,
    )

    expect(summary).toEqual({ total: 5, online: 1, attention: 1, offline: 2, inactive: 1 })
  })
})

describe('relativeAge', () => {
  it('selects the largest whole unit and clamps negative ages', () => {
    expect(relativeAge(-5)).toEqual({ value: 0, unit: 'second' })
    expect(relativeAge(59)).toEqual({ value: 59, unit: 'second' })
    expect(relativeAge(60)).toEqual({ value: 1, unit: 'minute' })
    expect(relativeAge(3599)).toEqual({ value: 59, unit: 'minute' })
    expect(relativeAge(3600)).toEqual({ value: 1, unit: 'hour' })
    expect(relativeAge(86399)).toEqual({ value: 23, unit: 'hour' })
    expect(relativeAge(86400)).toEqual({ value: 1, unit: 'day' })
  })
})
