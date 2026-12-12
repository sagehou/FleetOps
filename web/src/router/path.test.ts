import { describe, expect, it } from 'vitest'

import { isActivePath, matchPath, normalizePathname } from './path'

describe('normalizePathname', () => {
  it('adds a leading slash and removes a trailing one', () => {
    expect(normalizePathname('nodes/')).toBe('/nodes')
    expect(normalizePathname('/nodes/')).toBe('/nodes')
    expect(normalizePathname('')).toBe('/')
    expect(normalizePathname('/')).toBe('/')
  })
})

describe('matchPath', () => {
  it('matches exact static routes with or without a trailing slash', () => {
    expect(matchPath('/nodes', '/nodes')).toEqual({})
    expect(matchPath('/nodes', '/nodes/')).toEqual({})
  })

  it('extracts and decodes named parameters', () => {
    expect(matchPath('/nodes/:nodeId', '/nodes/node%201')).toEqual({ nodeId: 'node 1' })
  })

  it('rejects a different segment count or a static mismatch', () => {
    expect(matchPath('/nodes', '/nodes/one')).toBeNull()
    expect(matchPath('/nodes', '/tasks')).toBeNull()
    expect(matchPath('/nodes/:nodeId', '/nodes/')).toBeNull()
  })

  it('treats a malformed escape as no match instead of throwing', () => {
    expect(matchPath('/nodes/:nodeId', '/nodes/%E0%A4%A')).toBeNull()
  })
})

describe('isActivePath', () => {
  it('matches a section and its detail routes but not a sibling prefix', () => {
    expect(isActivePath('/nodes', '/nodes')).toBe(true)
    expect(isActivePath('/nodes/one', '/nodes')).toBe(true)
    expect(isActivePath('/nodes-extra', '/nodes')).toBe(false)
    expect(isActivePath('/', '/')).toBe(true)
    expect(isActivePath('/nodes', '/')).toBe(false)
  })
})
