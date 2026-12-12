import { describe, expect, it } from 'vitest'

import { makeAgent, makeGroup, nowIso } from '../../test/fixtures'
import { agentForNode, findGroup, groupAncestry, nearestActiveGroup } from './lookup'

describe('findGroup', () => {
  it('returns a group by id and treats missing ids as absent', () => {
    const group = makeGroup()
    expect(findGroup([group], 'group-1')).toBe(group)
    expect(findGroup([group], 'group-2')).toBeUndefined()
    expect(findGroup([group], undefined)).toBeUndefined()
  })
})

describe('agentForNode', () => {
  it('returns no identity when the node has none', () => {
    expect(agentForNode([], 'node-1')).toBeUndefined()
    expect(agentForNode([makeAgent({ node_id: 'node-2' })], 'node-1')).toBeUndefined()
  })

  it('prefers an active identity over a revoked one', () => {
    const revoked = makeAgent({ id: 'revoked', status: 'revoked', last_seen_at: nowIso(-10) })
    const active = makeAgent({ id: 'active', status: 'active', last_seen_at: nowIso(-100) })
    expect(agentForNode([revoked, active], 'node-1')?.id).toBe('active')
  })

  it('prefers the most recently seen identity at the same status', () => {
    const older = makeAgent({ id: 'older', last_seen_at: nowIso(-200) })
    const newer = makeAgent({ id: 'newer', last_seen_at: nowIso(-20) })
    expect(agentForNode([older, newer], 'node-1')?.id).toBe('newer')
  })

  it('falls back to updated and created instants when no last-seen value exists', () => {
    const noSeen = makeAgent({
      id: 'no-seen',
      last_seen_at: undefined,
      updated_at: nowIso(-5),
      created_at: nowIso(-500),
    })
    const malformed = makeAgent({
      id: 'malformed',
      last_seen_at: 'not-a-date',
      updated_at: 'not-a-date',
      created_at: 'not-a-date',
    })
    expect(agentForNode([malformed, noSeen], 'node-1')?.id).toBe('no-seen')
  })
})

describe('groupAncestry', () => {
  const root = makeGroup({ id: 'root', name: 'Root' })
  const direct = makeGroup({ id: 'direct', name: 'Direct', parent_group_id: 'root' })

  it('walks from the direct group to the root', () => {
    expect(groupAncestry('direct', [root, direct]).map((group) => group.id)).toEqual([
      'direct',
      'root',
    ])
  })

  it('stops at a missing group and at a cycle', () => {
    expect(groupAncestry('missing', [root, direct])).toEqual([])
    expect(groupAncestry(undefined, [root, direct])).toEqual([])

    const a = makeGroup({ id: 'a', parent_group_id: 'b' })
    const b = makeGroup({ id: 'b', parent_group_id: 'a' })
    expect(groupAncestry('a', [a, b]).map((group) => group.id)).toEqual(['a', 'b'])
  })
})

describe('nearestActiveGroup', () => {
  it('returns the first active group and skips an archived direct group', () => {
    const archived = makeGroup({ id: 'archived', status: 'archived' })
    const active = makeGroup({ id: 'active', status: 'active' })
    expect(nearestActiveGroup([archived, active])).toBe(active)
    expect(nearestActiveGroup([archived])).toBeUndefined()
  })
})
