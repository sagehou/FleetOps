import { describe, expect, it } from 'vitest'

import { makeEffective, makePolicy } from '../../test/fixtures'
import { globalPolicyOf, policyForGroup, policyForNode, policyTierState } from './policyTiers'

const globalPolicy = makePolicy({ id: 'global', scope: 'global' })
const nodePolicy = makePolicy({ id: 'node', scope: 'node', scope_id: 'node-1' })
const groupPolicy = makePolicy({ id: 'group', scope: 'node_group', scope_id: 'group-1' })

describe('policy lookups', () => {
  it('finds the global policy', () => {
    expect(globalPolicyOf([nodePolicy, groupPolicy, globalPolicy])).toBe(globalPolicy)
    expect(globalPolicyOf([nodePolicy])).toBeUndefined()
  })

  it('finds a node policy by scope id', () => {
    expect(policyForNode([globalPolicy, nodePolicy], 'node-1')).toBe(nodePolicy)
    expect(policyForNode([globalPolicy], 'node-1')).toBeUndefined()
  })

  it('finds a group policy by scope id', () => {
    expect(policyForGroup([globalPolicy, groupPolicy], 'group-1')).toBe(groupPolicy)
    expect(policyForGroup([globalPolicy], 'group-1')).toBeUndefined()
  })
})

describe('policyTierState', () => {
  it('reports not set, in use and overridden', () => {
    expect(policyTierState(undefined, null)).toBe('notSet')
    expect(policyTierState(nodePolicy, makeEffective({ policy_id: 'node' }))).toBe('inUse')
    expect(policyTierState(nodePolicy, makeEffective({ policy_id: 'global' }))).toBe('overridden')
    expect(policyTierState(nodePolicy, null)).toBe('overridden')
  })
})
