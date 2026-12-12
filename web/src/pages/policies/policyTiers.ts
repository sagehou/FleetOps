/**
 * Pure tier lookups for collection policy.
 *
 * The effective policy is one complete revision, not a field-by-field merge. These helpers
 * answer "which revision is defined at this tier" and "is it the one in use" without touching
 * React, so the node panel, the fleet page and their tests share the same precedence facts.
 */

import type {
  CollectionPolicy,
  CollectionPolicyScope,
  EffectiveCollectionPolicy,
} from '../../api/schema.gen.js'
import type { AppMessageKey } from '../../i18n'

/** The policy defined at one node scope. */
export function policyForNode(
  policies: readonly CollectionPolicy[],
  nodeId: string,
): CollectionPolicy | undefined {
  return policies.find((policy) => policy.scope === 'node' && policy.scope_id === nodeId)
}

/** The policy defined at one group scope. */
export function policyForGroup(
  policies: readonly CollectionPolicy[],
  groupId: string,
): CollectionPolicy | undefined {
  return policies.find((policy) => policy.scope === 'node_group' && policy.scope_id === groupId)
}

/** The fleet-wide policy. */
export function globalPolicyOf(
  policies: readonly CollectionPolicy[],
): CollectionPolicy | undefined {
  return policies.find((policy) => policy.scope === 'global')
}

/** Scope labels shared by summaries and the tier table. */
export const POLICY_SCOPE_KEYS = {
  global: 'policy.scope.global',
  node_group: 'policy.scope.nodeGroup',
  node: 'policy.scope.node',
} as const satisfies Record<CollectionPolicyScope, AppMessageKey>

/** The three states a tier row can show. */
export type PolicyTierState = 'inUse' | 'overridden' | 'notSet'

/** Reports whether one tier supplies the effective revision. */
export function policyTierState(
  policy: CollectionPolicy | undefined,
  effective: EffectiveCollectionPolicy | null,
): PolicyTierState {
  if (policy === undefined) return 'notSet'
  return policy.id === effective?.policy_id ? 'inUse' : 'overridden'
}

/** Labels for one tier state. */
export const TIER_STATE_KEYS = {
  inUse: 'policy.state.inUse',
  overridden: 'policy.state.overridden',
  notSet: 'policy.state.notSet',
} as const satisfies Record<PolicyTierState, AppMessageKey>
