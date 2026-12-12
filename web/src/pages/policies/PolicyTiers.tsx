/**
 * The node > group > global policy tier table.
 *
 * The effective policy is one complete revision, not a field-by-field merge. The table makes
 * that explicit: exactly one provided revision is marked in use and every other provided
 * revision is marked overridden. Both the node tab and the fleet policy page render this same
 * component, so their explanation of precedence cannot drift.
 */

import type {
  CollectionPolicy,
  EffectiveCollectionPolicy,
  NodeGroup,
} from '../../api/schema.gen.js'
import { DataTable, type DataTableColumn } from '../../components/DataTable'
import { StatusBadge, type StatusTone } from '../../components/StatusBadge'
import { useTranslation } from '../../i18n'
import {
  POLICY_SCOPE_KEYS,
  TIER_STATE_KEYS,
  globalPolicyOf,
  policyForGroup,
  policyForNode,
  policyTierState,
  type PolicyTierState,
} from './policyTiers'
import { groupAncestry } from '../nodes/lookup'

const TIER_STATE_TONES = {
  inUse: 'success',
  overridden: 'warning',
  notSet: 'neutral',
} as const satisfies Record<'inUse' | 'overridden' | 'notSet', StatusTone>

interface TierRow {
  readonly key: string
  readonly tier: string
  readonly policy: CollectionPolicy | undefined
  readonly state: PolicyTierState
}

/** Props for {@link PolicyTiers}. */
export interface PolicyTiersProps {
  readonly policies: readonly CollectionPolicy[]
  readonly groups: readonly NodeGroup[]
  readonly effective: EffectiveCollectionPolicy | null
  readonly nodeId: string
  readonly nodeGroupId: string | undefined
}

/** Renders the three tiers for one node. */
export function PolicyTiers({
  policies,
  groups,
  effective,
  nodeId,
  nodeGroupId,
}: PolicyTiersProps) {
  const t = useTranslation()

  const nodePolicy = policyForNode(policies, nodeId)
  const globalPolicy = globalPolicyOf(policies)
  const ancestry = groupAncestry(nodeGroupId, groups)

  const rows: TierRow[] = [
    {
      key: 'node',
      tier: t(POLICY_SCOPE_KEYS.node),
      policy: nodePolicy,
      state: policyTierState(nodePolicy, effective),
    },
    ...ancestry.map((group) => {
      const policy = policyForGroup(policies, group.id)
      return {
        key: `group:${group.id}`,
        tier: t('policy.tiers.groupName', { group: group.name }),
        policy,
        state: policyTierState(policy, effective),
      }
    }),
    {
      key: 'global',
      tier: t(POLICY_SCOPE_KEYS.global),
      policy: globalPolicy,
      state: policyTierState(globalPolicy, effective),
    },
  ]

  const columns: readonly DataTableColumn<TierRow>[] = [
    {
      key: 'tier',
      header: t('policy.tiers.tier'),
      render: (row) => row.tier,
    },
    {
      key: 'policy',
      header: t('policy.tiers.policy'),
      render: (row) =>
        row.policy === undefined ? (
          <span className="text-muted">{t('policy.state.notSet')}</span>
        ) : (
          row.policy.name
        ),
    },
    {
      key: 'revision',
      header: t('policy.fields.revision'),
      render: (row) =>
        row.policy === undefined
          ? '—'
          : t('policy.fields.revisionValue', { revision: row.policy.revision }),
      priority: 'secondary',
    },
    {
      key: 'state',
      header: t('policy.tiers.state'),
      render: (row) => (
        <StatusBadge tone={TIER_STATE_TONES[row.state]} label={t(TIER_STATE_KEYS[row.state])} />
      ),
    },
  ]

  return (
    <DataTable
      columns={columns}
      rows={rows}
      rowKey={(row) => row.key}
      caption={t('policy.tiers.caption')}
    />
  )
}
