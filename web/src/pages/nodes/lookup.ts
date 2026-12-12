/**
 * Small pure lookups shared by the node list, node detail and policy pages.
 *
 * The API returns flat collections, so group labels, Agent versions and group ancestry are
 * resolved on the client rather than with a second endpoint. All functions tolerate missing
 * or inconsistent rows: a node may reference a group the caller cannot see, and an archived
 * group may still be an ancestor.
 */

import type { AgentIdentity, NodeGroup } from '../../api/schema.gen.js'

/** Finds a group by id. */
export function findGroup(
  groups: readonly NodeGroup[],
  groupId: string | undefined,
): NodeGroup | undefined {
  if (groupId === undefined) return undefined
  return groups.find((group) => group.id === groupId)
}

/** Picks the Agent identity that best represents one node. */
export function agentForNode(
  agents: readonly AgentIdentity[],
  nodeId: string,
): AgentIdentity | undefined {
  const candidates = agents.filter((agent) => agent.node_id === nodeId)
  if (candidates.length === 0) return undefined

  const byPreference = [...candidates].sort((left, right) => {
    const leftActive = left.status === 'active' ? 1 : 0
    const rightActive = right.status === 'active' ? 1 : 0
    if (leftActive !== rightActive) return rightActive - leftActive
    return observedAt(right) - observedAt(left)
  })
  return byPreference[0]
}

/** Orders Agents by the most recent activity the payload exposes. */
function observedAt(agent: AgentIdentity): number {
  const candidates = [agent.last_seen_at, agent.updated_at, agent.created_at]
  for (const value of candidates) {
    if (value === undefined) continue
    const date = new Date(value)
    if (!Number.isNaN(date.getTime())) return date.getTime()
  }
  return 0
}

/**
 * Returns a node's group ancestry from the direct group to the root.
 *
 * A cycle is cut at its first repeated id, so a corrupted parent link cannot hang a render.
 * The resolver in the Control Plane treats a cycle as a policy conflict; the UI still has to
 * display the node instead of freezing.
 */
export function groupAncestry(
  groupId: string | undefined,
  groups: readonly NodeGroup[],
): readonly NodeGroup[] {
  const chain: NodeGroup[] = []
  const visited = new Set<string>()
  let current = groupId

  while (current !== undefined && !visited.has(current)) {
    visited.add(current)
    const group = findGroup(groups, current)
    if (group === undefined) break
    chain.push(group)
    current = group.parent_group_id
  }

  return chain
}

/** Returns the nearest active group in an ancestry, which is the tier policy resolution uses. */
export function nearestActiveGroup(ancestry: readonly NodeGroup[]): NodeGroup | undefined {
  return ancestry.find((group) => group.status === 'active')
}
