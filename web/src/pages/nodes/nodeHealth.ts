/**
 * Node health and freshness derived from reported data.
 *
 * The Control Plane's lifecycle status and the telemetry liveness classification are separate
 * facts: a node can still be `active` after its last heartbeat stopped. The dashboard and the
 * node page therefore show both, and the freshness thresholds are the documented telemetry
 * ones (15 minutes unstable, 30 minutes offline). Keeping the rules pure means every page and
 * test uses the same interpretation.
 */

import type { Node, NodeStatus } from '../../api/schema.gen.js'

/** Heartbeat silence after which the node is shown as stale (the telemetry unstable threshold). */
export const STALE_AFTER_SECONDS = 15 * 60

/** Heartbeat silence after which the node is shown as offline. */
export const OFFLINE_AFTER_SECONDS = 30 * 60

/** Freshness of the last heartbeat, independent of lifecycle status. */
export type Connectivity = 'online' | 'stale' | 'offline' | 'unknown'

/** The bucket the dashboard summary counts. */
export type NodeBucket = 'online' | 'attention' | 'offline' | 'inactive'

/** Counts for the dashboard summary cards. */
export interface NodeSummary {
  readonly total: number
  readonly online: number
  readonly attention: number
  readonly offline: number
  readonly inactive: number
}

/** A relative-time value ready for `Intl.RelativeTimeFormat`. */
export interface AgeParts {
  readonly value: number
  readonly unit: Intl.RelativeTimeFormatUnit
}

/** The subset of a node the freshness rules need. */
export type NodeFreshnessInput = Pick<Node, 'last_heartbeat_at'> & {
  readonly status: NodeStatus
}

/** Parses one timestamp, returning `null` for a missing or malformed value. */
export function parseTimestamp(value: string | undefined): Date | null {
  if (value === undefined || value === '') return null
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? null : date
}

/** Returns heartbeat age in whole seconds, clamped at zero for a future clock. */
export function heartbeatAgeSeconds(
  lastHeartbeatAt: string | undefined,
  now: number,
): number | null {
  const date = parseTimestamp(lastHeartbeatAt)
  if (date === null) return null
  return Math.max(0, Math.floor((now - date.getTime()) / 1000))
}

/** Classifies heartbeat freshness. Lifecycle states that are not reporting are `unknown`. */
export function connectivityOf(node: NodeFreshnessInput, now: number): Connectivity {
  if (node.status === 'unreachable') return 'offline'
  if (node.status === 'pending' || node.status === 'disabled' || node.status === 'retired') {
    return 'unknown'
  }

  const age = heartbeatAgeSeconds(node.last_heartbeat_at, now)
  if (age === null) return 'unknown'
  if (age > OFFLINE_AFTER_SECONDS) return 'offline'
  if (age > STALE_AFTER_SECONDS) return 'stale'
  return 'online'
}

/** Places a node in exactly one dashboard bucket. */
export function bucketOf(node: NodeFreshnessInput, now: number): NodeBucket {
  if (node.status === 'retired' || node.status === 'disabled' || node.status === 'pending') {
    return 'inactive'
  }
  if (node.status === 'unreachable') return 'offline'
  if (node.status === 'degraded') return 'attention'

  const connectivity = connectivityOf(node, now)
  if (connectivity === 'offline') return 'offline'
  if (connectivity !== 'online') return 'attention'
  return 'online'
}

/** Counts every fetched node once. */
export function summarizeNodes(nodes: readonly NodeFreshnessInput[], now: number): NodeSummary {
  let online = 0
  let attention = 0
  let offline = 0
  let inactive = 0

  for (const node of nodes) {
    switch (bucketOf(node, now)) {
      case 'online':
        online += 1
        break
      case 'attention':
        attention += 1
        break
      case 'offline':
        offline += 1
        break
      case 'inactive':
        inactive += 1
        break
    }
  }

  return { total: nodes.length, online, attention, offline, inactive }
}

/**
 * Splits a duration into the largest whole unit `Intl.RelativeTimeFormat` should render.
 *
 * A negative age is clamped to zero so a slightly fast Agent clock reads as "now" instead of
 * "in 2 seconds".
 */
export function relativeAge(seconds: number): AgeParts {
  const safe = Math.max(0, Math.floor(seconds))
  if (safe < 60) return { value: safe, unit: 'second' }
  if (safe < 60 * 60) return { value: Math.floor(safe / 60), unit: 'minute' }
  if (safe < 24 * 60 * 60) return { value: Math.floor(safe / (60 * 60)), unit: 'hour' }
  return { value: Math.floor(safe / (24 * 60 * 60)), unit: 'day' }
}
