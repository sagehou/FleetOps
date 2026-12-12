/**
 * Stable status vocabulary mapped to catalog keys and semantic tones.
 *
 * The API returns machine values; the UI never derives a sentence from one or builds a key by
 * concatenation. Each map is a literal `satisfies` record, so adding a contract enum value is
 * a compile error until every page has a translation for it.
 */

import type { AppMessageKey } from '../i18n'
import type {
  AgentIdentityStatus,
  ClockSyncState,
  MetricCategory,
  NodeStatus,
  Severity,
  TaskStatus,
} from '../api/schema.gen.js'
import type { Connectivity, NodeBucket } from '../pages/nodes/nodeHealth'
import type { StatusTone } from './StatusBadge'

/** Node lifecycle labels. */
export const NODE_STATUS_KEYS = {
  pending: 'status.node.pending',
  active: 'status.node.active',
  degraded: 'status.node.degraded',
  unreachable: 'status.node.unreachable',
  disabled: 'status.node.disabled',
  retired: 'status.node.retired',
} as const satisfies Record<NodeStatus, AppMessageKey>

/** Node lifecycle tones. */
export const NODE_STATUS_TONES = {
  pending: 'neutral',
  active: 'success',
  degraded: 'warning',
  unreachable: 'danger',
  disabled: 'neutral',
  retired: 'neutral',
} as const satisfies Record<NodeStatus, StatusTone>

/** Heartbeat freshness labels. */
export const CONNECTIVITY_KEYS = {
  online: 'status.connectivity.online',
  stale: 'status.connectivity.stale',
  offline: 'status.connectivity.offline',
  unknown: 'status.connectivity.unknown',
} as const satisfies Record<Connectivity, AppMessageKey>

/** Heartbeat freshness tones. */
export const CONNECTIVITY_TONES = {
  online: 'success',
  stale: 'warning',
  offline: 'danger',
  unknown: 'neutral',
} as const satisfies Record<Connectivity, StatusTone>

/** Dashboard bucket labels. */
export const BUCKET_KEYS = {
  online: 'status.bucket.online',
  attention: 'status.bucket.attention',
  offline: 'status.bucket.offline',
  inactive: 'status.bucket.inactive',
} as const satisfies Record<NodeBucket, AppMessageKey>

/** Task lifecycle labels. */
export const TASK_STATUS_KEYS = {
  queued: 'status.task.queued',
  awaiting_approval: 'status.task.awaitingApproval',
  approved: 'status.task.approved',
  claimed: 'status.task.claimed',
  running: 'status.task.running',
  cancelling: 'status.task.cancelling',
  unknown: 'status.task.unknown',
  partially_succeeded: 'status.task.partiallySucceeded',
  succeeded: 'status.task.succeeded',
  failed: 'status.task.failed',
  cancelled: 'status.task.cancelled',
  expired: 'status.task.expired',
} as const satisfies Record<TaskStatus, AppMessageKey>

/** Task lifecycle tones. */
export const TASK_STATUS_TONES = {
  queued: 'neutral',
  awaiting_approval: 'warning',
  approved: 'info',
  claimed: 'info',
  running: 'info',
  cancelling: 'warning',
  unknown: 'warning',
  partially_succeeded: 'warning',
  succeeded: 'success',
  failed: 'danger',
  cancelled: 'neutral',
  expired: 'neutral',
} as const satisfies Record<TaskStatus, StatusTone>

/** Event severity labels. */
export const SEVERITY_KEYS = {
  info: 'status.severity.info',
  warning: 'status.severity.warning',
  error: 'status.severity.error',
  critical: 'status.severity.critical',
} as const satisfies Record<Severity, AppMessageKey>

/** Event severity tones. */
export const SEVERITY_TONES = {
  info: 'info',
  warning: 'warning',
  error: 'danger',
  critical: 'danger',
} as const satisfies Record<Severity, StatusTone>

/** Agent identity labels. */
export const AGENT_STATUS_KEYS = {
  pending_enrollment: 'status.agent.pendingEnrollment',
  active: 'status.agent.active',
  rotation_required: 'status.agent.rotationRequired',
  suspended: 'status.agent.suspended',
  revoked: 'status.agent.revoked',
} as const satisfies Record<AgentIdentityStatus, AppMessageKey>

/** Agent identity tones. */
export const AGENT_STATUS_TONES = {
  pending_enrollment: 'neutral',
  active: 'success',
  rotation_required: 'warning',
  suspended: 'warning',
  revoked: 'danger',
} as const satisfies Record<AgentIdentityStatus, StatusTone>

/** Collection category labels. */
export const METRIC_CATEGORY_KEYS = {
  basic: 'policy.categories.basic',
  cpu: 'policy.categories.cpu',
  memory: 'policy.categories.memory',
  disk: 'policy.categories.disk',
  network: 'policy.categories.network',
  process: 'policy.categories.process',
  docker: 'policy.categories.docker',
  systemd: 'policy.categories.systemd',
  temperature: 'policy.categories.temperature',
  power: 'policy.categories.power',
} as const satisfies Record<MetricCategory, AppMessageKey>

/** Clock trust confidence labels. */
export const CLOCK_CONFIDENCE_KEYS = {
  high: 'status.clock.high',
  medium: 'status.clock.medium',
  low: 'status.clock.low',
  unknown: 'status.clock.unknown',
} as const satisfies Record<ClockSyncState['confidence'], AppMessageKey>
