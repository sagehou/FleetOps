/**
 * Node detail.
 *
 * The page separates the lifecycle status from heartbeat freshness, shows the reported
 * platform and Agent identity, and keeps policy, events and tasks in tabs so the first screen
 * is not a wall of tables. Metric history and detailed resource inventory have no read
 * operation in the frozen v1 contract yet: those tabs say so and offer the action that *is*
 * available (review or change what is collected) instead of fabricating a series.
 */

import { useCallback, useState } from 'react'

import { useNow } from '../hooks/useNow'

import { useApiClient } from '../api/context'
import { getNode, listAgentsForNode, listEvents, listNodeGroups, listTasks } from '../api/resources'
import { useApiQuery } from '../api/useApiQuery'
import type { AgentIdentity, Event, Node, Task } from '../api/schema.gen.js'
import { DataTable, type DataTableColumn } from '../components/DataTable'
import { Page } from '../components/Page'
import { QueryError } from '../components/QueryError'
import { RelativeTime } from '../components/RelativeTime'
import { StatusBadge } from '../components/StatusBadge'
import { Timestamp } from '../components/Timestamp'
import {
  AGENT_STATUS_KEYS,
  AGENT_STATUS_TONES,
  CLOCK_CONFIDENCE_KEYS,
  CONNECTIVITY_KEYS,
  CONNECTIVITY_TONES,
  NODE_STATUS_KEYS,
  NODE_STATUS_TONES,
  SEVERITY_KEYS,
  SEVERITY_TONES,
  TASK_STATUS_KEYS,
  TASK_STATUS_TONES,
} from '../components/status'
import { EmptyState, useFormat, useTranslation, type AppMessageKey } from '../i18n'
import { LoadingState } from '../components/LoadingState'
import { Link } from '../router/Link'
import type { NodeGroup } from '../api/schema.gen.js'
import { connectivityOf, heartbeatAgeSeconds } from './nodes/nodeHealth'
import { agentForNode, findGroup } from './nodes/lookup'
import { NodeBootstrapDialog } from './nodes/NodeBootstrapDialog'
import { NodePolicyPanel } from './nodes/NodePolicyPanel'
import { NodeRevokeDialog } from './nodes/NodeRevokeDialog'

type DetailTab = 'overview' | 'metrics' | 'inventory' | 'policy' | 'events' | 'tasks'

const TABS = [
  { id: 'overview', labelKey: 'nodes.detail.tabs.overview' },
  { id: 'metrics', labelKey: 'nodes.detail.tabs.metrics' },
  { id: 'inventory', labelKey: 'nodes.detail.tabs.inventory' },
  { id: 'policy', labelKey: 'nodes.detail.tabs.policy' },
  { id: 'events', labelKey: 'nodes.detail.tabs.events' },
  { id: 'tasks', labelKey: 'nodes.detail.tabs.tasks' },
] as const satisfies readonly { readonly id: DetailTab; readonly labelKey: AppMessageKey }[]

/** Props for {@link NodeDetailPage}; the router passes decoded path parameters. */
export interface NodeDetailPageProps {
  readonly params: Readonly<Record<string, string>>
}

function platformRows(
  node: Node,
): readonly { readonly labelKey: AppMessageKey; readonly value: string }[] {
  const platform = node.platform
  return [
    { labelKey: 'nodes.detail.os', value: platform?.os ?? '—' },
    { labelKey: 'nodes.detail.osVersion', value: platform?.os_version ?? '—' },
    { labelKey: 'nodes.detail.kernel', value: platform?.kernel ?? '—' },
    { labelKey: 'nodes.detail.architecture', value: platform?.architecture ?? '—' },
    { labelKey: 'nodes.detail.virtualization', value: platform?.virtualization ?? '—' },
  ]
}

function eventColumns(t: ReturnType<typeof useTranslation>): readonly DataTableColumn<Event>[] {
  return [
    {
      key: 'severity',
      header: t('events.columns.severity'),
      render: (event) => (
        <StatusBadge
          tone={SEVERITY_TONES[event.severity]}
          label={t(SEVERITY_KEYS[event.severity])}
        />
      ),
    },
    {
      key: 'type',
      header: t('events.columns.type'),
      render: (event) => <code className="mono">{event.type}</code>,
    },
    {
      key: 'occurred',
      header: t('events.columns.occurredAt'),
      render: (event) => <Timestamp value={event.occurred_at} />,
      priority: 'secondary',
    },
  ]
}

function taskColumns(t: ReturnType<typeof useTranslation>): readonly DataTableColumn<Task>[] {
  return [
    {
      key: 'status',
      header: t('tasks.columns.status'),
      render: (task) => (
        <StatusBadge
          tone={TASK_STATUS_TONES[task.status]}
          label={t(TASK_STATUS_KEYS[task.status])}
        />
      ),
    },
    {
      key: 'type',
      header: t('tasks.columns.type'),
      render: (task) => <code className="mono">{task.type}</code>,
    },
    {
      key: 'updated',
      header: t('tasks.columns.updatedAt'),
      render: (task) => <Timestamp value={task.updated_at} />,
      priority: 'secondary',
    },
  ]
}

/** Renders one node and its tabs. */
export function NodeDetailPage({ params }: NodeDetailPageProps) {
  const t = useTranslation()
  const format = useFormat()
  const client = useApiClient()
  const nodeId = params.nodeId ?? ''
  const now = useNow()

  const [tab, setTab] = useState<DetailTab>('overview')
  const [bootstrapOpen, setBootstrapOpen] = useState(false)
  const [revokeOpen, setRevokeOpen] = useState(false)
  const [revoked, setRevoked] = useState(false)

  const loadNode = useCallback(
    (signal: AbortSignal) => getNode(client, nodeId, signal),
    [client, nodeId],
  )
  const loadGroups = useCallback((signal: AbortSignal) => listNodeGroups(client, signal), [client])
  const loadEvents = useCallback(
    (signal: AbortSignal) => listEvents(client, { nodeId, limit: 10 }, signal),
    [client, nodeId],
  )
  const loadTasks = useCallback(
    (signal: AbortSignal) => listTasks(client, { nodeId, limit: 10 }, signal),
    [client, nodeId],
  )
  const loadAgents = useCallback(
    (signal: AbortSignal) => listAgentsForNode(client, nodeId, signal),
    [client, nodeId],
  )

  const nodeState = useApiQuery(loadNode)
  const groups = useApiQuery(loadGroups)
  const events = useApiQuery(loadEvents)
  const tasks = useApiQuery(loadTasks)
  const agents = useApiQuery(loadAgents)

  if (nodeState.state.status === 'loading') {
    return (
      <Page title={t('nodes.detail.title')}>
        <LoadingState label={t('common.loading')} />
      </Page>
    )
  }

  if (nodeState.state.status === 'error') {
    return (
      <Page title={t('nodes.detail.title')}>
        <QueryError error={nodeState.state.error} onRetry={nodeState.reload} />
      </Page>
    )
  }

  const node = nodeState.state.data
  const groupItems: readonly NodeGroup[] =
    groups.state.status === 'ready' ? groups.state.data.items : []
  const group = findGroup(groupItems, node.node_group_id)
  const agentItems: readonly AgentIdentity[] =
    agents.state.status === 'ready' ? agents.state.data.items : []
  const agent = agentForNode(agentItems, node.id)
  const connectivity = connectivityOf(node, now)
  const heartbeatAge = heartbeatAgeSeconds(node.last_heartbeat_at, now)
  const canIssueBootstrap =
    node.status !== 'retired' &&
    !node.agent_registered &&
    (agents.state.status !== 'ready' || agent === undefined)

  const reloadAll = (): void => {
    nodeState.reload()
    groups.reload()
    events.reload()
    tasks.reload()
    agents.reload()
  }

  return (
    <Page
      title={node.display_name}
      description={node.id}
      actions={
        <div className="cluster">
          <Link className="button button--secondary" to="/nodes">
            {t('common.back')}
          </Link>
          <button type="button" className="button button--secondary" onClick={reloadAll}>
            {t('common.refresh')}
          </button>
          {canIssueBootstrap ? (
            <button
              type="button"
              className="button"
              onClick={() => {
                setBootstrapOpen(true)
              }}
            >
              {t('nodes.bootstrap.action')}
            </button>
          ) : null}
        </div>
      }
    >
      {connectivity === 'offline' || node.status === 'unreachable' ? (
        <div className="notice notice--danger" role="status">
          <p>{t('nodes.detail.offlineNotice')}</p>
          <p className="text-muted">
            {heartbeatAge === null
              ? t('nodes.detail.neverReported')
              : t('nodes.detail.lastHeartbeat')}{' '}
            {heartbeatAge === null ? null : (
              <RelativeTime value={node.last_heartbeat_at} now={now} />
            )}
          </p>
        </div>
      ) : null}
      {connectivity === 'stale' ? (
        <div className="notice notice--warning" role="status">
          <p>{t('nodes.detail.staleNotice')}</p>
          <p className="text-muted">
            {t('nodes.detail.lastHeartbeat')}{' '}
            <RelativeTime value={node.last_heartbeat_at} now={now} />
          </p>
        </div>
      ) : null}
      {connectivity === 'unknown' && node.status === 'active' ? (
        <div className="notice notice--warning" role="status">
          <p>{t('nodes.detail.noHeartbeat')}</p>
        </div>
      ) : null}
      {revoked ? (
        <p className="notice notice--success" role="status">
          {t('nodes.revoke.done')}
        </p>
      ) : null}

      <div className="tabs" role="tablist" aria-label={t('nodes.detail.tabsLabel')}>
        {TABS.map((entry) => {
          const active = entry.id === tab
          return (
            <button
              key={entry.id}
              type="button"
              role="tab"
              id={`node-tab-${entry.id}`}
              aria-selected={active}
              aria-controls={`node-panel-${entry.id}`}
              className={active ? 'tab tab--active' : 'tab'}
              onClick={() => {
                setTab(entry.id)
              }}
            >
              {t(entry.labelKey)}
            </button>
          )
        })}
      </div>

      <div
        role="tabpanel"
        id={`node-panel-${tab}`}
        aria-labelledby={`node-tab-${tab}`}
        className="tab-panel"
      >
        {tab === 'overview' ? (
          <div className="detail-grid">
            <section className="panel" aria-labelledby="node-identity">
              <h2 id="node-identity" className="panel__title">
                {t('nodes.detail.identity')}
              </h2>
              <dl className="details">
                <div className="details__row">
                  <dt>{t('nodes.detail.nodeId')}</dt>
                  <dd>
                    <code className="mono">{node.id}</code>
                  </dd>
                </div>
                <div className="details__row">
                  <dt>{t('nodes.detail.hostname')}</dt>
                  <dd>{node.hostname ?? '—'}</dd>
                </div>
                <div className="details__row">
                  <dt>{t('nodes.detail.group')}</dt>
                  <dd>{group?.name ?? '—'}</dd>
                </div>
                <div className="details__row">
                  <dt>{t('nodes.detail.status')}</dt>
                  <dd>
                    <div className="badge-stack">
                      <StatusBadge
                        tone={NODE_STATUS_TONES[node.status]}
                        label={t(NODE_STATUS_KEYS[node.status])}
                      />
                      <StatusBadge
                        tone={CONNECTIVITY_TONES[connectivity]}
                        label={t(CONNECTIVITY_KEYS[connectivity])}
                      />
                    </div>
                  </dd>
                </div>
                <div className="details__row">
                  <dt>{t('nodes.detail.agentRegistered')}</dt>
                  <dd>{node.agent_registered ? t('common.yes') : t('common.no')}</dd>
                </div>
                <div className="details__row">
                  <dt>{t('nodes.detail.tags')}</dt>
                  <dd>
                    {node.tags.length === 0 ? (
                      '—'
                    ) : (
                      <span className="badge-list">
                        {node.tags.map((tag) => (
                          <span key={tag} className="badge">
                            {tag}
                          </span>
                        ))}
                      </span>
                    )}
                  </dd>
                </div>
                <div className="details__row">
                  <dt>{t('nodes.detail.created')}</dt>
                  <dd>
                    <Timestamp value={node.created_at} />
                  </dd>
                </div>
                <div className="details__row">
                  <dt>{t('nodes.detail.updated')}</dt>
                  <dd>
                    <Timestamp value={node.updated_at} />
                  </dd>
                </div>
                <div className="details__row">
                  <dt>{t('nodes.detail.lastHeartbeat')}</dt>
                  <dd>
                    <RelativeTime value={node.last_heartbeat_at} now={now} />
                    {node.last_heartbeat_at === undefined ? null : (
                      <div className="text-muted text-small">
                        <Timestamp value={node.last_heartbeat_at} />
                      </div>
                    )}
                  </dd>
                </div>
              </dl>
            </section>

            <section className="panel" aria-labelledby="node-platform">
              <h2 id="node-platform" className="panel__title">
                {t('nodes.detail.platform')}
              </h2>
              <dl className="details">
                {platformRows(node).map((row) => (
                  <div key={row.labelKey} className="details__row">
                    <dt>{t(row.labelKey)}</dt>
                    <dd>{row.value}</dd>
                  </div>
                ))}
                {node.clock_sync === undefined ? null : (
                  <>
                    <div className="details__row">
                      <dt>{t('nodes.detail.clockSync')}</dt>
                      <dd>{node.clock_sync.synchronized ? t('common.yes') : t('common.no')}</dd>
                    </div>
                    <div className="details__row">
                      <dt>{t('nodes.detail.clockConfidence')}</dt>
                      <dd>{t(CLOCK_CONFIDENCE_KEYS[node.clock_sync.confidence])}</dd>
                    </div>
                    {node.clock_sync.offset_seconds === undefined ? null : (
                      <div className="details__row">
                        <dt>{t('nodes.detail.clockOffset')}</dt>
                        <dd>
                          {format.number(node.clock_sync.offset_seconds, {
                            style: 'unit',
                            unit: 'second',
                            unitDisplay: 'short',
                          })}
                        </dd>
                      </div>
                    )}
                  </>
                )}
              </dl>
            </section>

            <section className="panel" aria-labelledby="node-agent">
              <h2 id="node-agent" className="panel__title">
                {t('nodes.detail.agent')}
              </h2>
              {agent === undefined ? (
                <p className="text-muted">{t('nodes.detail.noAgent')}</p>
              ) : (
                <dl className="details">
                  <div className="details__row">
                    <dt>{t('nodes.detail.agentVersion')}</dt>
                    <dd>
                      <code className="mono">{agent.agent_version}</code>
                    </dd>
                  </div>
                  <div className="details__row">
                    <dt>{t('nodes.detail.agentStatus')}</dt>
                    <dd>
                      <StatusBadge
                        tone={AGENT_STATUS_TONES[agent.status]}
                        label={t(AGENT_STATUS_KEYS[agent.status])}
                      />
                    </dd>
                  </div>
                  <div className="details__row">
                    <dt>{t('nodes.detail.fingerprint')}</dt>
                    <dd>
                      <code className="mono">{agent.public_key_fingerprint}</code>
                    </dd>
                  </div>
                  <div className="details__row">
                    <dt>{t('nodes.detail.lastSeen')}</dt>
                    <dd>
                      <RelativeTime value={agent.last_seen_at} now={now} />
                    </dd>
                  </div>
                  {agent.revoked_at === undefined ? null : (
                    <div className="details__row">
                      <dt>{t('nodes.detail.revokedAt')}</dt>
                      <dd>
                        <Timestamp value={agent.revoked_at} />
                      </dd>
                    </div>
                  )}
                </dl>
              )}
              {agent === undefined || agent.status === 'revoked' ? null : (
                <button
                  type="button"
                  className="button button--danger"
                  onClick={() => {
                    setRevokeOpen(true)
                  }}
                >
                  {t('nodes.revoke.action')}
                </button>
              )}
            </section>
          </div>
        ) : null}

        {tab === 'metrics' ? (
          <section className="panel" aria-labelledby="node-metrics">
            <h2 id="node-metrics" className="panel__title">
              {t('nodes.detail.tabs.metrics')}
            </h2>
            <EmptyState
              className="empty-state"
              message={t('nodes.detail.metricsUnavailable')}
              actionLabel={t('nodes.detail.openPolicy')}
              onAction={() => {
                setTab('policy')
              }}
            />
          </section>
        ) : null}

        {tab === 'inventory' ? (
          <section className="panel" aria-labelledby="node-inventory">
            <h2 id="node-inventory" className="panel__title">
              {t('nodes.detail.tabs.inventory')}
            </h2>
            <dl className="details">
              {platformRows(node).map((row) => (
                <div key={row.labelKey} className="details__row">
                  <dt>{t(row.labelKey)}</dt>
                  <dd>{row.value}</dd>
                </div>
              ))}
            </dl>
            <EmptyState
              className="empty-state"
              message={t('nodes.detail.inventoryUnavailable')}
              actionLabel={t('nodes.detail.openPolicy')}
              onAction={() => {
                setTab('policy')
              }}
            />
          </section>
        ) : null}

        {tab === 'policy' ? <NodePolicyPanel node={node} groups={groupItems} /> : null}

        {tab === 'events' ? (
          <section className="panel" aria-labelledby="node-events">
            <div className="section-header">
              <h2 id="node-events" className="panel__title">
                {t('nodes.detail.tabs.events')}
              </h2>
              <button
                type="button"
                className="button button--secondary button--small"
                onClick={events.reload}
              >
                {t('common.refresh')}
              </button>
            </div>
            {events.state.status === 'loading' ? (
              <LoadingState label={t('common.loading')} />
            ) : null}
            {events.state.status === 'error' ? (
              <QueryError error={events.state.error} onRetry={events.reload} />
            ) : null}
            {events.state.status === 'ready' ? (
              <DataTable
                columns={eventColumns(t)}
                rows={events.state.data.items}
                rowKey={(event) => event.id}
                caption={t('events.caption')}
                empty={<EmptyState className="empty-state" message={t('events.empty')} />}
              />
            ) : null}
          </section>
        ) : null}

        {tab === 'tasks' ? (
          <section className="panel" aria-labelledby="node-tasks">
            <div className="section-header">
              <h2 id="node-tasks" className="panel__title">
                {t('nodes.detail.tabs.tasks')}
              </h2>
              <button
                type="button"
                className="button button--secondary button--small"
                onClick={tasks.reload}
              >
                {t('common.refresh')}
              </button>
            </div>
            {tasks.state.status === 'loading' ? <LoadingState label={t('common.loading')} /> : null}
            {tasks.state.status === 'error' ? (
              <QueryError error={tasks.state.error} onRetry={tasks.reload} />
            ) : null}
            {tasks.state.status === 'ready' ? (
              <DataTable
                columns={taskColumns(t)}
                rows={tasks.state.data.items}
                rowKey={(task) => task.id}
                caption={t('tasks.caption')}
                empty={<EmptyState className="empty-state" message={t('tasks.empty')} />}
              />
            ) : null}
          </section>
        ) : null}
      </div>

      {bootstrapOpen ? (
        <NodeBootstrapDialog
          nodeId={node.id}
          onClose={() => {
            setBootstrapOpen(false)
          }}
        />
      ) : null}

      {revokeOpen && agent !== undefined ? (
        <NodeRevokeDialog
          agent={agent}
          onClose={() => {
            setRevokeOpen(false)
          }}
          onRevoked={() => {
            setRevoked(true)
            agents.reload()
          }}
        />
      ) : null}
    </Page>
  )
}
