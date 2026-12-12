/**
 * Dashboard overview.
 *
 * The four facts an operator needs first are counts, recent events and recent tasks. Every
 * panel loads independently, so a slow or denied events read cannot hide the node summary.
 * Counts are derived from fetched nodes instead of a second aggregate endpoint; the frozen
 * contract exposes no dashboard summary operation.
 */

import { useCallback } from 'react'

import { useNow } from '../hooks/useNow'

import { useApiClient } from '../api/context'
import { listEvents, listNodes, listTasks } from '../api/resources'
import { useApiQuery } from '../api/useApiQuery'
import { Page } from '../components/Page'
import { QueryError } from '../components/QueryError'
import { RelativeTime } from '../components/RelativeTime'
import { StatusBadge } from '../components/StatusBadge'
import {
  SEVERITY_KEYS,
  SEVERITY_TONES,
  TASK_STATUS_KEYS,
  TASK_STATUS_TONES,
} from '../components/status'
import { EmptyState, useFormat, useTranslation } from '../i18n'
import { LoadingState } from '../components/LoadingState'
import { Link } from '../router/Link'
import { useRouter } from '../router/context'
import { summarizeNodes } from './nodes/nodeHealth'

/** Renders the dashboard summary, recent events and recent tasks. */
export function DashboardPage() {
  const t = useTranslation()
  const format = useFormat()
  const client = useApiClient()
  const { navigate } = useRouter()
  const now = useNow()

  const loadNodes = useCallback(
    (signal: AbortSignal) => listNodes(client, { limit: 200 }, signal),
    [client],
  )
  const loadEvents = useCallback(
    (signal: AbortSignal) => listEvents(client, { limit: 8 }, signal),
    [client],
  )
  const loadTasks = useCallback(
    (signal: AbortSignal) => listTasks(client, { limit: 5 }, signal),
    [client],
  )

  const nodes = useApiQuery(loadNodes)
  const events = useApiQuery(loadEvents)
  const tasks = useApiQuery(loadTasks)

  const nodeItems = nodes.state.status === 'ready' ? nodes.state.data.items : []
  const summary = summarizeNodes(nodeItems, now)
  const eventItems = events.state.status === 'ready' ? events.state.data.items : []
  const alertCount = eventItems.filter(
    (event) =>
      event.severity === 'warning' || event.severity === 'error' || event.severity === 'critical',
  ).length

  const nodeNames = new Map(nodeItems.map((node) => [node.id, node.display_name]))

  const reloadAll = (): void => {
    nodes.reload()
    events.reload()
    tasks.reload()
  }

  return (
    <Page
      title={t('nav.dashboard')}
      description={t('dashboard.description')}
      actions={
        <button type="button" className="button button--secondary" onClick={reloadAll}>
          {t('common.refresh')}
        </button>
      }
    >
      <section className="panel" aria-labelledby="dashboard-summary">
        <div className="section-header">
          <h2 id="dashboard-summary" className="panel__title">
            {t('dashboard.summary.title')}
          </h2>
          {nodes.state.status === 'ready' ? (
            <span className="text-muted">
              {t('dashboard.summary.updated', { count: summary.total })}
            </span>
          ) : null}
        </div>

        {nodes.state.status === 'loading' ? <LoadingState label={t('common.loading')} /> : null}
        {nodes.state.status === 'error' ? (
          <QueryError error={nodes.state.error} onRetry={nodes.reload} />
        ) : null}
        {nodes.state.status === 'ready' && summary.total === 0 ? (
          <EmptyState
            className="empty-state"
            message={t('dashboard.summary.empty')}
            actionLabel={t('dashboard.summary.createAction')}
            onAction={() => {
              navigate('/nodes')
            }}
          />
        ) : null}
        {nodes.state.status === 'ready' && summary.total > 0 ? (
          <div className="metric-grid">
            <div className="metric-card">
              <span className="metric-card__value">{format.number(summary.total)}</span>
              <span className="metric-card__label">{t('dashboard.summary.total')}</span>
            </div>
            <div className="metric-card metric-card--success">
              <span className="metric-card__value">{format.number(summary.online)}</span>
              <span className="metric-card__label">{t('status.bucket.online')}</span>
            </div>
            <div className="metric-card metric-card--warning">
              <span className="metric-card__value">{format.number(summary.attention)}</span>
              <span className="metric-card__label">{t('status.bucket.attention')}</span>
            </div>
            <div className="metric-card metric-card--danger">
              <span className="metric-card__value">{format.number(summary.offline)}</span>
              <span className="metric-card__label">{t('status.bucket.offline')}</span>
            </div>
            <div className="metric-card">
              <span className="metric-card__value">{format.number(summary.inactive)}</span>
              <span className="metric-card__label">{t('status.bucket.inactive')}</span>
            </div>
            <div className="metric-card">
              <span className="metric-card__value">
                {events.state.status === 'ready' ? format.number(alertCount) : '—'}
              </span>
              <span className="metric-card__label">{t('dashboard.summary.alerts')}</span>
            </div>
          </div>
        ) : null}
      </section>

      <div className="dashboard-grid">
        <section className="panel" aria-labelledby="dashboard-events">
          <div className="section-header">
            <h2 id="dashboard-events" className="panel__title">
              {t('dashboard.events.title')}
            </h2>
            <button
              type="button"
              className="button button--secondary button--small"
              onClick={events.reload}
            >
              {t('common.refresh')}
            </button>
          </div>

          {events.state.status === 'loading' ? <LoadingState label={t('common.loading')} /> : null}
          {events.state.status === 'error' ? (
            <QueryError error={events.state.error} onRetry={events.reload} />
          ) : null}
          {events.state.status === 'ready' && eventItems.length === 0 ? (
            <EmptyState className="empty-state" message={t('dashboard.events.empty')} />
          ) : null}
          {events.state.status === 'ready' && eventItems.length > 0 ? (
            <ul className="event-list">
              {eventItems.map((event) => (
                <li key={event.id} className="event-list__item">
                  <div className="event-list__heading">
                    <StatusBadge
                      tone={SEVERITY_TONES[event.severity]}
                      label={t(SEVERITY_KEYS[event.severity])}
                    />
                    <code className="mono">{event.type}</code>
                  </div>
                  <div className="event-list__meta">
                    <RelativeTime value={event.occurred_at} now={now} />
                    {event.node_id === undefined ? null : (
                      <span>{nodeNames.get(event.node_id) ?? event.node_id}</span>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          ) : null}
        </section>

        <section className="panel" aria-labelledby="dashboard-tasks">
          <div className="section-header">
            <h2 id="dashboard-tasks" className="panel__title">
              {t('dashboard.tasks.title')}
            </h2>
            <Link className="button button--secondary button--small" to="/tasks">
              {t('dashboard.tasks.viewAll')}
            </Link>
          </div>

          {tasks.state.status === 'loading' ? <LoadingState label={t('common.loading')} /> : null}
          {tasks.state.status === 'error' ? (
            <QueryError error={tasks.state.error} onRetry={tasks.reload} />
          ) : null}
          {tasks.state.status === 'ready' && tasks.state.data.items.length === 0 ? (
            <EmptyState className="empty-state" message={t('dashboard.tasks.empty')} />
          ) : null}
          {tasks.state.status === 'ready' && tasks.state.data.items.length > 0 ? (
            <ul className="event-list">
              {tasks.state.data.items.map((task) => (
                <li key={task.id} className="event-list__item">
                  <div className="event-list__heading">
                    <StatusBadge
                      tone={TASK_STATUS_TONES[task.status]}
                      label={t(TASK_STATUS_KEYS[task.status])}
                    />
                    <code className="mono">{task.type}</code>
                  </div>
                  <div className="event-list__meta">
                    <RelativeTime value={task.updated_at} now={now} />
                  </div>
                </li>
              ))}
            </ul>
          ) : null}
        </section>
      </div>
    </Page>
  )
}
