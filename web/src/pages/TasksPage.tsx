/**
 * Tasks console view.
 *
 * Lists durable tasks from `GET /tasks` using the shared sortable DataTable and renders a
 * side inspector for the selected task. Consumes only frozen fields from `schema.gen.ts`.
 */

import { useCallback, useState } from 'react'

import { useApiClient } from '../api/context'
import { listTasks } from '../api/resources'
import type { Task } from '../api/schema.gen.js'
import { useApiQuery } from '../api/useApiQuery'
import { DataTable, type DataTableColumn } from '../components/DataTable'
import { LoadingState } from '../components/LoadingState'
import { Page } from '../components/Page'
import { QueryError } from '../components/QueryError'
import { RelativeTime } from '../components/RelativeTime'
import { StatusBadge } from '../components/StatusBadge'
import { RISK_LEVEL_KEYS, TASK_STATUS_KEYS, TASK_STATUS_TONES } from '../components/status'
import { Timestamp } from '../components/Timestamp'
import { useNow } from '../hooks/useNow'
import { EmptyState, useTranslation } from '../i18n'

/** Renders the task queue and selected task inspector. */
export function TasksPage() {
  const t = useTranslation()
  const client = useApiClient()
  const now = useNow()
  const [selectedId, setSelectedId] = useState<string | null>(null)

  const [unknownOnly, setUnknownOnly] = useState(false)
  const [cursors, setCursors] = useState<string[]>([])
  const cursor = cursors.at(-1)
  const status = unknownOnly ? 'unknown' : undefined
  const loadTasks = useCallback(
    (signal: AbortSignal) => listTasks(client, { limit: 100, cursor, status }, signal),
    [client, cursor, status],
  )
  const tasks = useApiQuery(loadTasks)
  const items = tasks.state.status === 'ready' ? tasks.state.data.items : []
  const activeTask: Task | undefined = items.find((item) => item.id === selectedId) ?? items[0]

  const next = tasks.state.status === 'ready' ? tasks.state.data.page_info.next_cursor : undefined
  const changePage = (history: string[]): void => {
    setSelectedId(null)
    setCursors(history)
    tasks.reload()
  }

  const columns: readonly DataTableColumn<Task>[] = [
    {
      key: 'type',
      header: t('tasks.columns.type'),
      sortValue: (task) => task.type,
      render: (task) => (
        <div>
          <button
            type="button"
            className="task-select mono"
            aria-pressed={task.id === activeTask?.id}
            aria-controls="task-detail"
            aria-label={`${task.type} ${task.id}`}
            onClick={() => {
              setSelectedId(task.id)
            }}
          >
            {task.type}
          </button>
          <div className="text-muted text-small mono">{task.id}</div>
        </div>
      ),
    },
    {
      key: 'status',
      header: t('tasks.columns.status'),
      sortValue: (task) => task.status,
      render: (task) => (
        <StatusBadge
          tone={TASK_STATUS_TONES[task.status]}
          label={t(TASK_STATUS_KEYS[task.status])}
        />
      ),
    },
    {
      key: 'risk',
      header: t('tasks.columns.risk'),
      sortValue: (task) => task.risk,
      render: (task) => <span className="badge">{t(RISK_LEVEL_KEYS[task.risk])}</span>,
    },
    {
      key: 'updated',
      header: t('tasks.columns.updatedAt'),
      align: 'right',
      priority: 'secondary',
      sortValue: (task) => Date.parse(task.updated_at),
      render: (task) => <RelativeTime value={task.updated_at} now={now} />,
    },
  ]

  return (
    <Page
      title={t('nav.tasks')}
      description={t('tasks.description')}
      actions={
        <>
          <label>
            <input
              type="checkbox"
              checked={unknownOnly}
              onChange={(event) => {
                setUnknownOnly(event.target.checked)
                changePage([])
              }}
            />{' '}
            {t('tasks.unknownOnly')}
          </label>
          <button type="button" className="button button--secondary" onClick={tasks.reload}>
            {t('common.refresh')}
          </button>
        </>
      }
    >
      {items.some((item) => item.status === 'unknown') ? (
        <div className="notice notice--warning" role="alert">
          <h2 className="notice__title">{t('tasks.detail.unknownTitle')}</h2>
          <p>{t('tasks.detail.unknownBody')}</p>
        </div>
      ) : null}

      {cursor !== undefined || next !== undefined ? (
        <div className="page__actions">
          <span className="text-muted">{t('tasks.pageSort')}</span>
          {cursor !== undefined ? (
            <button
              type="button"
              className="button button--secondary"
              onClick={() => changePage([])}
            >
              {t('tasks.firstPage')}
            </button>
          ) : null}
          {cursors.length > 1 ? (
            <button
              type="button"
              className="button button--secondary"
              onClick={() => changePage(cursors.slice(0, -1))}
            >
              {t('tasks.previousPage')}
            </button>
          ) : null}
          {next !== undefined ? (
            <button
              type="button"
              className="button button--secondary"
              onClick={() => changePage([...cursors, next])}
            >
              {t('tasks.nextPage')}
            </button>
          ) : null}
        </div>
      ) : null}

      {tasks.state.status === 'loading' ? (
        <section className="panel">
          <LoadingState label={t('common.loading')} />
        </section>
      ) : null}

      {tasks.state.status === 'error' ? (
        <section className="panel">
          <QueryError error={tasks.state.error} onRetry={tasks.reload} />
        </section>
      ) : null}

      {tasks.state.status === 'ready' && items.length === 0 ? (
        <section className="panel">
          <EmptyState
            className="empty-state"
            message={unknownOnly ? t('tasks.noUnknown') : t('dashboard.tasks.empty')}
          />
        </section>
      ) : null}

      {tasks.state.status === 'ready' && items.length > 0 ? (
        <div className="split-inspector">
          <section className="panel">
            <DataTable
              caption={t('tasks.caption')}
              columns={columns}
              rows={items}
              rowKey={(task) => task.id}
              selectedRowKey={activeTask?.id}
              onRowClick={(task) => {
                setSelectedId(task.id)
              }}
            />
          </section>

          {activeTask === undefined ? null : (
            <aside id="task-detail" className="panel" aria-labelledby="task-detail-title">
              <div className="section-header">
                <h2 id="task-detail-title" className="panel__title">
                  {t('tasks.detail.title')}
                </h2>
                <span className="badge">{t(RISK_LEVEL_KEYS[activeTask.risk])}</span>
              </div>

              <dl className="details">
                <div className="details__row">
                  <dt>{t('tasks.detail.id')}</dt>
                  <dd className="mono">{activeTask.id}</dd>
                </div>
                <div className="details__row">
                  <dt>{t('tasks.detail.status')}</dt>
                  <dd>
                    <StatusBadge
                      tone={TASK_STATUS_TONES[activeTask.status]}
                      label={t(TASK_STATUS_KEYS[activeTask.status])}
                    />
                  </dd>
                </div>
                <div className="details__row">
                  <dt>{t('tasks.detail.risk')}</dt>
                  <dd>{t(RISK_LEVEL_KEYS[activeTask.risk])}</dd>
                </div>
                {activeTask.plan_id === undefined ? null : (
                  <div className="details__row">
                    <dt>{t('tasks.detail.planId')}</dt>
                    <dd className="mono">{activeTask.plan_id}</dd>
                  </div>
                )}
                <div className="details__row">
                  <dt>{t('tasks.detail.createdAt')}</dt>
                  <dd>
                    <Timestamp value={activeTask.created_at} />
                  </dd>
                </div>
                <div className="details__row">
                  <dt>{t('tasks.detail.updatedAt')}</dt>
                  <dd>
                    <Timestamp value={activeTask.updated_at} />
                  </dd>
                </div>
              </dl>
            </aside>
          )}
        </div>
      ) : null}
    </Page>
  )
}
