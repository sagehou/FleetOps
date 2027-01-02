/**
 * Tasks console view.
 *
 * Lists durable tasks from `GET /tasks` using the shared sortable DataTable and renders a
 * side inspector for the selected task. Consumes only frozen fields from `schema.gen.ts`.
 */

import { useCallback, useState } from 'react'

import type { ApiError } from '../api/client'
import { useApiClient } from '../api/context'
import { listTaskReconciliations, listTasks, reconcileTask } from '../api/resources'
import type {
  ReconciliationOutcome,
  ReconciliationRequest,
  StepUpMethod,
  Task,
} from '../api/schema.gen.js'
import { toApiError, useApiQuery } from '../api/useApiQuery'
import { CursorPagination } from '../components/CursorPagination'
import { DataTable, type DataTableColumn } from '../components/DataTable'
import { LoadingState } from '../components/LoadingState'
import { Page } from '../components/Page'
import { QueryError } from '../components/QueryError'
import { RelativeTime } from '../components/RelativeTime'
import { StatusBadge } from '../components/StatusBadge'
import { RISK_LEVEL_KEYS, TASK_STATUS_KEYS, TASK_STATUS_TONES } from '../components/status'
import { Timestamp } from '../components/Timestamp'
import { useNow } from '../hooks/useNow'
import { EmptyState, ErrorMessage, useTranslation } from '../i18n'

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
  const historyTaskId = activeTask?.id
  const loadHistory = useCallback(
    (signal: AbortSignal) =>
      historyTaskId === undefined
        ? Promise.resolve({ items: [] })
        : listTaskReconciliations(client, historyTaskId, signal),
    [client, historyTaskId],
  )
  const history = useApiQuery(loadHistory)

  const [outcome, setOutcome] = useState<ReconciliationOutcome>('succeeded')
  const [evidenceId, setEvidenceId] = useState('')
  const [note, setNote] = useState('')
  const [stepUpMethod, setStepUpMethod] = useState<StepUpMethod>('totp')
  const [idempotencyKey, setIdempotencyKey] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [submitError, setSubmitError] = useState<ApiError | undefined>(undefined)
  const [submitted, setSubmitted] = useState(false)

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

  const resetIdempotency = (): void => {
    setIdempotencyKey('')
    setSubmitError(undefined)
    setSubmitted(false)
  }
  const submitReconciliation = async (): Promise<void> => {
    if (activeTask === undefined || submitting) return
    const key = idempotencyKey === '' ? `web-${crypto.randomUUID()}` : idempotencyKey
    setIdempotencyKey(key)
    setSubmitting(true)
    setSubmitError(undefined)
    setSubmitted(false)
    const request: ReconciliationRequest = {
      outcome,
      evidence_snapshot_id: evidenceId.trim(),
      note: note.trim(),
      step_up_method: stepUpMethod,
    }
    try {
      await reconcileTask(client, activeTask.id, request, key)
      setSubmitted(true)
      setEvidenceId('')
      setNote('')
      setIdempotencyKey('')
      history.reload()
      tasks.reload()
    } catch (error) {
      setSubmitError(toApiError(error))
    } finally {
      setSubmitting(false)
    }
  }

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

      <CursorPagination cursors={cursors} next={next} onChange={changePage} />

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

              <section className="task-history" aria-labelledby="task-history-title">
                <div className="section-header">
                  <h3 id="task-history-title" className="panel__title">
                    {t('tasks.reconciliations.title')}
                  </h3>
                  <button
                    type="button"
                    className="button button--secondary button--small"
                    onClick={history.reload}
                  >
                    {t('common.refresh')}
                  </button>
                </div>
                {history.state.status === 'loading' ? (
                  <LoadingState label={t('common.loading')} />
                ) : null}
                {history.state.status === 'error' ? (
                  <QueryError error={history.state.error} onRetry={history.reload} />
                ) : null}
                {history.state.status === 'ready' && history.state.data.items.length === 0 ? (
                  <p className="text-muted">{t('tasks.reconciliations.empty')}</p>
                ) : null}
                {history.state.status === 'ready' && history.state.data.items.length > 0 ? (
                  <ol className="task-history__list">
                    {history.state.data.items.map((record) => (
                      <li key={record.id} className="task-history__item">
                        <dl className="details">
                          <div className="details__row">
                            <dt>{t('tasks.reconciliations.sequence')}</dt>
                            <dd>{record.sequence}</dd>
                          </div>
                          <div className="details__row">
                            <dt>{t('tasks.reconciliations.decision')}</dt>
                            <dd>{record.decision}</dd>
                          </div>
                          <div className="details__row">
                            <dt>{t('tasks.reconciliations.status')}</dt>
                            <dd>
                              {record.from_status} → {record.to_status}
                            </dd>
                          </div>
                          <div className="details__row">
                            <dt>{t('tasks.reconciliations.evidence')}</dt>
                            <dd className="mono">{record.evidence_snapshot_id || '—'}</dd>
                          </div>
                          <div className="details__row">
                            <dt>{t('tasks.reconciliations.reason')}</dt>
                            <dd>{record.reason}</dd>
                          </div>
                          <div className="details__row">
                            <dt>{t('tasks.reconciliations.actor')}</dt>
                            <dd>
                              {record.actor_kind}:{record.actor_id}
                            </dd>
                          </div>
                          {record.correction ? (
                            <div className="details__row">
                              <dt>{t('tasks.reconciliations.correction')}</dt>
                              <dd className="mono">{record.supersedes ?? '—'}</dd>
                            </div>
                          ) : null}
                          <div className="details__row">
                            <dt>{t('tasks.reconciliations.createdAt')}</dt>
                            <dd>
                              <Timestamp value={record.created_at} />
                            </dd>
                          </div>
                        </dl>
                      </li>
                    ))}
                  </ol>
                ) : null}
              </section>

              {activeTask.status === 'unknown' ? (
                <section className="task-reconcile" aria-labelledby="task-reconcile-title">
                  <h3 id="task-reconcile-title" className="panel__title">
                    {t('tasks.reconciliations.manualTitle')}
                  </h3>
                  <p className="text-muted text-small">{t('tasks.reconciliations.manualHint')}</p>
                  <form
                    className="form"
                    onSubmit={(event) => {
                      event.preventDefault()
                      void submitReconciliation()
                    }}
                  >
                    <label>
                      {t('tasks.reconciliations.outcome')}
                      <select
                        value={outcome}
                        onChange={(event) => {
                          setOutcome(event.target.value as ReconciliationOutcome)
                          resetIdempotency()
                        }}
                      >
                        <option value="succeeded">
                          {t('tasks.reconciliations.outcomes.succeeded')}
                        </option>
                        <option value="failed">{t('tasks.reconciliations.outcomes.failed')}</option>
                        <option value="partially_succeeded">
                          {t('tasks.reconciliations.outcomes.partiallySucceeded')}
                        </option>
                        <option value="cancelled">
                          {t('tasks.reconciliations.outcomes.cancelled')}
                        </option>
                        <option value="unknown">
                          {t('tasks.reconciliations.outcomes.unknown')}
                        </option>
                      </select>
                    </label>
                    <label>
                      {t('tasks.reconciliations.evidence')}
                      <input
                        value={evidenceId}
                        onChange={(event) => {
                          setEvidenceId(event.target.value)
                          resetIdempotency()
                        }}
                        required
                      />
                    </label>
                    <label>
                      {t('tasks.reconciliations.note')}
                      <textarea
                        value={note}
                        onChange={(event) => {
                          setNote(event.target.value)
                          resetIdempotency()
                        }}
                        required
                        maxLength={512}
                      />
                    </label>
                    <label>
                      {t('tasks.reconciliations.stepUpMethod')}
                      <select
                        value={stepUpMethod}
                        onChange={(event) => {
                          setStepUpMethod(event.target.value as StepUpMethod)
                          resetIdempotency()
                        }}
                      >
                        <option value="totp">{t('tasks.reconciliations.methods.totp')}</option>
                        <option value="recovery_code">
                          {t('tasks.reconciliations.methods.recoveryCode')}
                        </option>
                      </select>
                    </label>
                    <button
                      type="submit"
                      className="button button--primary"
                      disabled={submitting || evidenceId.trim() === '' || note.trim() === ''}
                    >
                      {submitting
                        ? t('tasks.reconciliations.submitting')
                        : t('tasks.reconciliations.submit')}
                    </button>
                    {submitError === undefined ? null : (
                      <ErrorMessage code={submitError.code} requestId={submitError.requestId} />
                    )}
                    {submitted ? <p role="status">{t('tasks.reconciliations.submitted')}</p> : null}
                  </form>
                </section>
              ) : null}
            </aside>
          )}
        </div>
      ) : null}
    </Page>
  )
}
