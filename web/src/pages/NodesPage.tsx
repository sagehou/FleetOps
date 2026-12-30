/**
 * Node list, filters and creation.
 *
 * The list shows the reported platform, group, Agent version and heartbeat alongside the
 * lifecycle status, so an operator can spot a stale host without opening it. Filters are sent
 * to the API rather than applied locally; the table therefore reflects the same authorization
 * scope the server enforces. The create dialog keeps its draft and idempotency key until the
 * node is created.
 */

import { useCallback, useState } from 'react'

import { useNow } from '../hooks/useNow'

import type { ApiError } from '../api/client'
import { useApiClient } from '../api/context'
import { newIdempotencyKey } from '../api/idempotency'
import { createNode, listAgents, listNodeGroups, listNodes } from '../api/resources'
import { toApiError, useApiQuery } from '../api/useApiQuery'
import { CursorPagination } from '../components/CursorPagination'
import { DataTable, type DataTableColumn } from '../components/DataTable'
import { Page } from '../components/Page'
import { QueryError } from '../components/QueryError'
import { RelativeTime } from '../components/RelativeTime'
import { StatusBadge } from '../components/StatusBadge'
import {
  AGENT_STATUS_KEYS,
  AGENT_STATUS_TONES,
  CONNECTIVITY_KEYS,
  CONNECTIVITY_TONES,
  NODE_STATUS_KEYS,
  NODE_STATUS_TONES,
} from '../components/status'
import { EmptyState, useFormat, useTranslation } from '../i18n'
import { LoadingState } from '../components/LoadingState'
import { Link } from '../router/Link'
import { useRouter } from '../router/context'
import type { Node, NodeStatus } from '../api/schema.gen.js'
import { connectivityOf } from './nodes/nodeHealth'
import { agentForNode, findGroup } from './nodes/lookup'
import {
  draftToCreate,
  emptyNodeDraft,
  isNodeDraftValid,
  validateNodeDraft,
  type NodeDraft,
  type NodeDraftErrors,
} from './nodes/nodeDraft'
import { NodeCreateDialog } from './nodes/NodeCreateDialog'

const NODE_STATUSES: readonly NodeStatus[] = [
  'pending',
  'active',
  'degraded',
  'unreachable',
  'disabled',
  'retired',
]

/** Renders the node table and its creation flow. */
export function NodesPage() {
  const t = useTranslation()
  const format = useFormat()
  const client = useApiClient()
  const { navigate } = useRouter()
  const now = useNow()

  const [searchDraft, setSearchDraft] = useState('')
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState<NodeStatus | ''>('')
  const [groupFilter, setGroupFilter] = useState('')

  const [createOpen, setCreateOpen] = useState(false)
  const [draft, setDraft] = useState<NodeDraft>(emptyNodeDraft)
  const [draftErrors, setDraftErrors] = useState<NodeDraftErrors>({})
  const [creating, setCreating] = useState(false)
  const [createError, setCreateError] = useState<ApiError | undefined>(undefined)
  const [idempotencyKey, setIdempotencyKey] = useState(newIdempotencyKey)

  const [cursors, setCursors] = useState<string[]>([])
  const cursor = cursors.at(-1)
  const loadNodes = useCallback(
    (signal: AbortSignal) =>
      listNodes(
        client,
        {
          query: search,
          statuses: statusFilter === '' ? [] : [statusFilter],
          groupId: groupFilter,
          limit: 200,
          cursor,
        },
        signal,
      ),
    [client, cursor, groupFilter, search, statusFilter],
  )
  const loadGroups = useCallback((signal: AbortSignal) => listNodeGroups(client, signal), [client])
  const loadAgents = useCallback((signal: AbortSignal) => listAgents(client, signal), [client])

  const nodes = useApiQuery(loadNodes)
  const groups = useApiQuery(loadGroups)
  const agents = useApiQuery(loadAgents)

  const nodeItems = nodes.state.status === 'ready' ? nodes.state.data.items : []
  const groupItems = groups.state.status === 'ready' ? groups.state.data.items : []
  const agentItems = agents.state.status === 'ready' ? agents.state.data.items : []
  const hasFilters = search !== '' || statusFilter !== '' || groupFilter !== ''

  const next = nodes.state.status === 'ready' ? nodes.state.data.page_info.next_cursor : undefined
  const changePage = (history: string[]): void => {
    setCursors(history)
    nodes.reload()
  }

  const clearFilters = (): void => {
    setSearchDraft('')
    setSearch('')
    setStatusFilter('')
    setGroupFilter('')
    changePage([])
  }

  const openCreate = (): void => {
    setCreateError(undefined)
    setDraftErrors({})
    setCreateOpen(true)
  }

  const closeCreate = (): void => {
    setCreateOpen(false)
    setCreateError(undefined)
  }

  const submitCreate = (): void => {
    const errors = validateNodeDraft(draft)
    setDraftErrors(errors)
    if (!isNodeDraftValid(errors)) return

    setCreating(true)
    setCreateError(undefined)
    void createNode(client, draftToCreate(draft), idempotencyKey)
      .then((created) => {
        setCreateOpen(false)
        setDraft(emptyNodeDraft())
        setDraftErrors({})
        setIdempotencyKey(newIdempotencyKey())
        changePage([])
        navigate(`/nodes/${encodeURIComponent(created.id)}`)
      })
      .catch((error: unknown) => {
        setCreateError(toApiError(error))
      })
      .finally(() => {
        setCreating(false)
      })
  }

  const columns: readonly DataTableColumn<Node>[] = [
    {
      key: 'name',
      header: t('nodes.columns.name'),
      sortValue: (node) => node.display_name,
      render: (node) => (
        <div>
          <Link to={`/nodes/${encodeURIComponent(node.id)}`}>{node.display_name}</Link>
          {node.hostname === undefined ? null : (
            <div className="text-muted text-small">{node.hostname}</div>
          )}
        </div>
      ),
    },
    {
      key: 'status',
      header: t('nodes.columns.status'),
      sortValue: (node) => node.status,
      render: (node) => {
        const connectivity = connectivityOf(node, now)
        return (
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
        )
      },
    },
    {
      key: 'group',
      header: t('nodes.columns.group'),
      sortValue: (node) => findGroup(groupItems, node.node_group_id)?.name ?? '',
      render: (node) => findGroup(groupItems, node.node_group_id)?.name ?? '—',
      priority: 'secondary',
    },
    {
      key: 'platform',
      header: t('nodes.columns.platform'),
      render: (node) => {
        const platform = node.platform
        if (platform?.os === undefined && platform?.architecture === undefined) return '—'
        return format.list(
          [platform?.os, platform?.architecture].filter(
            (value): value is string => value !== undefined,
          ),
        )
      },
      priority: 'secondary',
    },
    {
      key: 'agent',
      header: t('nodes.columns.agent'),
      render: (node) => {
        const agent = agentForNode(agentItems, node.id)
        if (agent === undefined)
          return <span className="text-muted">{t('nodes.agentUnknown')}</span>
        return (
          <div className="badge-stack">
            <code className="mono">{agent.agent_version}</code>
            <StatusBadge
              tone={AGENT_STATUS_TONES[agent.status]}
              label={t(AGENT_STATUS_KEYS[agent.status])}
            />
          </div>
        )
      },
      priority: 'secondary',
    },
    {
      key: 'tags',
      header: t('nodes.columns.tags'),
      render: (node) =>
        node.tags.length === 0 ? (
          '—'
        ) : (
          <span className="badge-list">
            {node.tags.map((tag) => (
              <span key={tag} className="badge">
                {tag}
              </span>
            ))}
          </span>
        ),
      priority: 'secondary',
    },
    {
      key: 'heartbeat',
      header: t('nodes.columns.heartbeat'),
      align: 'right',
      sortValue: (node) =>
        node.last_heartbeat_at === undefined ? 0 : Date.parse(node.last_heartbeat_at),
      render: (node) => <RelativeTime value={node.last_heartbeat_at} now={now} />,
      priority: 'secondary',
    },
  ]

  return (
    <Page
      title={t('nav.nodes')}
      description={t('nodes.description')}
      actions={
        <button type="button" className="button" onClick={openCreate}>
          {t('nodes.createAction')}
        </button>
      }
    >
      <section className="panel" aria-labelledby="nodes-filter-title">
        <h2 id="nodes-filter-title" className="panel__title">
          {t('nodes.filters.title')}
        </h2>
        <form
          className="toolbar"
          onSubmit={(event) => {
            event.preventDefault()
            setSearch(searchDraft.trim())
            changePage([])
          }}
        >
          <div className="toolbar__field toolbar__field--grow">
            <label className="field__label" htmlFor="nodes-search">
              {t('nodes.filters.search')}
            </label>
            <input
              id="nodes-search"
              className="field__control"
              type="search"
              value={searchDraft}
              maxLength={128}
              onChange={(event) => {
                setSearchDraft(event.target.value)
              }}
            />
          </div>
          <div className="toolbar__field">
            <label className="field__label" htmlFor="nodes-status">
              {t('nodes.filters.status')}
            </label>
            <select
              id="nodes-status"
              className="field__control"
              value={statusFilter}
              onChange={(event) => {
                const value = event.target.value
                setStatusFilter(value === '' ? '' : (value as NodeStatus))
                changePage([])
              }}
            >
              <option value="">{t('nodes.filters.allStatuses')}</option>
              {NODE_STATUSES.map((status) => (
                <option key={status} value={status}>
                  {t(NODE_STATUS_KEYS[status])}
                </option>
              ))}
            </select>
          </div>
          <div className="toolbar__field">
            <label className="field__label" htmlFor="nodes-group">
              {t('nodes.filters.group')}
            </label>
            <select
              id="nodes-group"
              className="field__control"
              value={groupFilter}
              onChange={(event) => {
                setGroupFilter(event.target.value)
                changePage([])
              }}
            >
              <option value="">{t('nodes.filters.allGroups')}</option>
              {groupItems.map((group) => (
                <option key={group.id} value={group.id}>
                  {group.name}
                </option>
              ))}
            </select>
          </div>
          <div className="toolbar__actions">
            <button type="submit" className="button">
              {t('nodes.filters.apply')}
            </button>
            {hasFilters ? (
              <button type="button" className="button button--secondary" onClick={clearFilters}>
                {t('nodes.filters.clear')}
              </button>
            ) : null}
          </div>
        </form>
      </section>

      <section className="panel" aria-labelledby="nodes-list-title">
        <div className="section-header">
          <h2 id="nodes-list-title" className="panel__title">
            {t('nodes.listTitle')}
          </h2>
          {nodes.state.status === 'ready' ? (
            <span className="text-muted">{t('nodes.count', { count: nodeItems.length })}</span>
          ) : null}
        </div>

        <CursorPagination cursors={cursors} next={next} onChange={changePage} />

        {nodes.state.status === 'loading' ? <LoadingState label={t('common.loading')} /> : null}
        {nodes.state.status === 'error' ? (
          <QueryError error={nodes.state.error} onRetry={nodes.reload} />
        ) : null}
        {nodes.state.status === 'ready' ? (
          <DataTable
            columns={columns}
            rows={nodeItems}
            rowKey={(node) => node.id}
            caption={t('nodes.listTitle')}
            empty={
              <EmptyState
                className="empty-state"
                message={hasFilters ? t('nodes.emptyFiltered') : t('nodes.empty')}
                actionLabel={hasFilters ? t('nodes.filters.clear') : t('nodes.createAction')}
                onAction={hasFilters ? clearFilters : openCreate}
              />
            }
          />
        ) : null}
      </section>

      {createOpen ? (
        <NodeCreateDialog
          values={draft}
          errors={draftErrors}
          groups={groupItems.filter((group) => group.status === 'active')}
          busy={creating}
          error={createError}
          onChange={(next) => {
            setDraft(next)
            setDraftErrors({})
          }}
          onSubmit={submitCreate}
          onClose={closeCreate}
        />
      ) : null}
    </Page>
  )
}
