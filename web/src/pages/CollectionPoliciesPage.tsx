/**
 * Collection policy administration.
 *
 * The page owns the fleet-wide default and a per-node override. For a selected node it shows
 * the server-resolved effective revision, the tier table that produced it, and the one action
 * the operator can take at that tier: create or revise the node policy. Group policy editing
 * is intentionally absent; the contract and the current resolver still display group tiers.
 */

import { useCallback, useState } from 'react'

import type { ApiError } from '../api/client'
import { useApiClient } from '../api/context'
import { newIdempotencyKey } from '../api/idempotency'
import {
  createCollectionPolicy,
  listCollectionPolicies,
  listNodeGroups,
  listNodes,
  readEffectivePolicy,
  reviseCollectionPolicy,
} from '../api/resources'
import { toApiError, useApiQuery } from '../api/useApiQuery'
import type { CollectionPolicy, EffectiveCollectionPolicy, Node } from '../api/schema.gen.js'
import { Page } from '../components/Page'
import { QueryError } from '../components/QueryError'
import { EmptyState, useTranslation } from '../i18n'
import { LoadingState } from '../components/LoadingState'
import { PolicyEditorDialog } from './policies/PolicyEditorDialog'
import { PolicySummary } from './policies/PolicySummary'
import { PolicyTiers } from './policies/PolicyTiers'
import { globalPolicyOf, policyForNode } from './policies/policyTiers'
import {
  defaultPolicyForm,
  policyFormFrom,
  toPolicyCreate,
  type PolicyFormValues,
} from './policies/policyForm'

type EditorMode = 'global' | 'node'

interface EditorState {
  readonly mode: EditorMode
  readonly policy: CollectionPolicy | null
  readonly initial: PolicyFormValues
  readonly idempotencyKey: string
}

/** Renders global and per-node collection policy administration. */
export function CollectionPoliciesPage() {
  const t = useTranslation()
  const client = useApiClient()

  const [selectedNodeId, setSelectedNodeId] = useState('')
  const [editor, setEditor] = useState<EditorState | null>(null)
  const [editorBusy, setEditorBusy] = useState(false)
  const [editorError, setEditorError] = useState<ApiError | undefined>(undefined)
  const [saved, setSaved] = useState(false)

  const loadPolicies = useCallback(
    (signal: AbortSignal) => listCollectionPolicies(client, undefined, signal),
    [client],
  )
  const loadGroups = useCallback((signal: AbortSignal) => listNodeGroups(client, signal), [client])
  const loadNodes = useCallback(
    (signal: AbortSignal) => listNodes(client, { limit: 200 }, signal),
    [client],
  )
  const loadEffective = useCallback(
    async (signal: AbortSignal): Promise<EffectiveCollectionPolicy | null> => {
      if (selectedNodeId === '') return null
      return readEffectivePolicy(client, selectedNodeId, signal)
    },
    [client, selectedNodeId],
  )

  const policies = useApiQuery(loadPolicies)
  const groups = useApiQuery(loadGroups)
  const nodes = useApiQuery(loadNodes)
  const effective = useApiQuery(loadEffective)

  const policyItems = policies.state.status === 'ready' ? policies.state.data.items : []
  const groupItems = groups.state.status === 'ready' ? groups.state.data.items : []
  const nodeItems: readonly Node[] = nodes.state.status === 'ready' ? nodes.state.data.items : []
  const selectedNode = nodeItems.find((node) => node.id === selectedNodeId)
  const globalPolicy = globalPolicyOf(policyItems)
  const nodePolicy =
    selectedNode === undefined ? undefined : policyForNode(policyItems, selectedNode.id)
  const effectivePolicy = effective.state.status === 'ready' ? effective.state.data : null

  const openGlobalEditor = (): void => {
    const name = globalPolicy?.name ?? t('policy.defaults.globalName')
    const initial =
      globalPolicy === undefined ? defaultPolicyForm(name) : policyFormFrom(globalPolicy, name)
    setEditor({
      mode: 'global',
      policy: globalPolicy ?? null,
      initial,
      idempotencyKey: newIdempotencyKey(),
    })
    setEditorError(undefined)
    setSaved(false)
  }

  const openNodeEditor = (): void => {
    if (selectedNode === undefined) return
    const base = nodePolicy ?? effectivePolicy
    const name =
      nodePolicy?.name ?? t('policy.defaults.nodeName', { name: selectedNode.display_name })
    const initial = base === null ? defaultPolicyForm(name) : policyFormFrom(base, name)
    setEditor({
      mode: 'node',
      policy: nodePolicy ?? null,
      initial,
      idempotencyKey: newIdempotencyKey(),
    })
    setEditorError(undefined)
    setSaved(false)
  }

  const closeEditor = (): void => {
    setEditor(null)
    setEditorError(undefined)
  }

  const submitEditor = (values: PolicyFormValues): void => {
    if (editor === null) return

    setEditorBusy(true)
    setEditorError(undefined)
    const scopeId =
      editor.mode === 'node' && selectedNode !== undefined ? selectedNode.id : undefined
    const input = toPolicyCreate(values, editor.mode === 'global' ? 'global' : 'node', scopeId)
    const request =
      editor.policy === null
        ? createCollectionPolicy(client, input, editor.idempotencyKey)
        : reviseCollectionPolicy(client, editor.policy.id, input)

    void request
      .then(() => {
        setEditor(null)
        setSaved(true)
        policies.reload()
        effective.reload()
      })
      .catch((error: unknown) => {
        setEditorError(toApiError(error))
      })
      .finally(() => {
        setEditorBusy(false)
      })
  }

  if (policies.state.status === 'loading') {
    return (
      <Page title={t('nav.collectionPolicies')}>
        <LoadingState label={t('common.loading')} />
      </Page>
    )
  }

  if (policies.state.status === 'error') {
    return (
      <Page title={t('nav.collectionPolicies')}>
        <QueryError error={policies.state.error} onRetry={policies.reload} />
      </Page>
    )
  }

  return (
    <Page
      title={t('nav.collectionPolicies')}
      description={t('policy.description')}
      actions={
        <button type="button" className="button button--secondary" onClick={policies.reload}>
          {t('common.refresh')}
        </button>
      }
    >
      {saved ? (
        <p className="notice notice--success" role="status">
          {t('policy.saved')}
        </p>
      ) : null}

      <section className="panel" aria-labelledby="global-policy-title">
        <div className="section-header">
          <div>
            <h2 id="global-policy-title" className="panel__title">
              {t('policy.global.title')}
            </h2>
            <p className="text-muted">{t('policy.global.description')}</p>
          </div>
          <button type="button" className="button" onClick={openGlobalEditor}>
            {globalPolicy === undefined
              ? t('policy.actions.createGlobal')
              : t('policy.actions.editGlobal')}
          </button>
        </div>
        {globalPolicy === undefined ? (
          <EmptyState
            className="empty-state"
            message={t('policy.global.empty')}
            actionLabel={t('policy.actions.createGlobal')}
            onAction={openGlobalEditor}
          />
        ) : (
          <PolicySummary policy={globalPolicy} />
        )}
      </section>

      <section className="panel" aria-labelledby="node-policy-title">
        <div className="section-header">
          <div>
            <h2 id="node-policy-title" className="panel__title">
              {t('policy.node.title')}
            </h2>
            <p className="text-muted">{t('policy.node.description')}</p>
          </div>
          {selectedNode === undefined ? null : (
            <button type="button" className="button" onClick={openNodeEditor}>
              {nodePolicy === undefined
                ? t('policy.actions.override')
                : t('policy.actions.editNode')}
            </button>
          )}
        </div>

        {nodes.state.status === 'loading' ? <LoadingState label={t('common.loading')} /> : null}
        {nodes.state.status === 'error' ? (
          <QueryError error={nodes.state.error} onRetry={nodes.reload} />
        ) : null}
        {nodes.state.status === 'ready' && nodeItems.length === 0 ? (
          <EmptyState className="empty-state" message={t('nodes.empty')} />
        ) : null}
        {nodes.state.status === 'ready' && nodeItems.length > 0 ? (
          <div className="toolbar">
            <div className="toolbar__field toolbar__field--grow">
              <label className="field__label" htmlFor="policy-node-select">
                {t('policy.node.selectLabel')}
              </label>
              <select
                id="policy-node-select"
                className="field__control"
                value={selectedNodeId}
                onChange={(event) => {
                  setSelectedNodeId(event.target.value)
                  setSaved(false)
                }}
              >
                <option value="">{t('policy.node.selectPlaceholder')}</option>
                {nodeItems.map((node) => (
                  <option key={node.id} value={node.id}>
                    {node.display_name}
                  </option>
                ))}
              </select>
            </div>
          </div>
        ) : null}

        {nodes.state.status === 'ready' && selectedNode === undefined ? (
          <p className="text-muted">{t('policy.node.selectHint')}</p>
        ) : null}

        {selectedNode === undefined ? null : effective.state.status === 'loading' ? (
          <LoadingState label={t('common.loading')} />
        ) : effective.state.status === 'error' ? (
          <QueryError error={effective.state.error} onRetry={effective.reload} />
        ) : (
          <>
            <h3 className="panel__subtitle">{t('policy.effectiveTitle')}</h3>
            {effectivePolicy === null ? (
              <EmptyState
                className="empty-state"
                message={t('policy.empty')}
                actionLabel={t('policy.actions.override')}
                onAction={openNodeEditor}
              />
            ) : (
              <div className="panel panel--nested">
                <PolicySummary policy={effectivePolicy} />
              </div>
            )}
            <p className="text-muted">{t('policy.inheritanceHint')}</p>
            <PolicyTiers
              policies={policyItems}
              groups={groupItems}
              effective={effectivePolicy}
              nodeId={selectedNode.id}
              nodeGroupId={selectedNode.node_group_id}
            />
          </>
        )}
      </section>

      {editor === null ? null : (
        <PolicyEditorDialog
          title={
            editor.mode === 'global'
              ? editor.policy === null
                ? t('policy.dialog.createGlobal')
                : t('policy.dialog.editGlobal')
              : editor.policy === null
                ? t('policy.dialog.createNode')
                : t('policy.dialog.editNode')
          }
          submitLabel={
            editor.policy === null ? t('policy.actions.create') : t('policy.actions.save')
          }
          initial={editor.initial}
          busy={editorBusy}
          error={editorError}
          onSubmit={submitEditor}
          onClose={closeEditor}
        />
      )}
    </Page>
  )
}
