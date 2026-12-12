/**
 * The Collection Policy tab on a node.
 *
 * It shows the server-resolved effective policy and the three tiers that produced it. The
 * narrowest defined tier wins as a complete revision, so the shared tier table marks one row
 * "in use" and explains every other row as overridden or not set; it never implies a
 * field-by-field merge.
 *
 * Global and group policies are edited on the Collection Policies page. A node override is
 * created or revised here, because that is where the operator sees the inherited result.
 */

import { useCallback, useState } from 'react'

import type { ApiError } from '../../api/client'
import { useApiClient } from '../../api/context'
import { newIdempotencyKey } from '../../api/idempotency'
import {
  createCollectionPolicy,
  listCollectionPolicies,
  readEffectivePolicy,
  reviseCollectionPolicy,
} from '../../api/resources'
import { toApiError, useApiQuery } from '../../api/useApiQuery'
import type {
  CollectionPolicy,
  EffectiveCollectionPolicy,
  Node,
  NodeGroup,
} from '../../api/schema.gen.js'
import { QueryError } from '../../components/QueryError'
import { EmptyState, useTranslation } from '../../i18n'
import { LoadingState } from '../../components/LoadingState'
import { useRouter } from '../../router/context'
import { PolicyEditorDialog } from '../policies/PolicyEditorDialog'
import { PolicySummary } from '../policies/PolicySummary'
import { PolicyTiers } from '../policies/PolicyTiers'
import { policyForNode } from '../policies/policyTiers'
import {
  defaultPolicyForm,
  policyFormFrom,
  toPolicyCreate,
  type PolicyFormValues,
} from '../policies/policyForm'

/** Props for {@link NodePolicyPanel}. */
export interface NodePolicyPanelProps {
  readonly node: Node
  readonly groups: readonly NodeGroup[]
}

interface EditorState {
  readonly policy: CollectionPolicy | null
  readonly initial: PolicyFormValues
  readonly idempotencyKey: string
}

/** Renders the effective policy, its tiers and the node override editor. */
export function NodePolicyPanel({ node, groups }: NodePolicyPanelProps) {
  const t = useTranslation()
  const client = useApiClient()
  const { navigate } = useRouter()

  const loadPolicies = useCallback(
    (signal: AbortSignal) => listCollectionPolicies(client, undefined, signal),
    [client],
  )
  const loadEffective = useCallback(
    (signal: AbortSignal) => readEffectivePolicy(client, node.id, signal),
    [client, node.id],
  )

  const policies = useApiQuery(loadPolicies)
  const effective = useApiQuery(loadEffective)

  const [editor, setEditor] = useState<EditorState | null>(null)
  const [editorBusy, setEditorBusy] = useState(false)
  const [editorError, setEditorError] = useState<ApiError | undefined>(undefined)
  const [saved, setSaved] = useState(false)

  const policyItems = policies.state.status === 'ready' ? policies.state.data.items : []
  const effectivePolicy: EffectiveCollectionPolicy | null =
    effective.state.status === 'ready' ? effective.state.data : null

  const nodePolicy = policyForNode(policyItems, node.id)

  const openEditor = (policy: CollectionPolicy | null): void => {
    const base = policy ?? effectivePolicy
    const name = policy?.name ?? t('policy.defaults.nodeName', { name: node.display_name })
    const initial = base === null ? defaultPolicyForm(name) : policyFormFrom(base, name)

    setEditor({ policy, initial, idempotencyKey: newIdempotencyKey() })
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
    const input = toPolicyCreate(values, 'node', node.id)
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

  if (policies.state.status === 'loading' || effective.state.status === 'loading') {
    return <LoadingState label={t('common.loading')} />
  }

  if (policies.state.status === 'error') {
    return <QueryError error={policies.state.error} onRetry={policies.reload} />
  }

  if (effective.state.status === 'error') {
    return <QueryError error={effective.state.error} onRetry={effective.reload} />
  }

  return (
    <div className="policy-panel">
      <div className="section-header">
        <h2 className="panel__title">{t('policy.effectiveTitle')}</h2>
        <div className="cluster">
          <button
            type="button"
            className="button"
            onClick={() => {
              openEditor(nodePolicy ?? null)
            }}
          >
            {nodePolicy === undefined ? t('policy.actions.override') : t('policy.actions.editNode')}
          </button>
          <button
            type="button"
            className="button button--secondary"
            onClick={() => {
              navigate('/collection-policies')
            }}
          >
            {t('policy.actions.manage')}
          </button>
        </div>
      </div>

      {saved ? (
        <p className="notice notice--success" role="status">
          {t('policy.saved')}
        </p>
      ) : null}

      {effectivePolicy === null ? (
        <EmptyState
          className="empty-state"
          message={t('policy.empty')}
          actionLabel={t('policy.actions.override')}
          onAction={() => {
            openEditor(nodePolicy ?? null)
          }}
        />
      ) : (
        <div className="panel panel--nested">
          <PolicySummary policy={effectivePolicy} />
        </div>
      )}

      <p className="text-muted">{t('policy.inheritanceHint')}</p>
      <PolicyTiers
        policies={policyItems}
        groups={groups}
        effective={effectivePolicy}
        nodeId={node.id}
        nodeGroupId={node.node_group_id}
      />

      {editor === null ? null : (
        <PolicyEditorDialog
          title={
            editor.policy === null ? t('policy.dialog.createNode') : t('policy.dialog.editNode')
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
    </div>
  )
}
