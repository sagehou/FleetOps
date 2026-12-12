/**
 * The create-node dialog.
 *
 * The draft lives in the parent page, so closing the dialog does not throw away what the
 * operator typed. The idempotency key also lives in the parent: a failed submit keeps the same
 * key, and only a successful create starts a new draft with a new key.
 */

import { useId } from 'react'

import type { ApiError } from '../../api/client'
import type { NodeGroup } from '../../api/schema.gen.js'
import { Dialog } from '../../components/Dialog'
import { ErrorMessage, useTranslation } from '../../i18n'
import { NODE_DRAFT_ERROR_KEYS, type NodeDraft, type NodeDraftErrors } from './nodeDraft'

/** Props for {@link NodeCreateDialog}. */
export interface NodeCreateDialogProps {
  readonly values: NodeDraft
  readonly errors: NodeDraftErrors
  readonly groups: readonly NodeGroup[]
  readonly busy: boolean
  readonly error?: ApiError | undefined
  readonly onChange: (draft: NodeDraft) => void
  readonly onSubmit: () => void
  readonly onClose: () => void
}

/** Renders the node draft form. */
export function NodeCreateDialog({
  values,
  errors,
  groups,
  busy,
  error,
  onChange,
  onSubmit,
  onClose,
}: NodeCreateDialogProps) {
  const t = useTranslation()
  const formId = useId()

  const nameErrorId = `${formId}-name-error`
  const hostnameErrorId = `${formId}-hostname-error`
  const tagsErrorId = `${formId}-tags-error`

  return (
    <Dialog title={t('nodes.create.title')} onClose={onClose}>
      <form
        noValidate
        aria-busy={busy}
        onSubmit={(event) => {
          event.preventDefault()
          onSubmit()
        }}
      >
        <p className="dialog__description">{t('nodes.create.description')}</p>
        {error === undefined ? null : (
          <ErrorMessage code={error.code} requestId={error.requestId} />
        )}

        <div className="field">
          <label className="field__label" htmlFor={`${formId}-name`}>
            {t('nodes.create.displayName')}
          </label>
          <input
            id={`${formId}-name`}
            className="field__control"
            type="text"
            autoFocus
            maxLength={128}
            value={values.displayName}
            aria-invalid={errors.displayName !== undefined}
            aria-describedby={errors.displayName === undefined ? undefined : nameErrorId}
            onChange={(event) => {
              onChange({ ...values, displayName: event.target.value })
            }}
          />
          {errors.displayName === undefined ? null : (
            <p id={nameErrorId} className="field__error">
              {t(NODE_DRAFT_ERROR_KEYS[errors.displayName])}
            </p>
          )}
        </div>

        <div className="field">
          <label className="field__label" htmlFor={`${formId}-hostname`}>
            {t('nodes.create.hostname')}
          </label>
          <input
            id={`${formId}-hostname`}
            className="field__control"
            type="text"
            maxLength={253}
            value={values.hostname}
            aria-invalid={errors.hostname !== undefined}
            aria-describedby={errors.hostname === undefined ? undefined : hostnameErrorId}
            onChange={(event) => {
              onChange({ ...values, hostname: event.target.value })
            }}
          />
          {errors.hostname === undefined ? null : (
            <p id={hostnameErrorId} className="field__error">
              {t(NODE_DRAFT_ERROR_KEYS[errors.hostname])}
            </p>
          )}
        </div>

        <div className="field">
          <label className="field__label" htmlFor={`${formId}-group`}>
            {t('nodes.create.group')}
          </label>
          <select
            id={`${formId}-group`}
            className="field__control"
            value={values.groupId}
            onChange={(event) => {
              onChange({ ...values, groupId: event.target.value })
            }}
          >
            <option value="">{t('nodes.create.noGroup')}</option>
            {groups.map((group) => (
              <option key={group.id} value={group.id}>
                {group.name}
              </option>
            ))}
          </select>
        </div>

        <div className="field">
          <label className="field__label" htmlFor={`${formId}-tags`}>
            {t('nodes.create.tags')}
          </label>
          <input
            id={`${formId}-tags`}
            className="field__control"
            type="text"
            value={values.tags}
            aria-invalid={errors.tags !== undefined}
            aria-describedby={errors.tags === undefined ? `${formId}-tags-hint` : tagsErrorId}
            onChange={(event) => {
              onChange({ ...values, tags: event.target.value })
            }}
          />
          {errors.tags === undefined ? (
            <p id={`${formId}-tags-hint`} className="field__hint">
              {t('nodes.create.tagsHint')}
            </p>
          ) : (
            <p id={tagsErrorId} className="field__error">
              {t(NODE_DRAFT_ERROR_KEYS[errors.tags])}
            </p>
          )}
        </div>

        <div className="dialog__actions">
          <button type="button" className="button button--secondary" onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" className="button" disabled={busy}>
            {busy ? t('common.saving') : t('nodes.create.submit')}
          </button>
        </div>
      </form>
    </Dialog>
  )
}
