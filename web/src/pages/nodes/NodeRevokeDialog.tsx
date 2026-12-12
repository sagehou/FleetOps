/**
 * Agent identity revocation.
 *
 * Revocation is immediate and terminal: pending tasks are cancelled and running tasks stop at
 * a safe checkpoint. The confirmation therefore names the identity and the stable reason code
 * instead of hiding the effect behind a generic "remove" button.
 */

import { useState } from 'react'

import type { ApiError } from '../../api/client'
import { useApiClient } from '../../api/context'
import { newIdempotencyKey } from '../../api/idempotency'
import { revokeAgent } from '../../api/resources'
import { toApiError } from '../../api/useApiQuery'
import type { AgentIdentity, AgentRevocationRequest } from '../../api/schema.gen.js'
import { Dialog } from '../../components/Dialog'
import { ErrorMessage, useTranslation, type AppMessageKey } from '../../i18n'

/** Props for {@link NodeRevokeDialog}. */
export interface NodeRevokeDialogProps {
  readonly agent: AgentIdentity
  readonly onClose: () => void
  readonly onRevoked: () => void
}

const REASONS = [
  { code: 'operator_revoked', labelKey: 'nodes.revoke.reasons.operator' },
  { code: 'credential_compromised', labelKey: 'nodes.revoke.reasons.compromised' },
  { code: 'node_retired', labelKey: 'nodes.revoke.reasons.retired' },
] as const satisfies readonly { readonly code: string; readonly labelKey: AppMessageKey }[]

/** Renders the revocation confirmation. */
export function NodeRevokeDialog({ agent, onClose, onRevoked }: NodeRevokeDialogProps) {
  const t = useTranslation()
  const client = useApiClient()
  const [reason, setReason] = useState<string>(REASONS[0].code)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | undefined>(undefined)
  const [idempotencyKey] = useState(newIdempotencyKey)

  const submit = (): void => {
    setBusy(true)
    setError(undefined)

    const input: AgentRevocationRequest = { reason_code: reason }
    const trimmedNote = note.trim()
    if (trimmedNote !== '') input.reason_note = trimmedNote

    void revokeAgent(client, agent.id, input, idempotencyKey)
      .then(() => {
        onRevoked()
        onClose()
      })
      .catch((failure: unknown) => {
        setError(toApiError(failure))
      })
      .finally(() => {
        setBusy(false)
      })
  }

  return (
    <Dialog title={t('nodes.revoke.title')} onClose={onClose}>
      <form
        noValidate
        aria-busy={busy}
        onSubmit={(event) => {
          event.preventDefault()
          submit()
        }}
      >
        <p className="dialog__description">
          {t('nodes.revoke.description', { agent: agent.agent_version })}
        </p>
        <p className="notice notice--danger">{t('nodes.revoke.warning')}</p>
        {error === undefined ? null : (
          <ErrorMessage code={error.code} requestId={error.requestId} />
        )}

        <div className="field">
          <label className="field__label" htmlFor="revoke-reason">
            {t('nodes.revoke.reason')}
          </label>
          <select
            id="revoke-reason"
            className="field__control"
            value={reason}
            onChange={(event) => {
              setReason(event.target.value)
            }}
          >
            {REASONS.map((option) => (
              <option key={option.code} value={option.code}>
                {t(option.labelKey)}
              </option>
            ))}
          </select>
        </div>

        <div className="field">
          <label className="field__label" htmlFor="revoke-note">
            {t('nodes.revoke.note')}
          </label>
          <input
            id="revoke-note"
            className="field__control"
            type="text"
            maxLength={256}
            value={note}
            onChange={(event) => {
              setNote(event.target.value)
            }}
          />
        </div>

        <div className="dialog__actions">
          <button type="button" className="button button--secondary" onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" className="button button--danger" disabled={busy}>
            {busy ? t('common.revoking') : t('nodes.revoke.submit')}
          </button>
        </div>
      </form>
    </Dialog>
  )
}
