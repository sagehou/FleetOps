/**
 * Bootstrap-token issuance.
 *
 * The token is returned exactly once by the API, so the dialog never closes itself after a
 * successful issue: the operator must copy it first. The token is not stored in component
 * state outside this dialog and the request keeps its idempotency key across retries.
 *
 * Revoking an *unused* enrollment has no v1 operation. The dialog says so instead of pretending
 * a token was revoked; after enrollment the Agent identity can be revoked from the node page.
 */

import { useState } from 'react'

import type { ApiError } from '../../api/client'
import { useApiClient } from '../../api/context'
import { newIdempotencyKey } from '../../api/idempotency'
import { createEnrollment, revokeEnrollment } from '../../api/resources'
import { toApiError } from '../../api/useApiQuery'
import type { EnrollmentCreate, EnrollmentCreated } from '../../api/schema.gen.js'
import { Dialog } from '../../components/Dialog'
import { Timestamp } from '../../components/Timestamp'
import { ErrorMessage, useTranslation } from '../../i18n'

/** Props for {@link NodeBootstrapDialog}. */
export interface NodeBootstrapDialogProps {
  readonly nodeId: string
  readonly onClose: () => void
}

type CopyState = 'idle' | 'copied' | 'failed'

const EXPIRY_OPTIONS = [
  { seconds: 900, labelKey: 'nodes.bootstrap.expires15m' },
  { seconds: 3600, labelKey: 'nodes.bootstrap.expires1h' },
  { seconds: 86400, labelKey: 'nodes.bootstrap.expires24h' },
] as const

/** Renders the one-time enrollment dialog. */
export function NodeBootstrapDialog({ nodeId, onClose }: NodeBootstrapDialogProps) {
  const t = useTranslation()
  const client = useApiClient()
  const [expiry, setExpiry] = useState('900')
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | undefined>(undefined)
  const [issued, setIssued] = useState<EnrollmentCreated | null>(null)
  const [revoked, setRevoked] = useState(false)
  const [revoking, setRevoking] = useState(false)
  const [copyState, setCopyState] = useState<CopyState>('idle')
  const [idempotencyKey] = useState(newIdempotencyKey)

  const copyToken = (token: string): void => {
    const clipboard: Clipboard | undefined = navigator.clipboard
    if (clipboard === undefined) {
      setCopyState('failed')
      return
    }
    void clipboard
      .writeText(token)
      .then(() => {
        setCopyState('copied')
      })
      .catch(() => {
        setCopyState('failed')
      })
  }

  const revoke = (): void => {
    if (issued === null) return
    setRevoking(true)
    setError(undefined)
    void revokeEnrollment(client, issued.enrollment.id)
      .then(() => {
        setRevoked(true)
      })
      .catch((reason: unknown) => {
        setError(toApiError(reason))
      })
      .finally(() => {
        setRevoking(false)
      })
  }

  const submit = (): void => {
    setBusy(true)
    setError(undefined)

    const input: EnrollmentCreate = {
      node_id: nodeId,
      expires_in_seconds: Number(expiry),
    }
    const trimmedNote = note.trim()
    if (trimmedNote !== '') input.note = trimmedNote

    void createEnrollment(client, input, idempotencyKey)
      .then((created) => {
        setIssued(created)
      })
      .catch((reason: unknown) => {
        setError(toApiError(reason))
      })
      .finally(() => {
        setBusy(false)
      })
  }

  if (issued !== null) {
    return (
      <Dialog title={t('nodes.bootstrap.tokenTitle')} onClose={onClose}>
        {revoked ? (
          <p className="notice notice--success" role="status" data-testid="bootstrap-revoked">
            {t('nodes.bootstrap.revokeDone')}
          </p>
        ) : (
          <>
            <p className="dialog__description">{t('nodes.bootstrap.tokenDescription')}</p>
            <div className="token">
              <code className="token__value" data-testid="bootstrap-token">
                {issued.bootstrap_token}
              </code>
            </div>
            <div className="cluster">
              <button
                type="button"
                className="button"
                onClick={() => {
                  copyToken(issued.bootstrap_token)
                }}
              >
                {t('common.copy')}
              </button>
              {copyState === 'copied' ? (
                <span role="status" className="text-muted">
                  {t('common.copied')}
                </span>
              ) : null}
              {copyState === 'failed' ? (
                <span role="status" className="text-danger">
                  {t('common.copyFailed')}
                </span>
              ) : null}
            </div>
            <p className="notice notice--warning">{t('nodes.bootstrap.tokenWarning')}</p>
            <p className="text-muted">
              {t('nodes.bootstrap.expiresAt')} <Timestamp value={issued.enrollment.expires_at} />
            </p>
            <p className="text-muted">{t('nodes.bootstrap.revokeHint')}</p>
          </>
        )}
        {error === undefined ? null : (
          <ErrorMessage code={error.code} requestId={error.requestId} />
        )}
        <div className="dialog__actions">
          {revoked ? null : (
            <button
              type="button"
              className="button button--secondary"
              disabled={revoking}
              onClick={revoke}
            >
              {revoking ? t('common.saving') : t('nodes.bootstrap.revoke')}
            </button>
          )}
          <button type="button" className="button" onClick={onClose}>
            {t('common.close')}
          </button>
        </div>
      </Dialog>
    )
  }

  return (
    <Dialog title={t('nodes.bootstrap.title')} onClose={onClose}>
      <form
        noValidate
        aria-busy={busy}
        onSubmit={(event) => {
          event.preventDefault()
          submit()
        }}
      >
        <p className="dialog__description">{t('nodes.bootstrap.description')}</p>
        {error === undefined ? null : (
          <ErrorMessage code={error.code} requestId={error.requestId} />
        )}

        <div className="field">
          <label className="field__label" htmlFor="bootstrap-expiry">
            {t('nodes.bootstrap.expiry')}
          </label>
          <select
            id="bootstrap-expiry"
            className="field__control"
            value={expiry}
            onChange={(event) => {
              setExpiry(event.target.value)
            }}
          >
            {EXPIRY_OPTIONS.map((option) => (
              <option key={option.seconds} value={option.seconds}>
                {t(option.labelKey)}
              </option>
            ))}
          </select>
        </div>

        <div className="field">
          <label className="field__label" htmlFor="bootstrap-note">
            {t('nodes.bootstrap.note')}
          </label>
          <input
            id="bootstrap-note"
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
          <button type="submit" className="button" disabled={busy}>
            {busy ? t('common.issuing') : t('nodes.bootstrap.submit')}
          </button>
        </div>
      </form>
    </Dialog>
  )
}
