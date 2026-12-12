/**
 * One localized rendering for a failed read.
 *
 * A transport error and a permission failure are different experiences. A signed-in user who
 * may not read a resource gets an explicit explanation (never an empty table, which would
 * suggest the resource does not exist); an unknown failure goes through the shared
 * `ErrorMessage` so the server's problem detail is never displayed.
 */

import { ErrorMessage, useTranslation } from '../i18n'
import type { ApiError } from '../api/client'

/** Props for {@link QueryError}. */
export interface QueryErrorProps {
  readonly error: ApiError
  readonly onRetry?: (() => void) | undefined
  readonly className?: string
}

/** Renders the failure state appropriate for the HTTP status. */
export function QueryError({ error, onRetry, className }: QueryErrorProps) {
  const t = useTranslation()

  if (error.status === 403) {
    return (
      <div className={className ?? 'notice notice--warning'} role="alert">
        <h2 className="notice__title">{t('state.permissionDeniedTitle')}</h2>
        <p>{t('errors.permission_denied')}</p>
      </div>
    )
  }

  if (error.status === 404) {
    return (
      <div className={className ?? 'notice'} role="status">
        <h2 className="notice__title">{t('state.notFoundTitle')}</h2>
        <p>{t('errors.not_found')}</p>
      </div>
    )
  }

  return (
    <div className={className ?? 'panel'}>
      <ErrorMessage code={error.code} requestId={error.requestId} onRetry={onRetry} />
    </div>
  )
}
