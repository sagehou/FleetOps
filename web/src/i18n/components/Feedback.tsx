/**
 * Generic error and empty-state components.
 *
 * These are the two surfaces every feature page needs and the two that most often end up with
 * page-local copy. Both read the catalog, so an error code from the backend renders in the
 * user's language without the server sending a sentence, and an empty state has exactly one
 * sentence and, at most, one action.
 */

import type { ErrorCode } from '../../api/schema.gen.js'
import { useLocale } from '../hooks'

/**
 * Maps a stable API error code onto its catalog key.
 *
 * This is a literal map, not `t('errors.' + code)`: string concatenation would produce a key
 * the type checker and the unused-key analysis cannot see, which is exactly how a translated
 * error ends up missing in production. `satisfies Record<ErrorCode, string>` makes a new
 * contract error code a compile error here.
 */
const ERROR_KEYS = {
  validation_failed: 'errors.validation_failed',
  unauthenticated: 'errors.unauthenticated',
  permission_denied: 'errors.permission_denied',
  not_found: 'errors.not_found',
  conflict: 'errors.conflict',
  idempotency_conflict: 'errors.idempotency_conflict',
  idempotency_key_required: 'errors.idempotency_key_required',
  rate_limited: 'errors.rate_limited',
  payload_too_large: 'errors.payload_too_large',
  unsupported_media_type: 'errors.unsupported_media_type',
  version_unsupported: 'errors.version_unsupported',
  state_transition_rejected: 'errors.state_transition_rejected',
  approval_required: 'errors.approval_required',
  approval_expired: 'errors.approval_expired',
  mfa_required: 'errors.mfa_required',
  mfa_invalid: 'errors.mfa_invalid',
  session_expired: 'errors.session_expired',
  step_up_required: 'errors.step_up_required',
  setup_required: 'errors.setup_required',
  setup_closed: 'errors.setup_closed',
  oidc_failed: 'errors.oidc_failed',
  invalid_client: 'errors.invalid_client',
  invalid_grant: 'errors.invalid_grant',
  unsupported_grant_type: 'errors.unsupported_grant_type',
  plan_fingerprint_mismatch: 'errors.plan_fingerprint_mismatch',
  plan_not_executable: 'errors.plan_not_executable',
  task_not_cancellable: 'errors.task_not_cancellable',
  task_unknown_outcome: 'errors.task_unknown_outcome',
  precondition_failed: 'errors.precondition_failed',
  dependency_unavailable: 'errors.dependency_unavailable',
  internal_error: 'errors.internal_error',
  unknown: 'errors.unknown',
} as const satisfies Record<ErrorCode | 'unknown', string>

/** Props for {@link ErrorMessage}. */
export interface ErrorMessageProps {
  /** Stable API error code. A code this client does not know renders `errors.unknown`. */
  readonly code: string
  /** Support reference shown below the message, e.g. from the problem document. */
  readonly requestId?: string | undefined
  /** Called when the user asks to retry; the retry button renders only when provided. */
  readonly onRetry?: (() => void) | undefined
  /** Called when the user dismisses the message; the button renders only when provided. */
  readonly onDismiss?: (() => void) | undefined
  readonly className?: string
}

function errorKey(code: string): keyof typeof ERROR_KEYS {
  return Object.hasOwn(ERROR_KEYS, code) ? (code as keyof typeof ERROR_KEYS) : 'unknown'
}

/**
 * Renders one localized error message.
 *
 * The code itself is never translated and is not shown by default: it is a machine identifier.
 * A page that needs it for support can render it separately.
 */
export function ErrorMessage({
  code,
  requestId,
  onRetry,
  onDismiss,
  className,
}: ErrorMessageProps) {
  const { t } = useLocale()

  return (
    <div className={className} role="alert">
      <p>{t(ERROR_KEYS[errorKey(code)])}</p>
      {requestId === undefined ? null : <p>{t('common.requestId', { requestId })}</p>}
      {onRetry === undefined ? null : (
        <button type="button" onClick={onRetry}>
          {t('common.retry')}
        </button>
      )}
      {onDismiss === undefined ? null : (
        <button type="button" onClick={onDismiss}>
          {t('common.dismiss')}
        </button>
      )}
    </div>
  )
}

/** Props for {@link EmptyState}. */
export interface EmptyStateProps {
  /** Optional override, already translated; defaults to the catalog's one-sentence default. */
  readonly message?: string
  /** Label of the single action the empty state offers, when it has one. */
  readonly actionLabel?: string
  /** Handler for that action. */
  readonly onAction?: () => void
  readonly className?: string
}

/**
 * Renders an empty state: one sentence, then at most one action.
 */
export function EmptyState({ message, actionLabel, onAction, className }: EmptyStateProps) {
  const { t } = useLocale()
  const text = message ?? t('emptyState.default')

  return (
    <div className={className} data-testid="empty-state">
      <p>{text}</p>
      {actionLabel === undefined || onAction === undefined ? null : (
        <button type="button" onClick={onAction}>
          {actionLabel}
        </button>
      )}
    </div>
  )
}
