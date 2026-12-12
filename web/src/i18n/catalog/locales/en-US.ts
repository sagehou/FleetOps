/**
 * English (United States) catalog — the canonical key space.
 *
 * Every other locale is checked against the `Messages` interface at compile time and against this
 * file's key and placeholder set by `tools/i18n/validate.mjs`, so this file is also what the
 * translator falls back to when a runtime key is missing.
 *
 * This module must stay loadable by plain `node`: the catalog validator imports it directly,
 * without a build step, so only `import type` is allowed here.
 */

import type { Messages } from '../messages'
import type { LocaleMetadataEntry } from '../types'

export const metadata = {
  tag: 'en-US',
  nativeName: 'English (United States)',
  direction: 'ltr',
  pluralRule: 'one-other',
} as const satisfies LocaleMetadataEntry

export const messages = {
  common: {
    retry: 'Retry',
    dismiss: 'Dismiss',
    requestId: 'Request ID: {requestId}',
  },
  locale: {
    picker: {
      label: 'Language',
      auto: 'Automatic (follow browser)',
      available: {
        one: '{count, number} language available',
        other: '{count, number} languages available',
      },
      hint: 'Language changes text and date, number and time formatting. It never changes the time zone.',
    },
  },
  emptyState: {
    default: 'Nothing to show yet.',
  },
  errors: {
    validation_failed: 'Some fields are invalid. Check the highlighted values and try again.',
    unauthenticated: 'Sign in to continue.',
    permission_denied: 'You do not have permission to do that.',
    not_found: 'The requested item no longer exists.',
    conflict: 'The item changed since you loaded it. Reload and try again.',
    idempotency_conflict: 'This request was already submitted with different content.',
    idempotency_key_required: 'This request needs an idempotency key.',
    rate_limited: 'Too many requests. Wait a moment and try again.',
    payload_too_large: 'The request is too large to process.',
    unsupported_media_type: 'This file type is not supported.',
    version_unsupported: 'This client version is no longer supported. Update and try again.',
    state_transition_rejected: 'That action is not allowed in the current state.',
    approval_required: 'This action needs an approval before it can run.',
    approval_expired: 'The approval expired before the action ran.',
    plan_fingerprint_mismatch: 'The plan changed after it was approved.',
    plan_not_executable: 'The plan cannot run in its current state.',
    task_not_cancellable: 'The task can no longer be cancelled.',
    task_unknown_outcome: 'The task outcome is unknown. Check the task before retrying.',
    precondition_failed: 'A precondition for this action was not met.',
    dependency_unavailable: 'A required service is unavailable. Try again shortly.',
    internal_error:
      'Something went wrong on our side. Try again, and contact an administrator if it continues.',
    unknown: 'An unknown error occurred.',
  },
} as const satisfies Messages
