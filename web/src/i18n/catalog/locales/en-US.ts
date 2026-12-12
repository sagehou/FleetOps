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
  app: {
    name: 'FleetOps',
    documentTitle: '{page} · FleetOps',
    skipToContent: 'Skip to main content',
    primaryNavigation: 'Primary navigation',
  },
  common: {
    retry: 'Retry',
    dismiss: 'Dismiss',
    requestId: 'Request ID: {requestId}',
  },
  nav: {
    dashboard: 'Dashboard',
    nodes: 'Nodes',
    tasks: 'Tasks',
    collectionPolicies: 'Collection Policies',
    settings: 'Settings',
    account: 'Account',
  },
  pages: {
    placeholder: {
      body: 'This area will be available in a later console update.',
    },
    login: {
      title: 'Sign in',
    },
    setup: {
      title: 'Initial setup',
    },
    settings: {
      appearance: 'Appearance',
      account: 'Account',
      username: 'Username',
      memberSince: 'Member since',
      mfa: 'Multi-factor authentication',
      mfaEnrolled: 'Enrolled',
      mfaMissing: 'Not enrolled',
    },
    notFound: {
      title: 'Page not found',
      body: 'The page you requested does not exist.',
      back: 'Back to dashboard',
    },
  },
  shell: {
    loading: 'Loading…',
    loadFailed: 'The console could not start.',
    errorTitle: 'Something went wrong',
    errorBody: 'Reload this page or try again. If the problem continues, contact an administrator.',
  },
  theme: {
    label: 'Theme',
    system: 'Match system',
    light: 'Light',
    dark: 'Dark',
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
  auth: {
    common: {
      loading: 'Loading…',
      back: 'Back',
    },
    setup: {
      title: 'Initial setup',
      intro:
        'Create the first owner account. The one-time setup token is in the data volume at bootstrap/setup-token.',
      token: 'Setup token',
      tokenHint: 'Read it from the file on the host. It is never shown in the browser.',
      username: 'Username',
      displayName: 'Display name',
      email: 'Email (optional)',
      password: 'Password',
      passwordHint: 'At least 16 characters.',
      begin: 'Continue',
      totpTitle: 'Add a second factor',
      totpHint: 'Add this secret to an authenticator app, then confirm the six-digit code.',
      secret: 'Secret',
      uri: 'Setup link',
      code: 'Code',
      verify: 'Confirm',
      recoveryTitle: 'Save your recovery codes',
      recoveryHint: 'Each code works once and is shown only now. Store them somewhere safe.',
      finish: 'Go to sign in',
    },
    login: {
      title: 'Sign in',
      username: 'Username or email',
      password: 'Password',
      submit: 'Sign in',
      oidc: 'Continue with',
      providerError: 'External sign-in providers are unavailable. Local sign-in still works.',
    },
    mfa: {
      title: 'Second factor',
      verifyHint: 'Enter the six-digit code from your authenticator app, or use a recovery code.',
      enrollHint: 'Add this secret to an authenticator app, then confirm the six-digit code.',
      secret: 'Secret',
      uri: 'Setup link',
      code: 'Code',
      recoveryCode: 'Recovery code',
      verify: 'Verify',
      useRecovery: 'Use a recovery code',
      useTotp: 'Use an authenticator code',
      recoveryTitle: 'Recovery codes',
      recoveryHint: 'Each code works once and is shown only now.',
      continue: 'Continue',
    },
    home: {
      title: 'Account',
      signedInAs: 'Signed in as {username}',
      role: 'Role: {role}',
      logout: 'Sign out',
      sessions: 'Active sessions',
      current: 'This device',
      revoke: 'Revoke',
      noSessions: 'No other sessions.',
      changePassword: 'Change password',
      currentPassword: 'Current password',
      newPassword: 'New password',
      updatePassword: 'Update password',
      passwordChanged: 'Password changed. Other sessions were signed out.',
      recovery: 'Recovery codes',
      regenerate: 'Generate new recovery codes',
      links: 'Linked identities',
      noLinks: 'No external identity is linked.',
      unlink: 'Unlink',
      link: 'Link {provider}',
      linkPassword: 'Confirm your password',
    },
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
    mfa_required: 'A second factor is required to continue.',
    mfa_invalid: 'That code is not valid. Check it and try again.',
    session_expired: 'Your session expired. Sign in again.',
    step_up_required: 'Confirm your second factor again to continue.',
    setup_required: 'This instance is not initialized yet.',
    setup_closed: 'Setup is already complete. Sign in instead.',
    oidc_failed: 'External sign-in failed. Local sign-in is still available.',
    internal_error:
      'Something went wrong on our side. Try again, and contact an administrator if it continues.',
    unknown: 'An unknown error occurred.',
  },
} as const satisfies Messages
