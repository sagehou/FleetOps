/**
 * Session bootstrap for the console shell.
 *
 * The shell must decide between the Setup Wizard, the login route and the authenticated
 * console before it renders a page. That decision is a server fact, so it is loaded once
 * through this small gateway and injected into the app; tests provide a fake instead of
 * standing up an API.
 *
 * The gateway is the explicit integration seam for Issue #8: it reads the setup probe and
 * the authenticated session from the auth surface added to the contract, then maps the
 * session's user to the shell's read-only profile view. The map is deliberately small; the
 * profile/preferences API remains owned by its own issue.
 */

import { ApiError, type ApiClient, type RequestOptions } from './client'
import { clearCsrfToken, setCsrfToken } from './csrf'
import { loadProfileLocale } from './profileLocale'
import type { AuthSession, Profile } from './schema.gen.js'

/** Keeps a rethrown rejection an Error without exposing untrusted text to a caller. */
function asError(error: unknown): Error {
  return error instanceof Error ? error : new Error('session bootstrap failed')
}

/** Setup probe added by Issue #8. */
export interface SetupStatus {
  readonly setup_required: boolean
}

/** The resolved boot state. `anonymous` is an initialized instance with no session. */
export type SessionState =
  | { readonly kind: 'setup_required' }
  | { readonly kind: 'anonymous' }
  | {
      readonly kind: 'authenticated'
      readonly profile: Profile
      readonly saveLocale?: (locale: string) => Promise<void>
    }

/** Options for {@link SessionGateway.load}. */
export interface SessionLoadOptions {
  readonly signal?: AbortSignal
}

/** Loads the boot state without exposing transport details to the shell. */
export interface SessionGateway {
  load(options?: SessionLoadOptions): Promise<SessionState>
}

/** Maps the authentication session's user onto the shell's read-only profile view. */
function toProfile(session: AuthSession): Profile {
  const user = session.user
  return {
    user_id: user.id,
    username: user.username,
    ...(user.display_name === undefined ? {} : { display_name: user.display_name }),
    ...(user.email === undefined ? {} : { email: user.email }),
    roles: [user.role],
    locale_settings: { preferred_locale: 'auto', timezone: 'auto' },
    mfa_enrolled: user.mfa_enrolled,
    created_at: user.created_at,
    updated_at: user.updated_at,
  }
}

/**
 * Creates the HTTP-backed gateway.
 *
 * Order matters: setup mode is checked first because an uninitialized instance has no user
 * account to authenticate. An initialized instance answers the session endpoint; `401` is the
 * expected signed-out response, not an error page.
 */
export function createHttpSessionGateway(client: ApiClient): SessionGateway {
  return {
    async load(options: SessionLoadOptions = {}) {
      const requestOptions: RequestOptions =
        options.signal === undefined ? {} : { signal: options.signal }

      let setupRequired = false
      try {
        const status = await client.get<SetupStatus | undefined>(
          '/auth/setup/status',
          requestOptions,
        )
        setupRequired = status?.setup_required === true
      } catch (error) {
        // A Control Plane from before Issue #8 has no setup probe. Treat the instance as
        // initialized; the login route is still the safe destination for a 401 below.
        if (
          error instanceof ApiError &&
          (error.status === 404 || error.status === 405 || error.status === 501)
        ) {
          setupRequired = false
        } else {
          throw asError(error)
        }
      }

      if (setupRequired) {
        clearCsrfToken()
        return { kind: 'setup_required' }
      }

      try {
        const session = await client.get<AuthSession | undefined>('/auth/session', requestOptions)
        if (session === undefined) throw new ApiError(0, null)
        options.signal?.throwIfAborted()
        const account = await loadProfileLocale(client, session, requestOptions)
        options.signal?.throwIfAborted()
        setCsrfToken(session.csrf_token)
        const profile = toProfile(session)
        if (account === null) return { kind: 'authenticated', profile }
        return {
          kind: 'authenticated',
          profile: { ...profile, locale_settings: account.preferences },
          saveLocale: account.saveLocale,
        }
      } catch (error) {
        options.signal?.throwIfAborted()
        if (error instanceof ApiError && error.status === 401) {
          clearCsrfToken()
          return { kind: 'anonymous' }
        }
        throw asError(error)
      }
    },
  }
}
