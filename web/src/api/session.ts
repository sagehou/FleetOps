/**
 * Session bootstrap for the console shell.
 *
 * The shell must decide between the Setup Wizard, the login route and the authenticated
 * console before it renders a page. That decision is a server fact, so it is loaded once
 * through this small gateway and injected into the app; tests provide a fake instead of
 * standing up an API.
 *
 * The gateway is also the explicit integration seam for Issue #8. Until #8 adds the setup
 * probe to the OpenAPI contract, `GET /api/v1/setup/status` is read through a local shape and
 * a 404 means "this build has no setup mode", which keeps the shell usable against today's
 * Control Plane. Everything else is typed by the generated Issue #3 contract.
 */

import { ApiError, type ApiClient, type RequestOptions } from './client'
import type { Profile } from './schema.gen.js'

/** Keeps a rethrown rejection an Error without exposing untrusted text to a caller. */
function asError(error: unknown): Error {
  return error instanceof Error ? error : new Error('session bootstrap failed')
}

/**
 * Provisional probe for the setup mode owned by Issue #8.
 *
 * This endpoint is not part of the v1 OpenAPI document yet. It is kept behind the gateway so
 * that adding it to the contract and regenerating `schema.gen.ts` changes one import here,
 * not the shell.
 */
export interface SetupStatus {
  readonly setup_required: boolean
}

/** The resolved boot state. `anonymous` is an initialized instance with no session. */
export type SessionState =
  | { readonly kind: 'setup_required' }
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'authenticated'; readonly profile: Profile }

/** Options for {@link SessionGateway.load}. */
export interface SessionLoadOptions {
  readonly signal?: AbortSignal
}

/** Loads the boot state without exposing transport details to the shell. */
export interface SessionGateway {
  load(options?: SessionLoadOptions): Promise<SessionState>
}

/**
 * Creates the HTTP-backed gateway.
 *
 * Order matters: setup mode is checked first because an uninitialized instance has no user
 * account to authenticate. An initialized instance answers `/profile`; `401` is the expected
 * signed-out response, not an error page.
 */
export function createHttpSessionGateway(client: ApiClient): SessionGateway {
  return {
    async load(options: SessionLoadOptions = {}) {
      const requestOptions: RequestOptions =
        options.signal === undefined ? {} : { signal: options.signal }

      let setupRequired = false
      try {
        const status = await client.get<SetupStatus | undefined>('/setup/status', requestOptions)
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

      if (setupRequired) return { kind: 'setup_required' }

      try {
        const profile = await client.get<Profile | undefined>('/profile', requestOptions)
        if (profile === undefined) throw new ApiError(0, null)
        return { kind: 'authenticated', profile }
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) return { kind: 'anonymous' }
        throw asError(error)
      }
    },
  }
}
