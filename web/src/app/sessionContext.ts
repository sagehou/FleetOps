/**
 * Session bootstrap context and hook.
 *
 * The console reads its boot state once at the root. Keeping the context in its own module
 * lets the provider stay a component-only module and gives pages one hook (`useSession`).
 */

import { createContext, useContext } from 'react'

import type { SessionState } from '../api/session'

/** The loading state, plus the retry entry point. */
export type SessionContextValue =
  | { readonly status: 'loading'; readonly reload: () => void }
  | { readonly status: 'error'; readonly reload: () => void }
  | {
      readonly status: 'ready'
      readonly session: SessionState
      readonly reload: () => void
    }

/** The session value, or `null` outside a provider. */
export const SessionContext = createContext<SessionContextValue | null>(null)

/** Returns the session value; throws outside a provider so a missing provider is loud. */
export function useSession(): SessionContextValue {
  const value = useContext(SessionContext)
  if (value === null) {
    throw new Error('useSession must be used inside a SessionProvider')
  }
  return value
}
