/**
 * Loads and exposes the console boot state.
 *
 * The provider owns one request per mount (and one per retry), aborts it on unmount, and
 * ignores a late response from an aborted request. Routes read the result from context; they
 * never fetch the session themselves.
 */

import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'

import type { SessionGateway, SessionState } from '../api/session'
import { SessionContext, type SessionContextValue } from './sessionContext'

type LoadState =
  | { readonly status: 'loading' }
  | { readonly status: 'error' }
  | { readonly status: 'ready'; readonly session: SessionState }

/** Props for {@link SessionProvider}. */
export interface SessionProviderProps {
  readonly gateway: SessionGateway
  readonly children: ReactNode
}

/** Loads the boot state and provides it to the tree. */
export function SessionProvider({ gateway, children }: SessionProviderProps) {
  const [state, setState] = useState<LoadState>({ status: 'loading' })
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    const controller = new AbortController()

    const load = async (): Promise<void> => {
      try {
        const session = await gateway.load({ signal: controller.signal })
        if (!controller.signal.aborted) setState({ status: 'ready', session })
      } catch {
        if (!controller.signal.aborted) setState({ status: 'error' })
      }
    }

    void load()

    return () => {
      controller.abort()
    }
  }, [attempt, gateway])

  const reload = useCallback(() => {
    setState({ status: 'loading' })
    setAttempt((current) => current + 1)
  }, [])

  const value = useMemo<SessionContextValue>(() => {
    if (state.status === 'loading') return { status: 'loading', reload }
    if (state.status === 'error') return { status: 'error', reload }
    return { status: 'ready', session: state.session, reload }
  }, [reload, state])

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>
}
