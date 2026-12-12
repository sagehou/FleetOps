/**
 * The console router.
 *
 * It owns the current location and exposes the history adapter through context. There is no
 * second source of truth: `AppRoutes` matches the same location that `Link` updates.
 */

import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'

import { RouterContext, type NavigateOptions, type RouterValue } from './context'
import type { AppHistory, AppLocation } from './history'

/** Props for {@link Router}. */
export interface RouterProps {
  readonly history: AppHistory
  readonly children: ReactNode
}

/** Provides navigation state to the tree below it. */
export function Router({ history, children }: RouterProps) {
  const [location, setLocation] = useState<AppLocation>(() => history.location())

  useEffect(() => {
    // The adapter notifies on both push/replace and popstate, so this one subscription keeps
    // the rendered location in sync with the URL.
    const unsubscribe = history.listen(() => {
      setLocation(history.location())
    })
    return unsubscribe
  }, [history])

  const navigate = useCallback(
    (to: string, options: NavigateOptions = {}) => {
      if (options.replace === true) {
        history.replace(to)
        return
      }
      history.push(to)
    },
    [history],
  )

  const value = useMemo<RouterValue>(() => ({ location, navigate }), [location, navigate])

  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>
}
