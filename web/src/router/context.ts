/**
 * Router context and hooks.
 *
 * Kept apart from the `Router` component so React Fast Refresh keeps working on the
 * component module, and so route components have one import for navigation.
 */

import { createContext, useContext } from 'react'

import type { AppLocation } from './history'

/** Options for programmatic navigation. */
export interface NavigateOptions {
  readonly replace?: boolean
}

/** What a route component may read and do. */
export interface RouterValue {
  readonly location: AppLocation
  readonly navigate: (to: string, options?: NavigateOptions) => void
}

/** The router value, or `null` outside a router. */
export const RouterContext = createContext<RouterValue | null>(null)

/** Returns the router value; throws outside a router so a missing provider is loud. */
export function useRouter(): RouterValue {
  const value = useContext(RouterContext)
  if (value === null) {
    throw new Error('useRouter must be used inside a Router')
  }
  return value
}
