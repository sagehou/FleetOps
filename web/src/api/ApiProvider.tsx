/**
 * Mounts the single API client used by every feature page.
 *
 * The console root owns the client for the same reason it owns the locale and theme: a page
 * that creates its own client would silently pick a different base URL, credential mode or
 * retry policy. Tests inject a fake here instead of replacing the global `fetch`.
 */

import type { ReactNode } from 'react'

import type { ApiClient } from './client'
import { ApiContext } from './context'

/** Props for {@link ApiProvider}. */
export interface ApiProviderProps {
  readonly client: ApiClient
  readonly children: ReactNode
}

/** Provides the transport to the route tree. */
export function ApiProvider({ client, children }: ApiProviderProps) {
  return <ApiContext.Provider value={client}>{children}</ApiContext.Provider>
}
