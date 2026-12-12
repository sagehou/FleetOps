/**
 * The API client context.
 *
 * Feature pages never construct their own transport: one client is mounted by the console
 * root, so base URL, credentials, retry and error handling stay identical across pages and a
 * test can inject a fake without touching global `fetch`.
 */

import { createContext, useContext } from 'react'

import type { ApiClient } from './client'

/** The mounted client, or `null` outside an `ApiProvider`. */
export const ApiContext = createContext<ApiClient | null>(null)

/** Returns the mounted client; throws outside a provider so a missing mount is loud. */
export function useApiClient(): ApiClient {
  const client = useContext(ApiContext)
  if (client === null) {
    throw new Error('useApiClient must be used inside an ApiProvider')
  }
  return client
}
