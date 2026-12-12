/**
 * The one async-read hook feature pages share.
 *
 * Every page has the same three states (loading, ready, failed), the same abort-on-unmount
 * rule and the same "retry replaces the request" rule. Keeping that in one hook means a page
 * cannot accidentally render a stale response after the route changed, and the transport error
 * is always normalized to `ApiError` so `ErrorMessage` can translate it.
 */

import { useCallback, useEffect, useState } from 'react'

import { ApiError } from './client'

/** A read in flight. */
export interface QueryLoading {
  readonly status: 'loading'
  readonly data: null
  readonly error: null
}

/** A read that failed; a caller abort never reaches this state. */
export interface QueryFailed {
  readonly status: 'error'
  readonly data: null
  readonly error: ApiError
}

/** A completed read. */
export interface QueryReady<T> {
  readonly status: 'ready'
  readonly data: T
  readonly error: null
}

/** The three states of one read. */
export type QueryState<T> = QueryLoading | QueryFailed | QueryReady<T>

/** The value returned by {@link useApiQuery}. */
export interface QueryResult<T> {
  readonly state: QueryState<T>
  readonly reload: () => void
}

/** Normalizes a thrown value so a page never has to inspect an arbitrary object. */
export function toApiError(error: unknown): ApiError {
  return error instanceof ApiError ? error : new ApiError(0, null)
}

const LOADING: QueryLoading = { status: 'loading', data: null, error: null }

/**
 * Runs one read whenever `load` changes.
 *
 * `load` must be stable: wrap it in `useCallback` with the values that change the query.
 * A response that arrives after the effect was cleaned up is ignored, so switching node or
 * filter can never overwrite the new page with the previous result.
 */
export function useApiQuery<T>(load: (signal: AbortSignal) => Promise<T>): QueryResult<T> {
  const [state, setState] = useState<QueryState<T>>(LOADING)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    const controller = new AbortController()

    const run = async (): Promise<void> => {
      try {
        const data = await load(controller.signal)
        if (!controller.signal.aborted) setState({ status: 'ready', data, error: null })
      } catch (error) {
        if (!controller.signal.aborted) {
          setState({ status: 'error', data: null, error: toApiError(error) })
        }
      }
    }

    void run()

    return () => {
      controller.abort()
    }
  }, [attempt, load])

  const reload = useCallback(() => {
    setState(LOADING)
    setAttempt((current) => current + 1)
  }, [])

  return { state, reload }
}
