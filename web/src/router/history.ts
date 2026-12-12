/**
 * The history adapter under the console router.
 *
 * Production uses the browser's History API; tests use an in-memory implementation. Both
 * expose the same tiny surface, so route components never read `window.location` directly
 * and a test can drive navigation without a real browser.
 */

import { normalizePathname } from './path'

/** The part of a URL the router uses. */
export interface AppLocation {
  readonly pathname: string
  readonly search: string
  readonly hash: string
}

/** Navigation surface shared by the browser and the test double. */
export interface AppHistory {
  /** The current location. */
  location(): AppLocation
  /** Adds an entry and notifies listeners. */
  push(to: string): void
  /** Replaces the current entry and notifies listeners. */
  replace(to: string): void
  /** Subscribes to history changes; returns the unsubscribe function. */
  listen(listener: () => void): () => void
}

/** Parses a router target against this deployment's origin. */
function parseTarget(to: string): AppLocation {
  const url = new URL(to, 'http://fleetops.invalid')
  return {
    pathname: normalizePathname(url.pathname),
    search: url.search,
    hash: url.hash,
  }
}

/**
 * Creates the browser-backed history.
 *
 * `pushState`/`replaceState` do not fire `popstate`, so those calls notify listeners
 * themselves; back/forward navigation arrives through the `popstate` event.
 */
export function createBrowserHistory(target: Window = window): AppHistory {
  const listeners = new Set<() => void>()

  const notify = (): void => {
    for (const listener of listeners) listener()
  }

  const handlePopState = (): void => {
    notify()
  }
  target.addEventListener('popstate', handlePopState)

  return {
    location: () => ({
      pathname: normalizePathname(target.location.pathname),
      search: target.location.search,
      hash: target.location.hash,
    }),
    push: (to) => {
      target.history.pushState(null, '', to)
      notify()
    },
    replace: (to) => {
      target.history.replaceState(null, '', to)
      notify()
    },
    listen: (listener) => {
      listeners.add(listener)
      return () => {
        listeners.delete(listener)
      }
    },
  }
}

/** Creates an in-memory history for tests and server rendering. */
export function createMemoryHistory(initial: string = '/'): AppHistory {
  let current = parseTarget(initial)
  const listeners = new Set<() => void>()

  const notify = (): void => {
    for (const listener of listeners) listener()
  }

  return {
    location: () => current,
    push: (to) => {
      current = parseTarget(to)
      notify()
    },
    replace: (to) => {
      current = parseTarget(to)
      notify()
    },
    listen: (listener) => {
      listeners.add(listener)
      return () => {
        listeners.delete(listener)
      }
    },
  }
}
