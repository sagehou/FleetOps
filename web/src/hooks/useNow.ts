/**
 * The wall clock a relative timestamp is measured against.
 *
 * Reading the clock is intentionally impure, so it happens once in a lazy state initializer
 * and then on a bounded interval. Components stay pure: they read the latest value from this
 * hook, and a long-lived page keeps "2 minutes ago" fresh without re-fetching.
 */

import { useEffect, useState } from 'react'

/** Default refresh cadence for relative labels. */
const DEFAULT_INTERVAL_MS = 60_000

/**
 * Returns the current epoch milliseconds and refreshes it on an interval.
 *
 * The lazy initializer is the one deliberate clock read during render. The interval callback
 * runs outside render, so updating state there is the normal subscription pattern rather than
 * a cascading effect update.
 */
export function useNow(intervalMs: number = DEFAULT_INTERVAL_MS): number {
  // eslint-disable-next-line react-hooks/purity -- relative timestamps need a wall-clock seed
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    const timer = setInterval(() => {
      setNow(Date.now())
    }, intervalMs)
    return () => {
      clearInterval(timer)
    }
  }, [intervalMs])

  return now
}
