/**
 * Path matching for the console router.
 *
 * The router is intentionally small: the console needs exact paths plus named segments
 * (`/nodes/:nodeId` for Issue #12), not nested layouts or data loaders. Keeping matching a
 * pure function makes route decisions testable without a DOM and lets the same table drive
 * navigation, page titles and future detail pages.
 */

/** Returns a pathname with a leading slash and no trailing slash (except the root). */
export function normalizePathname(pathname: string): string {
  const withLeadingSlash =
    pathname === '' ? '/' : pathname.startsWith('/') ? pathname : `/${pathname}`
  return withLeadingSlash.length > 1 && withLeadingSlash.endsWith('/')
    ? withLeadingSlash.slice(0, -1)
    : withLeadingSlash
}

/** Splits a normalized pathname into non-empty segments. */
function segments(pathname: string): string[] {
  return normalizePathname(pathname)
    .split('/')
    .filter((segment) => segment !== '')
}

/**
 * Matches one path against a route pattern.
 *
 * Returns the decoded `:name` parameters when the pattern matches, or `null` when it does
 * not. A malformed percent escape is treated as no match rather than throwing during render.
 */
export function matchPath(
  pattern: string,
  pathname: string,
): Readonly<Record<string, string>> | null {
  const patternSegments = segments(pattern)
  const pathSegments = segments(pathname)
  if (patternSegments.length !== pathSegments.length) return null

  const params: Record<string, string> = {}
  for (let index = 0; index < patternSegments.length; index += 1) {
    const patternSegment = patternSegments[index]
    const pathSegment = pathSegments[index]
    if (patternSegment === undefined || pathSegment === undefined) return null

    if (patternSegment.startsWith(':')) {
      const name = patternSegment.slice(1)
      if (name === '' || pathSegment === '') return null
      try {
        params[name] = decodeURIComponent(pathSegment)
      } catch {
        return null
      }
      continue
    }

    if (patternSegment !== pathSegment) return null
  }
  return params
}

/**
 * Reports whether a navigation entry is the active one.
 *
 * A section stays active on its own detail routes (`/nodes` for `/nodes/:id`) so the sidebar
 * does not flicker between a list page and a future detail page.
 */
export function isActivePath(pathname: string, target: string): boolean {
  const current = normalizePathname(pathname)
  const base = normalizePathname(target)
  if (base === '/') return current === '/'
  return current === base || current.startsWith(`${base}/`)
}
