/**
 * Boot-state route decisions.
 *
 * The rules are pure so they can be tested without a DOM and so the UI guard has exactly one
 * interpretation. They are a presentation guard, not an authorization boundary: every API
 * call is still authorized by the Control Plane.
 */

import type { SessionState } from '../api/session'
import { normalizePathname } from '../router/path'

/**
 * Returns the path to replace the current one with, or `null` to render it.
 *
 * Setup mode wins over everything: an uninitialized instance has no account to sign in with,
 * so showing a login failure there would be misleading. An initialized instance with no
 * session goes to login, and an authenticated session is moved out of the auth routes.
 */
export function resolveRedirect(pathname: string, session: SessionState): string | null {
  const current = normalizePathname(pathname)

  if (session.kind === 'setup_required') {
    return current === '/setup' ? null : '/setup'
  }

  if (session.kind === 'anonymous') {
    return current === '/login' ? null : '/login'
  }

  if (current === '/login' || current === '/setup') return '/'
  return null
}
