/**
 * Setup route.
 *
 * Reached only while the instance reports `setup_required`; the real token-gated wizard lives
 * in the shared authentication flow (Issue #8).
 */

import { AuthRoute } from '../auth/AuthRoute'

/** Renders the first-run setup wizard. */
export function SetupPage() {
  return <AuthRoute mode="setup" />
}
