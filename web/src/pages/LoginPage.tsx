/**
 * Sign-in route.
 *
 * The shell owns the route and the redirect guards; the real form, OIDC entry points and MFA
 * state live in the shared authentication flow (Issue #8).
 */

import { AuthRoute } from '../auth/AuthRoute'

/** Renders the native and OIDC sign-in flow. */
export function LoginPage() {
  return <AuthRoute mode="login" />
}
