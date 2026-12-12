/**
 * The one in-memory CSRF token for this browser tab.
 *
 * The session bootstrap and MFA responses are the only places the token arrives. Both the
 * authentication client and the feature API client read it from here, so a page mutation
 * cannot silently omit the header because it was created before the session.
 *
 * It is deliberately not persisted: a reload performs the session bootstrap again, and a
 * stale token in storage would outlive the session that issued it.
 */
let token = ''

/** Stores the token from an authenticated session response. */
export function setCsrfToken(value: string): void {
  token = value
}

/** Returns the current token, or an empty string before authentication. */
export function getCsrfToken(): string {
  return token
}

/** Clears the token when the session ends or expires. */
export function clearCsrfToken(): void {
  token = ''
}
