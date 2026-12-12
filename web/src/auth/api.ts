/**
 * Typed client for the authentication surface.
 *
 * It speaks the generated contract types, sends the session cookie with `same-origin`
 * credentials and echoes the per-session CSRF token on mutations. The token is held in the
 * shared `api/csrf` module so the page client cannot drift from the authentication client;
 * the session itself remains only in the server-issued cookie.
 */

import { clearCsrfToken, getCsrfToken, setCsrfToken } from '../api/csrf'
import type {
  AuthSession,
  LinkedIdentityList,
  LoginRequest,
  LoginResult,
  MfaEnrollCompleteRequest,
  MfaEnrollCompleteResult,
  MfaVerifyRequest,
  OidcAuthorizeRequest,
  OidcAuthorizeResult,
  OidcProviderSummaryList,
  PasswordChangeRequest,
  RecoveryCodesResult,
  SessionList,
  SetupBeginRequest,
  SetupBeginResult,
  SetupCompleteRequest,
  SetupCompleteResult,
  SetupStatus,
} from '../api/schema.gen.js'

/** A stable authentication failure returned by the API. */
export class AuthApiError extends Error {
  readonly code: string
  readonly status: number

  constructor(code: string, status: number, detail?: string) {
    super(detail ?? code)
    this.name = 'AuthApiError'
    this.code = code
    this.status = status
  }
}

/** The code a page should render; unknown failures map to the shared internal error. */
export function errorCode(error: unknown): string {
  return error instanceof AuthApiError ? error.code : 'internal_error'
}

interface RequestOptions {
  readonly method?: string
  readonly json?: unknown
  /** Attach the CSRF token: required for every cookie-authenticated mutation. */
  readonly mutation?: boolean
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  let body: string | undefined
  if (options.json !== undefined) {
    headers['Content-Type'] = 'application/json'
    body = JSON.stringify(options.json)
  }
  const csrfToken = getCsrfToken()
  if (options.mutation === true && csrfToken !== '') {
    headers['X-CSRF-Token'] = csrfToken
  }
  const response = await fetch(path, {
    method: options.method ?? 'GET',
    credentials: 'same-origin',
    headers,
    ...(body === undefined ? {} : { body }),
  })
  if (response.status === 204) {
    return undefined as T
  }
  const text = await response.text()
  let payload: unknown
  if (text !== '') {
    try {
      payload = JSON.parse(text)
    } catch {
      payload = undefined
    }
  }
  if (!response.ok) {
    const problem = (payload ?? {}) as { code?: unknown; detail?: unknown }
    const code = typeof problem.code === 'string' ? problem.code : 'internal_error'
    const detail = typeof problem.detail === 'string' ? problem.detail : undefined
    throw new AuthApiError(code, response.status, detail)
  }
  return payload as T
}

export const authApi = {
  setupStatus: () => request<SetupStatus>('/api/v1/auth/setup/status'),
  beginSetup: (body: SetupBeginRequest) =>
    request<SetupBeginResult>('/api/v1/auth/setup/begin', { method: 'POST', json: body }),
  completeSetup: (body: SetupCompleteRequest) =>
    request<SetupCompleteResult>('/api/v1/auth/setup/complete', { method: 'POST', json: body }),
  login: (body: LoginRequest) =>
    request<LoginResult>('/api/v1/auth/login', { method: 'POST', json: body }),
  verifyMfa: async (body: MfaVerifyRequest): Promise<AuthSession> => {
    const session = await request<AuthSession>('/api/v1/auth/mfa/verify', {
      method: 'POST',
      json: body,
    })
    setCsrfToken(session.csrf_token)
    return session
  },
  completeEnrollment: async (body: MfaEnrollCompleteRequest): Promise<MfaEnrollCompleteResult> => {
    const result = await request<MfaEnrollCompleteResult>('/api/v1/auth/mfa/enroll/complete', {
      method: 'POST',
      json: body,
    })
    setCsrfToken(result.session.csrf_token)
    return result
  },
  session: async (): Promise<AuthSession> => {
    const session = await request<AuthSession>('/api/v1/auth/session')
    setCsrfToken(session.csrf_token)
    return session
  },
  logout: () => request<void>('/api/v1/auth/logout', { method: 'POST', mutation: true }),
  changePassword: async (body: PasswordChangeRequest): Promise<AuthSession> => {
    const session = await request<AuthSession>('/api/v1/auth/credential', {
      method: 'POST',
      json: body,
      mutation: true,
    })
    setCsrfToken(session.csrf_token)
    return session
  },
  listSessions: () => request<SessionList>('/api/v1/auth/sessions'),
  revokeSession: (sessionId: string) =>
    request<void>(`/api/v1/auth/sessions/${encodeURIComponent(sessionId)}`, {
      method: 'DELETE',
      mutation: true,
    }),
  listProviders: () => request<OidcProviderSummaryList>('/api/v1/auth/oidc/providers'),
  beginOidc: (providerId: string, body: OidcAuthorizeRequest = {}) =>
    request<OidcAuthorizeResult>(
      `/api/v1/auth/oidc/providers/${encodeURIComponent(providerId)}/authorize`,
      { method: 'POST', json: body, mutation: true },
    ),
  listLinks: () => request<LinkedIdentityList>('/api/v1/auth/oidc/links'),
  unlink: (identityId: string) =>
    request<void>(`/api/v1/auth/oidc/links/${encodeURIComponent(identityId)}`, {
      method: 'DELETE',
      mutation: true,
    }),
  regenerateRecoveryCodes: () =>
    request<RecoveryCodesResult>('/api/v1/auth/recovery-codes', { method: 'POST', mutation: true }),
}

/** Clears the in-memory CSRF token when the shell returns to the login screen. */
export function clearSessionState(): void {
  clearCsrfToken()
}
