/**
 * The single HTTP client for the Web Console.
 *
 * Request and response payloads are typed with the Issue #3 generated contract
 * (`schema.gen.ts`); this module only owns transport concerns: base URL, JSON encoding,
 * credentials, cancellation, idempotency headers and the stable `Problem` error model.
 *
 * It deliberately does not render or translate anything. A caller maps `ApiError.code` to a
 * catalog key (see the shared `ErrorMessage` component), so the server never has to send a
 * sentence and the UI never displays an untrusted `detail` string.
 */

import { getCsrfToken } from './csrf'
import type { Problem } from './schema.gen.js'

/** Stable error code for rendering; `unknown` covers transport and malformed responses. */
export type ApiErrorCode = Problem['code'] | 'unknown'

/** One API failure, carrying the RFC 9457 problem document when the server sent one. */
export class ApiError extends Error {
  readonly status: number
  readonly problem: Problem | null

  constructor(status: number, problem: Problem | null) {
    super(problem?.title ?? `API request failed with status ${String(status)}`)
    this.name = 'ApiError'
    this.status = status
    this.problem = problem
  }

  /** The stable code a UI maps to a translation key. */
  get code(): ApiErrorCode {
    return this.problem?.code ?? 'unknown'
  }

  /** The server correlation id, when the problem document carried one. */
  get requestId(): string | undefined {
    return this.problem?.request_id
  }
}

/** Returns whether a value is a Problem document safe to expose as a stable code. */
export function isProblem(value: unknown): value is Problem {
  if (typeof value !== 'object' || value === null) return false
  const candidate = value as Partial<Record<keyof Problem, unknown>>
  return (
    typeof candidate.type === 'string' &&
    typeof candidate.title === 'string' &&
    typeof candidate.status === 'number' &&
    typeof candidate.code === 'string' &&
    typeof candidate.request_id === 'string'
  )
}

/** Per-request transport options. */
export interface RequestOptions {
  /** Cancels the request; an aborted request rejects with the original abort error. */
  readonly signal?: AbortSignal
  /** Extra request headers. Defaults are only applied when a header is absent. */
  readonly headers?: Readonly<Record<string, string>>
  /** Idempotency-Key for a retry-safe mutation. */
  readonly idempotencyKey?: string
}

/** The transport surface every feature page shares. */
export interface ApiClient {
  get<T>(path: string, options?: RequestOptions): Promise<T>
  post<T>(path: string, body: unknown, options?: RequestOptions): Promise<T>
  /** Full replacement used by immutable-revision endpoints such as policy revision. */
  put<T>(path: string, body: unknown, options?: RequestOptions): Promise<T>
  patch<T>(path: string, body: unknown, options?: RequestOptions): Promise<T>
  delete<T>(path: string, options?: RequestOptions): Promise<T>
}

/** A fetch-compatible function, injectable for tests. The client always passes a string URL. */
export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>

/** Options for {@link createApiClient}. */
export interface ApiClientOptions {
  /** API root; defaults to the same-origin reverse-proxy path. */
  readonly baseUrl?: string
  /** Fetch implementation; defaults to the global one. */
  readonly fetchImpl?: FetchLike
}

/** Reads a JSON body without trusting its shape. */
async function readPayload(response: Response): Promise<unknown> {
  if (response.status === 204 || response.status === 205) return undefined
  const text = await response.text()
  if (text.trim() === '') return undefined
  try {
    const parsed: unknown = JSON.parse(text)
    return parsed
  } catch {
    return undefined
  }
}

/** Keeps a thrown value an Error so callers and lint never receive an arbitrary object. */
function asError(error: unknown): Error {
  return error instanceof Error ? error : new Error('request failed')
}

/** Reports whether an error came from an AbortController rather than the network. */
function isAbortError(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) return false
  return 'name' in error && error.name === 'AbortError'
}

/** Joins the API root and a route path exactly once. */
function joinUrl(baseUrl: string, path: string): string {
  const base = baseUrl.endsWith('/') ? baseUrl.slice(0, -1) : baseUrl
  const suffix = path.startsWith('/') ? path : `/${path}`
  return `${base}${suffix}`
}

/** Reports whether a header is present, ignoring case. */
function hasHeader(headers: Readonly<Record<string, string>>, name: string): boolean {
  const wanted = name.toLowerCase()
  return Object.keys(headers).some((key) => key.toLowerCase() === wanted)
}

/**
 * Creates a client bound to one API root.
 *
 * The default `credentials: 'same-origin'` is what lets the server-issued session cookie
 * authenticate requests; the token itself is never visible to JavaScript.
 */
export function createApiClient(options: ApiClientOptions = {}): ApiClient {
  const baseUrl = options.baseUrl ?? '/api/v1'
  const fetchImpl: FetchLike = options.fetchImpl ?? ((input, init) => fetch(input, init))

  async function request<T>(
    path: string,
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
    body: unknown,
    requestOptions: RequestOptions = {},
  ): Promise<T> {
    const headers: Record<string, string> = { ...requestOptions.headers }
    if (!hasHeader(headers, 'Accept')) headers.Accept = 'application/json'
    if (body !== undefined && !hasHeader(headers, 'Content-Type')) {
      headers['Content-Type'] = 'application/json'
    }
    if (requestOptions.idempotencyKey !== undefined) {
      headers['Idempotency-Key'] = requestOptions.idempotencyKey
    }
    // Every cookie-authenticated mutation must echo the session's CSRF token. The token is
    // held in one shared module because the authentication client and the page client are
    // different modules that must not drift.
    const csrfToken = getCsrfToken()
    if (method !== 'GET' && csrfToken !== '' && !hasHeader(headers, 'X-CSRF-Token')) {
      headers['X-CSRF-Token'] = csrfToken
    }

    const init: RequestInit = {
      method,
      headers,
      credentials: 'same-origin',
    }
    if (body !== undefined) init.body = JSON.stringify(body)
    if (requestOptions.signal !== undefined) init.signal = requestOptions.signal

    let response: Response
    try {
      response = await fetchImpl(joinUrl(baseUrl, path), init)
    } catch (error) {
      if (isAbortError(error)) throw asError(error)
      throw new ApiError(0, null)
    }

    const payload = await readPayload(response)
    if (!response.ok) {
      throw new ApiError(response.status, isProblem(payload) ? payload : null)
    }
    return payload as T
  }

  return {
    get: <T>(path: string, requestOptions?: RequestOptions) =>
      request<T>(path, 'GET', undefined, requestOptions),
    post: <T>(path: string, body: unknown, requestOptions?: RequestOptions) =>
      request<T>(path, 'POST', body, requestOptions),
    put: <T>(path: string, body: unknown, requestOptions?: RequestOptions) =>
      request<T>(path, 'PUT', body, requestOptions),
    patch: <T>(path: string, body: unknown, requestOptions?: RequestOptions) =>
      request<T>(path, 'PATCH', body, requestOptions),
    delete: <T>(path: string, requestOptions?: RequestOptions) =>
      request<T>(path, 'DELETE', undefined, requestOptions),
  }
}
