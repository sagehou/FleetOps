import { describe, expect, it, vi, type Mock } from 'vitest'

import { ApiError, createApiClient, type FetchLike } from './client'
import { clearCsrfToken, setCsrfToken } from './csrf'

function fakeResponse(status: number, body?: string): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: () => Promise.resolve(body ?? ''),
  } as unknown as Response
}

function firstCall(mock: Mock<FetchLike>): [string, RequestInit | undefined] {
  const call = mock.mock.calls[0]
  if (call === undefined) throw new Error('fetch was not called')
  return [call[0], call[1]]
}

function headersOf(init: RequestInit | undefined): Record<string, string> {
  return (init?.headers ?? {}) as unknown as Record<string, string>
}

describe('createApiClient', () => {
  it('joins the base URL and sends JSON defaults', async () => {
    const fetchImpl = vi.fn<FetchLike>()
    fetchImpl.mockResolvedValue(fakeResponse(200, JSON.stringify({ items: [] })))

    const client = createApiClient({ fetchImpl })
    await expect(client.get('/nodes')).resolves.toEqual({ items: [] })

    const [url, init] = firstCall(fetchImpl)
    expect(url).toBe('/api/v1/nodes')
    expect(init?.method).toBe('GET')
    expect(init?.credentials).toBe('same-origin')
    expect(init?.body).toBeUndefined()
    expect(headersOf(init)).toMatchObject({ Accept: 'application/json' })
    expect(headersOf(init)['Content-Type']).toBeUndefined()
  })

  it('encodes a JSON body, preserves caller headers and adds an idempotency key', async () => {
    const fetchImpl = vi.fn<FetchLike>()
    fetchImpl.mockResolvedValue(fakeResponse(201, JSON.stringify({ id: 'task-1' })))

    const client = createApiClient({ fetchImpl })
    await expect(
      client.post(
        '/tasks',
        { command: 'inventory' },
        { headers: { accept: 'application/json', 'X-Trace': 'trace-1' }, idempotencyKey: 'key-1' },
      ),
    ).resolves.toEqual({ id: 'task-1' })

    const [, init] = firstCall(fetchImpl)
    expect(init?.method).toBe('POST')
    expect(init?.body).toBe(JSON.stringify({ command: 'inventory' }))
    expect(headersOf(init)).toMatchObject({
      accept: 'application/json',
      'X-Trace': 'trace-1',
      'Content-Type': 'application/json',
      'Idempotency-Key': 'key-1',
    })
    expect(headersOf(init).Accept).toBeUndefined()
  })

  it('echoes the shared CSRF token on mutations but never on reads', async () => {
    const fetchImpl = vi.fn<FetchLike>()
    fetchImpl.mockResolvedValue(fakeResponse(201, JSON.stringify({ id: 'node-1' })))

    setCsrfToken('csrf-1')
    try {
      const client = createApiClient({ fetchImpl })
      await client.post('/nodes', { display_name: 'edge-1' })
      await client.get('/nodes')

      expect(headersOf(fetchImpl.mock.calls[0]?.[1])['X-CSRF-Token']).toBe('csrf-1')
      expect(headersOf(fetchImpl.mock.calls[1]?.[1])['X-CSRF-Token']).toBeUndefined()
    } finally {
      clearCsrfToken()
    }
  })

  it('supports PATCH and DELETE, including a bodyless 204', async () => {
    const fetchImpl = vi.fn<FetchLike>()
    fetchImpl.mockResolvedValueOnce(fakeResponse(200, JSON.stringify({ username: 'admin' })))
    fetchImpl.mockResolvedValueOnce(fakeResponse(204))

    const client = createApiClient({ fetchImpl })
    await client.patch('/profile', { preferred_locale: 'zh-CN' })
    await expect(client.delete('/nodes/node-1')).resolves.toBeUndefined()

    expect(firstCall(fetchImpl)[1]?.method).toBe('PATCH')
    const deleteCall = fetchImpl.mock.calls[1]
    expect(deleteCall?.[1]?.method).toBe('DELETE')
    expect(headersOf(deleteCall?.[1])['Content-Type']).toBeUndefined()
  })

  it('supports PUT for immutable-revision endpoints', async () => {
    const fetchImpl = vi.fn<FetchLike>()
    fetchImpl.mockResolvedValue(fakeResponse(200, JSON.stringify({ revision: 2 })))

    const client = createApiClient({ fetchImpl })
    await expect(client.put('/collection-policies/policy-1', { name: 'policy' })).resolves.toEqual({
      revision: 2,
    })

    const [, init] = firstCall(fetchImpl)
    expect(init?.method).toBe('PUT')
    expect(init?.body).toBe(JSON.stringify({ name: 'policy' }))
  })

  it('normalizes a trailing slash in a custom base URL', async () => {
    const fetchImpl = vi.fn<FetchLike>()
    fetchImpl.mockResolvedValue(fakeResponse(200, '{}'))

    const client = createApiClient({ baseUrl: 'https://api.example.test/v1/', fetchImpl })
    await client.get('health/live')

    expect(firstCall(fetchImpl)[0]).toBe('https://api.example.test/v1/health/live')
  })

  it('throws an ApiError carrying a valid problem document', async () => {
    const problem = {
      type: '/problems/conflict',
      title: 'Conflict',
      status: 409,
      code: 'conflict',
      request_id: 'req-1',
    }
    const fetchImpl = vi.fn<FetchLike>()
    fetchImpl.mockResolvedValue(fakeResponse(409, JSON.stringify(problem)))

    const client = createApiClient({ fetchImpl })
    const error: unknown = await client.get('/nodes/node-1').catch((reason: unknown) => reason)

    expect(error).toBeInstanceOf(ApiError)
    expect(error).toMatchObject({
      status: 409,
      code: 'conflict',
      requestId: 'req-1',
    })
  })

  it('does not trust a malformed problem body', async () => {
    const fetchImpl = vi.fn<FetchLike>()
    fetchImpl.mockResolvedValue(fakeResponse(500, '<html>failure</html>'))

    const client = createApiClient({ fetchImpl })
    const error: unknown = await client.get('/nodes').catch((reason: unknown) => reason)

    expect(error).toBeInstanceOf(ApiError)
    expect(error).toMatchObject({ status: 500, code: 'unknown', problem: null })
  })

  it('maps a transport failure to status 0', async () => {
    const fetchImpl = vi.fn<FetchLike>()
    fetchImpl.mockRejectedValue(new Error('connection refused'))

    const client = createApiClient({ fetchImpl })
    const error: unknown = await client.get('/nodes').catch((reason: unknown) => reason)

    expect(error).toBeInstanceOf(ApiError)
    expect(error).toMatchObject({ status: 0, code: 'unknown' })
  })

  it('rethrows an abort instead of reporting it as a server failure', async () => {
    const abort = Object.assign(new Error('aborted'), { name: 'AbortError' })
    const fetchImpl = vi.fn<FetchLike>()
    fetchImpl.mockRejectedValue(abort)

    const client = createApiClient({ fetchImpl })
    await expect(client.get('/nodes')).rejects.toBe(abort)
  })

  it('returns undefined for an empty or invalid success body', async () => {
    const fetchImpl = vi.fn<FetchLike>()
    fetchImpl.mockResolvedValueOnce(fakeResponse(200, ''))
    fetchImpl.mockResolvedValueOnce(fakeResponse(200, 'not-json'))

    const client = createApiClient({ fetchImpl })
    await expect(client.get('/nodes')).resolves.toBeUndefined()
    await expect(client.get('/nodes')).resolves.toBeUndefined()
  })
})
