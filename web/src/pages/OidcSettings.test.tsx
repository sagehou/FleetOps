import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'

import { App } from '../App'
import { createApiClient, type FetchLike } from '../api/client'
import { clearCsrfToken, setCsrfToken } from '../api/csrf'
import { createMemoryHistory } from '../router/history'

const root = '/api/v1/oidc-providers'
const input = {
  slug: 'sample',
  display_name: 'North',
  issuer: 'https://id.example',
  client_id: 'fleetops',
  client_secret_ref: '/run/secrets/oidc',
  redirect_uri: 'https://console.example/api/v1/auth/oidc/callback',
  scopes: ['openid', 'email'],
  allowlist: ['https://id.example|viewer'],
  enabled: false,
  trust_idp_mfa: false,
  auto_provision: false,
}

function settings(fetchImpl: FetchLike, language: 'zh-CN' | 'en-US' = 'en-US') {
  setCsrfToken('test-csrf')
  render(
    <App
      history={createMemoryHistory('/settings')}
      localeStorage={null}
      themeStorage={null}
      apiClient={createApiClient({ fetchImpl })}
      sessionGateway={{
        load: () =>
          Promise.resolve({
            kind: 'authenticated',
            profile: {
              user_id: 'operator',
              username: 'operator',
              created_at: '2026-01-01T00:00:00Z',
              updated_at: '2026-01-01T00:00:00Z',
              locale_settings: { preferred_locale: language, timezone: 'UTC' },
            },
          }),
      }}
    />,
  )
}

afterEach(() => {
  clearCsrfToken()
})

async function click(name: string) {
  fireEvent.click(await screen.findByRole('button', { name }))
}

function denied() {
  return Response.json(
    {
      status: 403,
      type: 'about:blank',
      title: 'private detail',
      code: 'permission_denied',
      request_id: 'request-1',
    },
    { status: 403 },
  )
}

it('creates through settings with stable retry keys and explicit defaults', async () => {
  const writes: RequestInit[] = []
  settings((url, init) => {
    if (url !== root) throw new Error('unexpected URL')
    if (init?.method === 'POST') {
      writes.push(init)
      if (writes.length === 1) return Promise.reject(new Error('disconnected'))
      return Promise.resolve(Response.json({ ...input, id: 'one' }, { status: 201 }))
    }
    const items = writes.length === 2 ? [{ ...input, id: 'one' }] : []
    return Promise.resolve(Response.json({ items }))
  })
  await click('Manage providers')
  await click('Add provider')
  expect(screen.getByLabelText('Enabled')).toBeDisabled()
  for (const [label, value] of [
    ['Display name', input.display_name],
    ['Slug', input.slug],
    ['Issuer URL', input.issuer],
    ['Client ID', input.client_id],
    ['Client secret file path on the server', input.client_secret_ref],
    ['Callback URL', input.redirect_uri],
    ['Scopes (space-separated)', 'openid email'],
    ['Allowed identities (issuer|subject, one per line)', input.allowlist.join('\n')],
  ] as const) {
    fireEvent.change(screen.getByLabelText(label), { target: { value } })
  }
  await click('Save provider')
  expect(await screen.findByRole('alert')).toBeInTheDocument()
  await click('Save provider')
  expect(await screen.findByText('North')).toBeInTheDocument()
  expect(writes).toHaveLength(2)
  const key = new Headers(writes[0]?.headers).get('Idempotency-Key')
  expect(key).toBeTruthy()
  for (const write of writes) {
    const headers = new Headers(write.headers)
    expect(headers.get('Idempotency-Key')).toBe(key)
    expect(headers.get('X-CSRF-Token')).toBe('test-csrf')
    expect(JSON.parse(write.body as string)).toEqual(input)
  }
})

it('tests, edits and explicitly confirms removal without showing provider errors', async () => {
  const writes: string[] = []
  let enabled = false
  let deleted = false
  settings((url, init) => {
    if (url === root) {
      const items = deleted ? [] : [{ ...input, id: 'north', enabled }]
      return Promise.resolve(Response.json({ items }))
    }
    writes.push(String(init?.method) + ' ' + url)
    if (init?.method === 'POST') {
      return Promise.resolve(Response.json({ ok: false, detail: 'private detail' }))
    }
    if (init?.method === 'PATCH') {
      const data = JSON.parse(init.body as string) as typeof input
      enabled = data.enabled
      return Promise.resolve(Response.json(data))
    }
    deleted = true
    return Promise.resolve(new Response(null, { status: 204 }))
  })
  await click('Manage providers')
  await click('Test connection')
  expect(await screen.findByText('Connection test failed')).toBeInTheDocument()
  expect(screen.queryByText('private detail')).toBeNull()
  await click('Edit provider')
  expect(screen.getByLabelText('Issuer URL')).toHaveAttribute('readonly')
  fireEvent.click(screen.getByLabelText('Enabled'))
  await click('Save provider')
  expect(await screen.findByText('Enabled', { selector: 'p' })).toBeInTheDocument()
  await click('Delete provider')
  await click('Cancel')
  expect(writes).toEqual(['POST ' + root + '/north/test', 'PATCH ' + root + '/north'])
  await click('Delete provider')
  await click('Confirm deletion')
  expect(await screen.findByText('No OIDC providers configured.')).toBeInTheDocument()
  expect(writes.at(-1)).toBe('DELETE ' + root + '/north')
})

it('hides the Chinese editor after revocation and denies a subsequent list', async () => {
  let revoked = false
  settings((_url, init) => {
    if (init?.method === 'PATCH') revoked = true
    const items = [{ ...input, id: 'one' }]
    return Promise.resolve(revoked ? denied() : Response.json({ items }))
  }, 'zh-CN')
  await click('管理提供商')
  await click('编辑提供商')
  await click('保存提供商')
  expect(await screen.findByRole('alert')).toBeInTheDocument()
  expect(screen.queryByDisplayValue(input.client_secret_ref)).toBeNull()
  expect(screen.queryByText('North')).toBeNull()
  await click('关闭')
  await click('管理提供商')
  expect(await screen.findByRole('alert')).toBeInTheDocument()
  expect(screen.queryByText('新增提供商')).toBeNull()
  expect(screen.queryByText('private detail')).toBeNull()
})

it('rechecks both providers after a lost delete response without repeating the write', async () => {
  const north = { ...input, id: 'one' }
  const south = { ...input, id: 'two', display_name: 'South', issuer: 'https://south.example' }
  const deletes: string[] = []
  settings((url, init) => {
    if (init?.method === 'DELETE') {
      deletes.push(url)
      return Promise.reject(new Error('lost response'))
    }
    return Promise.resolve(Response.json({ items: deletes.length ? [south] : [north, south] }))
  })
  await click('Manage providers')
  const buttons = await screen.findAllByRole('button', { name: 'Delete provider' })
  expect(buttons).toHaveLength(2)
  const first = buttons.at(0)
  if (first === undefined) throw new Error('no delete button')
  fireEvent.click(first)
  await click('Confirm deletion')
  expect(await screen.findByRole('alert')).toBeInTheDocument()
  expect(screen.getByText('South')).toBeInTheDocument()
  expect(screen.queryByText('North')).toBeNull()
  expect(deletes).toEqual([root + '/one'])
})
