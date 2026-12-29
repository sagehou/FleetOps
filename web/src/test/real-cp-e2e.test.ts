/**
 * Real-browser-protocol acceptance against a real Control Plane.
 *
 * This test loads the production `web/dist` bundle into jsdom, points the bundle's `fetch`
 * at a real `fleetops-controlplane` process and drives the rendered setup wizard, native
 * login, MFA, node creation and OIDC settings. Every request goes over loopback to
 * the Go binary and its SQLite database.
 *
 * It is skipped in the ordinary unit run because it needs the built bundle and binary. The
 * `web` CI job builds both and sets FLEETOPS_WEB_ACCEPTANCE=1.
 */

import { Buffer } from 'node:buffer'
import { spawn, type ChildProcess } from 'node:child_process'
import { createHmac } from 'node:crypto'
import * as fs from 'node:fs'
import * as net from 'node:net'
import * as os from 'node:os'
import * as nodeProcess from 'node:process'
import * as path from 'node:path'
import { pathToFileURL } from 'node:url'

import { fireEvent, screen, within } from '@testing-library/react'
import { afterAll, describe, expect, it, vi } from 'vitest'

const enabled = nodeProcess.env.FLEETOPS_WEB_ACCEPTANCE === '1'
const repoRoot = fs.existsSync(path.join(nodeProcess.cwd(), 'go.mod'))
  ? nodeProcess.cwd()
  : path.resolve(nodeProcess.cwd(), '..')
const distDir = path.join(repoRoot, 'web', 'dist')
const binariesDir = nodeProcess.env.FLEETOPS_WEB_BINARIES ?? path.join(repoRoot, 'bin')

let child: ChildProcess | undefined
let dataDir: string | undefined

afterAll(async () => {
  vi.unstubAllGlobals()
  if (child !== undefined && child.exitCode === null) {
    await stopProcess(child)
  }
  if (dataDir !== undefined) {
    fs.rmSync(dataDir, { recursive: true, force: true })
  }
})

describe.skipIf(!enabled)('real Control Plane web setup', () => {
  it('walks setup, login, MFA and node creation against web/dist and the Go binary', async () => {
    expect(fs.existsSync(path.join(distDir, 'index.html'))).toBe(true)
    const binary = path.join(binariesDir, 'fleetops-controlplane')
    expect(fs.existsSync(binary)).toBe(true)

    dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fleetops-web-e2e-'))
    const port = await freePort()
    const origin = `http://127.0.0.1:${port}`
    const logs: string[] = []
    child = spawn(
      binary,
      [
        '-data-dir',
        dataDir,
        '-listen',
        `127.0.0.1:${port}`,
        '-web-dir',
        distDir,
        '-secure-cookies=false',
      ],
      { cwd: repoRoot, stdio: ['ignore', 'pipe', 'pipe'] },
    )
    child.stdout?.on('data', (chunk: Buffer) => logs.push(chunk.toString()))
    child.stderr?.on('data', (chunk: Buffer) => logs.push(chunk.toString()))
    expect(child.pid).toBeTypeOf('number')

    const nodeFetch = globalThis.fetch.bind(globalThis)
    try {
      await waitForHTTP(nodeFetch, `${origin}/api/v1/health/live`, 20_000)
      const setupToken = await readSetupToken(dataDir)

      // The product itself serves the production bundle; the test then executes that
      // bundle, so the served HTML and the module under test are the same artefact.
      const served = await nodeFetch(`${origin}/`)
      expect(served.status).toBe(200)
      const servedHtml = await served.text()
      expect(servedHtml).toContain('id="root"')
      const asset = /<script[^>]+src="([^"]+\.js)"/.exec(servedHtml)?.[1]
      expect(asset).toBeTypeOf('string')
      if (asset === undefined) throw new Error('dist/index.html has no script asset')

      const cookies = new Map<string, string>()
      const browserFetch = async (input: RequestInfo | URL, init?: RequestInit) => {
        const raw =
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
        const headers = new Headers(init?.headers)
        if (cookies.size > 0) {
          headers.set(
            'cookie',
            [...cookies.entries()].map(([name, value]) => `${name}=${value}`).join('; '),
          )
        }
        const response = await nodeFetch(new URL(raw, origin), {
          ...init,
          headers,
          redirect: 'manual',
        })
        for (const value of setCookies(response.headers)) {
          const [pair] = value.split(';')
          const separator = pair?.indexOf('=') ?? -1
          if (pair === undefined || separator <= 0) continue
          const name = pair.slice(0, separator).trim()
          const cookieValue = pair.slice(separator + 1).trim()
          if (cookieValue === '' || /max-age=0/i.test(value)) {
            cookies.delete(name)
          } else {
            cookies.set(name, cookieValue)
          }
        }
        return response
      }
      vi.stubGlobal('fetch', browserFetch)

      document.body.innerHTML = '<div id="root"></div>'
      Object.defineProperty(window.navigator, 'languages', {
        value: ['en-US'],
        configurable: true,
      })
      Object.defineProperty(window.navigator, 'language', {
        value: 'en-US',
        configurable: true,
      })
      window.history.replaceState({}, '', '/setup')
      const assetPath = path.join(distDir, asset.replace(/^\/+/, ''))
      await import(/* @vite-ignore */ pathToFileURL(assetPath).href)

      expect(
        await screen.findByRole('heading', { name: 'Initial setup' }, { timeout: 10_000 }),
      ).toBeInTheDocument()
      fireEvent.change(screen.getByLabelText('Setup token'), {
        target: { value: setupToken },
      })
      fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'owner' } })
      fireEvent.change(screen.getByLabelText('Display name'), {
        target: { value: 'Harness Owner' },
      })
      fireEvent.change(screen.getByLabelText('Password'), {
        target: { value: 'HarnessOwnerPassphrase2026' },
      })
      fireEvent.click(screen.getByRole('button', { name: 'Continue' }))

      expect(
        await screen.findByRole('heading', { name: 'Add a second factor' }, { timeout: 10_000 }),
      ).toBeInTheDocument()
      const secret = textOf(
        screen.getByText('Secret').closest('.auth-field')?.querySelector('code'),
      )
      expect(secret.length).toBeGreaterThanOrEqual(16)
      fireEvent.change(screen.getByLabelText('Code'), { target: { value: totp(secret) } })
      fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))

      expect(
        await screen.findByRole(
          'heading',
          { name: 'Save your recovery codes' },
          { timeout: 10_000 },
        ),
      ).toBeInTheDocument()
      const recoveryCodes = [...document.querySelectorAll('.auth-code-list code')]
        .map((node) => node.textContent?.trim() ?? '')
        .filter((value) => /^[A-Z2-7]{5}-[A-Z2-7]{5}$/.test(value))
      expect(recoveryCodes.length).toBeGreaterThan(0)
      fireEvent.click(screen.getByRole('button', { name: 'Go to sign in' }))

      expect(
        await screen.findByRole('heading', { name: 'Sign in' }, { timeout: 10_000 }),
      ).toBeInTheDocument()
      fireEvent.change(screen.getByLabelText('Username or email'), {
        target: { value: 'owner' },
      })
      fireEvent.change(screen.getByLabelText('Password'), {
        target: { value: 'HarnessOwnerPassphrase2026' },
      })
      fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))

      expect(
        await screen.findByRole('heading', { name: 'Second factor' }, { timeout: 10_000 }),
      ).toBeInTheDocument()
      fireEvent.click(screen.getByRole('button', { name: 'Use a recovery code' }))
      fireEvent.change(await screen.findByLabelText('Recovery code'), {
        target: { value: recoveryCodes[0] ?? '' },
      })
      fireEvent.click(screen.getByRole('button', { name: 'Verify' }))

      expect(
        await screen.findByRole('heading', { name: 'Dashboard' }, { timeout: 10_000 }),
      ).toBeInTheDocument()
      fireEvent.click(screen.getByRole('link', { name: 'Nodes' }))
      expect(
        await screen.findByRole('heading', { name: 'Nodes' }, { timeout: 10_000 }),
      ).toBeInTheDocument()
      fireEvent.click(await screen.findByRole('button', { name: 'Create node' }))
      const dialog = await screen.findByRole('dialog')
      fireEvent.change(within(dialog).getByLabelText('Display name'), {
        target: { value: 'web-e2e-node' },
      })
      fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }))

      await screen.findByText('web-e2e-node', undefined, { timeout: 10_000 })
      fireEvent.click(screen.getByRole('link', { name: 'Nodes' }))
      expect(
        await screen.findByRole('link', { name: 'web-e2e-node' }, { timeout: 10_000 }),
      ).toBeInTheDocument()
      fireEvent.click(screen.getByRole('link', { name: 'Settings' }))
      await exerciseProviders(path.join(dataDir, 'missing-client-secret'))
      expect(logs.join('')).toContain('controlplane listening')
    } catch (error) {
      const output = logs.join('')
      if (output !== '') {
        // Attach the child process output so a CI failure is diagnosable in the log.
        console.error('Control Plane output:\n' + output)
      }
      throw error
    }
  }, 120_000)
})

async function exerciseProviders(secretPath: string) {
  const click = async (name: string) => {
    fireEvent.click(await screen.findByRole('button', { name }, { timeout: 10_000 }))
  }
  const fill = (label: string, value: string) => {
    fireEvent.change(screen.getByLabelText(label), { target: { value } })
  }
  await click('Manage providers')
  await click('Add provider')
  fill('Display name', 'Acceptance IdP')
  fill('Slug', 'acceptance')
  fill('Issuer URL', 'https://issuer.example')
  fill('Callback URL', 'https://console.example/api/v1/auth/oidc/callback')
  fill('Client ID', 'web-acceptance')
  fill('Client secret file path on the server', secretPath)
  await click('Save provider')
  await screen.findByRole('heading', { name: 'Acceptance IdP' }, { timeout: 10_000 })
  // The missing file stops discovery before any external network call.
  await click('Test connection')
  await screen.findByText('Connection test failed', undefined, { timeout: 10_000 })
  await click('Edit provider')
  expect(screen.getByLabelText('Enabled')).not.toBeChecked()
  fireEvent.click(screen.getByLabelText('Enabled'))
  fill('Display name', 'Renamed IdP')
  await click('Save provider')
  await screen.findByRole('heading', { name: 'Renamed IdP' }, { timeout: 10_000 })
  await click('Edit provider')
  expect(screen.getByLabelText('Enabled')).toBeChecked()
  fireEvent.click(screen.getByLabelText('Enabled'))
  await click('Save provider')
  await screen.findByText('Disabled', { selector: 'article p' }, { timeout: 10_000 })
  await click('Delete provider')
  await click('Confirm deletion')
  await screen.findByText('No OIDC providers configured.', undefined, { timeout: 10_000 })
}

async function readSetupToken(directory: string): Promise<string> {
  const tokenPath = path.join(directory, 'bootstrap', 'setup-token')
  const deadline = Date.now() + 10_000
  while (Date.now() < deadline) {
    if (fs.existsSync(tokenPath)) {
      const token = fs.readFileSync(tokenPath, 'utf8').trim()
      if (token !== '') return token
    }
    // The Control Plane writes the token before it starts listening; this loop only
    // tolerates the filesystem rename becoming visible.
    await new Promise((resolve) => setTimeout(resolve, 20))
  }
  throw new Error(`setup token was not written at ${tokenPath}`)
}

async function freePort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const server = net.createServer()
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      if (address === null || typeof address === 'string') {
        server.close()
        reject(new Error('could not allocate a loopback port'))
        return
      }
      const { port } = address
      server.close(() => {
        resolve(port)
      })
    })
  })
}

async function waitForHTTP(fetchImpl: typeof fetch, url: string, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    try {
      const response = await fetchImpl(url)
      await response.text()
      if (response.status === 200) return
    } catch {
      // The process has not bound its listener yet.
    }
    await new Promise((resolve) => setTimeout(resolve, 50))
  }
  throw new Error(`Control Plane did not answer ${url}`)
}

async function stopProcess(target: ChildProcess): Promise<void> {
  if (target.exitCode !== null) return
  target.kill('SIGTERM')
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      target.kill('SIGKILL')
      resolve()
    }, 5000)
    target.once('exit', () => {
      clearTimeout(timer)
      resolve()
    })
  })
}

function setCookies(headers: Headers): string[] {
  const withGetSetCookie = headers as Headers & { getSetCookie?: () => string[] }
  if (typeof withGetSetCookie.getSetCookie === 'function') {
    return withGetSetCookie.getSetCookie()
  }
  const combined = headers.get('set-cookie')
  return combined === null ? [] : [combined]
}

function textOf(node: Element | null | undefined): string {
  return node?.textContent?.trim() ?? ''
}

function totp(secret: string): string {
  const key = base32Decode(secret)
  const counter = Math.floor(Date.now() / 1000 / 30)
  const buffer = Buffer.alloc(8)
  buffer.writeBigUInt64BE(BigInt(counter))
  const digest = createHmac('sha1', key).update(buffer).digest()
  const offset = (digest[digest.length - 1] ?? 0) & 0x0f
  const code =
    (((digest[offset] ?? 0) & 0x7f) << 24) |
    ((digest[offset + 1] ?? 0) << 16) |
    ((digest[offset + 2] ?? 0) << 8) |
    (digest[offset + 3] ?? 0)
  return (code % 1_000_000).toString().padStart(6, '0')
}

function base32Decode(value: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = 0
  let buffer = 0
  const bytes: number[] = []
  for (const character of value.toUpperCase().replace(/=+$/, '')) {
    const index = alphabet.indexOf(character)
    if (index < 0) throw new Error('invalid base32 secret')
    buffer = (buffer << 5) | index
    bits += 5
    if (bits >= 8) {
      bits -= 8
      bytes.push((buffer >> bits) & 0xff)
    }
  }
  return Buffer.from(bytes)
}
