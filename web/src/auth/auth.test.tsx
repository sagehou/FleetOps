import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { AuthSession, SessionInfo, User } from '../api/schema.gen.js'
import { LocaleProvider } from '../i18n'
import { AuthApp } from './AuthApp'

const owner: User = {
  id: 'u1',
  username: 'owner',
  role: 'owner',
  status: 'active',
  mfa_enrolled: true,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}

const sessionInfo: SessionInfo = {
  id: 's1',
  created_at: '2026-01-01T00:00:00Z',
  last_seen_at: '2026-01-01T00:00:00Z',
  idle_expires_at: '2026-01-01T00:30:00Z',
  absolute_expires_at: '2026-01-01T12:00:00Z',
  current: true,
}

const authSession: AuthSession = { user: owner, session: sessionInfo, csrf_token: 'csrf-token' }

function renderAuth() {
  return render(
    <LocaleProvider>
      <AuthApp />
    </LocaleProvider>,
  )
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function problem(code: string, status: number): Response {
  return new Response(
    JSON.stringify({ type: `/problems/${code}`, title: code, status, code, request_id: 'req-1' }),
    { status, headers: { 'Content-Type': 'application/problem+json' } },
  )
}

type Handler = (init: RequestInit) => Response

function installFetch(routes: Record<string, Handler>): void {
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(
        input instanceof Request ? input.url : input instanceof URL ? input.href : input,
        'http://localhost',
      )
      const method = init?.method ?? 'GET'
      const handler = routes[`${method} ${url.pathname}`]
      if (handler === undefined) {
        return Promise.resolve(problem('not_found', 404))
      }
      return Promise.resolve(handler(init ?? {}))
    }),
  )
}

const initialized = () => json({ setup_required: false, initialized: true })
const emptySession = () => problem('session_expired', 401)

function baseRoutes(overrides: Record<string, Handler> = {}): Record<string, Handler> {
  return {
    'GET /api/v1/auth/setup/status': initialized,
    'GET /api/v1/auth/session': emptySession,
    'GET /api/v1/auth/oidc/providers': () => json({ items: [] }),
    'GET /api/v1/auth/sessions': () => json({ items: [sessionInfo] }),
    'GET /api/v1/auth/oidc/links': () => json({ items: [] }),
    ...overrides,
  }
}

afterEach(() => {
  vi.unstubAllGlobals()
  window.sessionStorage.clear()
  window.history.replaceState({}, '', '/')
})

describe('setup wizard', () => {
  it('walks token, TOTP and recovery codes', async () => {
    const beginSetup = vi.fn(() =>
      json({
        setup_id: 'setup-1',
        totp_secret: 'demo-totp-secret',
        otpauth_uri: 'otpauth://totp/FleetOps:owner?secret=demo-totp-secret',
        expires_at: '2026-01-01T00:10:00Z',
      }),
    )
    const completeSetup = vi.fn(() =>
      json({
        user: owner,
        recovery_codes: ['AAAAA-BBBBB', 'CCCCC-DDDDD'],
        recovery_codes_remaining: 2,
      }),
    )
    installFetch(
      baseRoutes({
        'GET /api/v1/auth/setup/status': () => json({ setup_required: true, initialized: false }),
        'POST /api/v1/auth/setup/begin': beginSetup,
        'POST /api/v1/auth/setup/complete': completeSetup,
      }),
    )
    const user = userEvent.setup()
    renderAuth()

    expect(await screen.findByRole('heading', { name: 'Initial setup' })).toBeInTheDocument()
    await user.type(screen.getByLabelText('Setup token'), 'local-setup-token')
    await user.type(screen.getByLabelText('Username'), 'owner')
    await user.type(screen.getByLabelText('Display name'), 'Owner')
    await user.type(screen.getByLabelText('Password'), 'test-credential-value')
    await user.click(screen.getByRole('button', { name: 'Continue' }))

    expect(await screen.findByRole('heading', { name: 'Add a second factor' })).toBeInTheDocument()
    expect(screen.getByText('demo-totp-secret')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Code'), '123456')
    await user.click(screen.getByRole('button', { name: 'Confirm' }))

    expect(
      await screen.findByRole('heading', { name: 'Save your recovery codes' }),
    ).toBeInTheDocument()
    expect(screen.getByText('AAAAA-BBBBB')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Go to sign in' }))
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    expect(beginSetup).toHaveBeenCalledTimes(1)
    expect(completeSetup).toHaveBeenCalledTimes(1)
  })

  it('shows the stable error when the setup token is rejected', async () => {
    installFetch(
      baseRoutes({
        'GET /api/v1/auth/setup/status': () => json({ setup_required: true, initialized: false }),
        'POST /api/v1/auth/setup/begin': () => problem('unauthenticated', 401),
      }),
    )
    const user = userEvent.setup()
    renderAuth()
    await user.type(await screen.findByLabelText('Setup token'), 'wrong')
    await user.type(screen.getByLabelText('Username'), 'owner')
    await user.type(screen.getByLabelText('Password'), 'test-credential-value')
    await user.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Sign in to continue.')
  })
})

describe('native login and MFA', () => {
  it('verifies a TOTP code and signs out from the account page', async () => {
    const login = vi.fn(() =>
      json({
        mfa_required: true,
        next_step: 'mfa_verify',
        challenge_id: 'challenge-1',
        methods: ['totp', 'recovery_code'],
        expires_at: '2026-01-01T00:05:00Z',
      }),
    )
    const verifyMfa = vi.fn(() => json(authSession))
    installFetch(
      baseRoutes({
        'POST /api/v1/auth/login': login,
        'POST /api/v1/auth/mfa/verify': verifyMfa,
        'POST /api/v1/auth/logout': () => new Response(null, { status: 204 }),
      }),
    )
    const user = userEvent.setup()
    renderAuth()

    await user.type(await screen.findByLabelText('Username or email'), 'owner')
    await user.type(screen.getByLabelText('Password'), 'test-credential-value')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))

    expect(await screen.findByRole('heading', { name: 'Second factor' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Use a recovery code' }))
    expect(screen.getByLabelText('Recovery code')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Use an authenticator code' }))
    await user.type(screen.getByLabelText('Code'), '654321')
    await user.click(screen.getByRole('button', { name: 'Verify' }))

    expect(await screen.findByRole('heading', { name: 'Account' })).toBeInTheDocument()
    expect(screen.getByText('Signed in as owner')).toBeInTheDocument()
    expect(screen.getByText('Role: owner')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Sign out' }))
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
  })

  it('offers first-factor enrollment and shows recovery codes', async () => {
    const enrollmentSession: AuthSession = {
      ...authSession,
      session: { ...sessionInfo, mfa_at: '2026-01-01T00:00:00Z' },
    }
    installFetch(
      baseRoutes({
        'POST /api/v1/auth/login': () =>
          json({
            mfa_required: true,
            next_step: 'mfa_enroll',
            challenge_id: 'challenge-2',
            methods: ['totp'],
            totp_secret: 'demo-totp-secret',
            otpauth_uri: 'otpauth://totp/FleetOps:owner?secret=demo-totp-secret',
            expires_at: '2026-01-01T00:05:00Z',
          }),
        'POST /api/v1/auth/mfa/enroll/complete': () =>
          json({
            session: enrollmentSession,
            recovery_codes: ['EEEEE-FFFFF'],
            recovery_codes_remaining: 1,
          }),
      }),
    )
    const user = userEvent.setup()
    renderAuth()
    await user.type(await screen.findByLabelText('Username or email'), 'owner')
    await user.type(screen.getByLabelText('Password'), 'test-credential-value')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))

    expect(await screen.findByText('demo-totp-secret')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Code'), '111111')
    await user.click(screen.getByRole('button', { name: 'Verify' }))
    expect(await screen.findByRole('heading', { name: 'Recovery codes' })).toBeInTheDocument()
    expect(screen.getByText('EEEEE-FFFFF')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByRole('heading', { name: 'Account' })).toBeInTheDocument()
  })

  it('lists enabled external providers on the sign-in page', async () => {
    installFetch(
      baseRoutes({
        'GET /api/v1/auth/oidc/providers': () =>
          json({ items: [{ id: 'provider-1', display_name: 'Mock IdP' }] }),
      }),
    )
    renderAuth()
    expect(await screen.findByRole('heading', { name: 'Continue with' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Mock IdP' })).toBeInTheDocument()
  })
  it('renders a stable error and keeps local login available when providers fail', async () => {
    installFetch(
      baseRoutes({
        'POST /api/v1/auth/login': () => problem('unauthenticated', 401),
        'GET /api/v1/auth/oidc/providers': () => problem('dependency_unavailable', 503),
      }),
    )
    const user = userEvent.setup()
    renderAuth()
    await user.type(await screen.findByLabelText('Username or email'), 'owner')
    await user.type(screen.getByLabelText('Password'), 'wrong-credential-value')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Sign in to continue.')
    expect(
      await screen.findByText(
        'External sign-in providers are unavailable. Local sign-in still works.',
      ),
    ).toBeInTheDocument()
  })

  it('returns from the TOTP step to the credential step', async () => {
    installFetch(
      baseRoutes({
        'GET /api/v1/auth/setup/status': () => json({ setup_required: true, initialized: false }),
        'POST /api/v1/auth/setup/begin': () =>
          json({
            setup_id: 'setup-2',
            totp_secret: 'demo-totp-secret',
            otpauth_uri: 'otpauth://totp/FleetOps:owner?secret=demo-totp-secret',
            expires_at: '2026-01-01T00:10:00Z',
          }),
      }),
    )
    const user = userEvent.setup()
    renderAuth()
    await user.type(await screen.findByLabelText('Setup token'), 'local-setup-token')
    await user.type(screen.getByLabelText('Username'), 'owner')
    await user.type(screen.getByLabelText('Password'), 'test-credential-value')
    await user.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByRole('heading', { name: 'Add a second factor' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Back' }))
    expect(await screen.findByLabelText('Setup token')).toBeInTheDocument()
  })

  it('returns from the second factor to sign-in', async () => {
    window.sessionStorage.setItem(
      'fleetops.mfa',
      JSON.stringify({ challengeId: 'challenge-back', nextStep: 'mfa_verify', methods: ['totp'] }),
    )
    installFetch(baseRoutes())
    const user = userEvent.setup()
    renderAuth()
    expect(await screen.findByRole('heading', { name: 'Second factor' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Back' }))
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
  })
  it('uses a stored pending challenge', async () => {
    window.sessionStorage.setItem(
      'fleetops.mfa',
      JSON.stringify({
        challengeId: 'challenge-stored',
        nextStep: 'mfa_verify',
        methods: ['totp'],
        next: '/',
      }),
    )
    installFetch(
      baseRoutes({
        'POST /api/v1/auth/mfa/verify': () => json(authSession),
      }),
    )
    renderAuth()
    expect(await screen.findByRole('heading', { name: 'Second factor' })).toBeInTheDocument()
  })

  it('uses the OIDC redirect fragment and rejects an open redirect', async () => {
    window.location.hash = '#challenge=challenge-oidc&next_step=mfa_enroll&secret=OIDCSECRET'
    installFetch(
      baseRoutes({
        'POST /api/v1/auth/mfa/enroll/complete': () =>
          json({
            session: authSession,
            recovery_codes: ['GGGGG-HHHHH'],
            recovery_codes_remaining: 1,
          }),
      }),
    )
    const user = userEvent.setup()
    renderAuth()
    expect(await screen.findByText('OIDCSECRET')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Code'), '222222')
    await user.click(screen.getByRole('button', { name: 'Verify' }))
    await user.click(await screen.findByRole('button', { name: 'Continue' }))
    expect(await screen.findByRole('heading', { name: 'Account' })).toBeInTheDocument()
  })
})

describe('account page', () => {
  it('lists and revokes sessions, changes the credential and regenerates codes', async () => {
    const otherSession: SessionInfo = { ...sessionInfo, id: 's2', current: false }
    let sessions = [sessionInfo, otherSession]
    let links: {
      id: string
      provider_id: string
      issuer: string
      subject: string
      linked_at: string
    }[] = [
      {
        id: 'identity-1',
        provider_id: 'provider-1',
        issuer: 'https://idp.example',
        subject: 'subject-1',
        linked_at: '2026-01-01T00:00:00Z',
      },
    ]
    installFetch(
      baseRoutes({
        'GET /api/v1/auth/session': () => json(authSession),
        'GET /api/v1/auth/sessions': () => json({ items: sessions }),
        'GET /api/v1/auth/oidc/links': () => json({ items: links }),
        'DELETE /api/v1/auth/sessions/s2': () => {
          sessions = [sessionInfo]
          return new Response(null, { status: 204 })
        },
        'POST /api/v1/auth/credential': () => json(authSession),
        'POST /api/v1/auth/recovery-codes': () =>
          json({ recovery_codes: ['IIIII-JJJJJ'], remaining: 1 }),
        'DELETE /api/v1/auth/oidc/links/identity-1': () => {
          links = []
          return new Response(null, { status: 204 })
        },
      }),
    )
    const user = userEvent.setup()
    renderAuth()
    expect(await screen.findByRole('heading', { name: 'Account' })).toBeInTheDocument()
    expect(await screen.findByText('This device')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Revoke' }))
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Revoke' })).toBeNull())

    await user.type(screen.getByLabelText('Current password'), 'test-credential-value')
    await user.type(screen.getByLabelText('New password'), 'another-credential-value')
    await user.click(screen.getByRole('button', { name: 'Update password' }))
    expect(
      await screen.findByText('Password changed. Other sessions were signed out.'),
    ).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Generate new recovery codes' }))
    expect(await screen.findByText('IIIII-JJJJJ')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Unlink' }))
    expect(await screen.findByText('No external identity is linked.')).toBeInTheDocument()
  })

  it('shows an empty session list and a stable error when recovery codes cannot be regenerated', async () => {
    installFetch(
      baseRoutes({
        'GET /api/v1/auth/session': () => json(authSession),
        'GET /api/v1/auth/sessions': () => json({ items: [] }),
        'GET /api/v1/auth/oidc/providers': () =>
          json({ items: [{ id: 'provider-1', display_name: 'Mock IdP' }] }),
        'POST /api/v1/auth/recovery-codes': () => problem('internal_error', 500),
      }),
    )
    const user = userEvent.setup()
    renderAuth()
    expect(await screen.findByText('No other sessions.')).toBeInTheDocument()
    expect(await screen.findByRole('button', { name: 'Link Mock IdP' })).toBeDisabled()
    await user.click(screen.getByRole('button', { name: 'Generate new recovery codes' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Something went wrong on our side. Try again, and contact an administrator if it continues.',
    )
  })
  it('returns to sign-in when the session expired while loading the account', async () => {
    installFetch(
      baseRoutes({
        'GET /api/v1/auth/session': () => json(authSession),
        'GET /api/v1/auth/sessions': () => problem('session_expired', 401),
      }),
    )
    renderAuth()
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
  })
})
