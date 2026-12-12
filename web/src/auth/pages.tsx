import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react'

import type {
  AuthSession,
  LinkedIdentity,
  OidcProviderSummary,
  SessionInfo,
} from '../api/schema.gen.js'
import { ErrorMessage, useFormat, useTranslation } from '../i18n'
import { authApi, AuthApiError, errorCode } from './api'
import type { PendingMfa } from './types'

/** Shared error state for a page: a stable code, or null. */
type ErrorCodeState = string | null

function changeHandler(setter: (value: string) => void) {
  return (event: ChangeEvent<HTMLInputElement>) => setter(event.target.value)
}

function codeList(codes: readonly string[]) {
  return (
    <ul className="auth-code-list">
      {codes.map((code) => (
        <li key={code}>
          <code>{code}</code>
        </li>
      ))}
    </ul>
  )
}

export interface SetupPageProps {
  readonly onDone: () => void
}

/**
 * First-owner wizard: token -> account -> TOTP -> recovery codes.
 *
 * The user is created only when the TOTP step completes, so navigating away leaves no account.
 */
export function SetupPage({ onDone }: SetupPageProps) {
  const t = useTranslation()
  const [step, setStep] = useState<'credentials' | 'totp' | 'recovery'>('credentials')
  const [token, setToken] = useState('')
  const [username, setUsername] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [setupId, setSetupId] = useState('')
  const [secret, setSecret] = useState('')
  const [uri, setUri] = useState('')
  const [code, setCode] = useState('')
  const [codes, setCodes] = useState<readonly string[]>([])
  const [error, setError] = useState<ErrorCodeState>(null)
  const [busy, setBusy] = useState(false)

  const begin = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const result = await authApi.beginSetup({
        setup_token: token,
        username,
        display_name: displayName === '' ? username : displayName,
        ...(email === '' ? {} : { email }),
        password,
      })
      setSetupId(result.setup_id)
      setSecret(result.totp_secret)
      setUri(result.otpauth_uri)
      setStep('totp')
    } catch (caught) {
      setError(errorCode(caught))
    } finally {
      setBusy(false)
    }
  }

  const confirm = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const result = await authApi.completeSetup({ setup_id: setupId, totp_code: code })
      setCodes(result.recovery_codes)
      setStep('recovery')
    } catch (caught) {
      setError(errorCode(caught))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="auth-page" aria-labelledby="setup-title">
      <h1 id="setup-title" className="auth__title">
        {t('auth.setup.title')}
      </h1>
      <p>{t('auth.setup.intro')}</p>
      {error === null ? null : <ErrorMessage code={error} onDismiss={() => setError(null)} />}
      {step === 'credentials' ? (
        <form
          className="auth-form"
          onSubmit={(event) => {
            void begin(event)
          }}
        >
          <label className="auth-field">
            <span>{t('auth.setup.token')}</span>
            <input
              value={token}
              onChange={changeHandler(setToken)}
              autoComplete="one-time-code"
              required
            />
          </label>
          <p className="auth-hint">{t('auth.setup.tokenHint')}</p>
          <label className="auth-field">
            <span>{t('auth.setup.username')}</span>
            <input
              value={username}
              onChange={changeHandler(setUsername)}
              autoComplete="username"
              required
            />
          </label>
          <label className="auth-field">
            <span>{t('auth.setup.displayName')}</span>
            <input
              value={displayName}
              onChange={changeHandler(setDisplayName)}
              autoComplete="name"
            />
          </label>
          <label className="auth-field">
            <span>{t('auth.setup.email')}</span>
            <input
              type="email"
              value={email}
              onChange={changeHandler(setEmail)}
              autoComplete="email"
            />
          </label>
          <label className="auth-field">
            <span>{t('auth.setup.password')}</span>
            <input
              type="password"
              value={password}
              onChange={changeHandler(setPassword)}
              autoComplete="new-password"
              minLength={16}
              required
            />
          </label>
          <p className="auth-hint">{t('auth.setup.passwordHint')}</p>
          <button type="submit" disabled={busy}>
            {t('auth.setup.begin')}
          </button>
        </form>
      ) : null}
      {step === 'totp' ? (
        <form
          className="auth-form"
          onSubmit={(event) => {
            void confirm(event)
          }}
        >
          <h2>{t('auth.setup.totpTitle')}</h2>
          <p>{t('auth.setup.totpHint')}</p>
          <p className="auth-field">
            <span>{t('auth.setup.secret')}</span>
            <code>{secret}</code>
          </p>
          <p className="auth-field">
            <span>{t('auth.setup.uri')}</span>
            <code className="auth-long-code">{uri}</code>
          </p>
          <label className="auth-field">
            <span>{t('auth.setup.code')}</span>
            <input
              value={code}
              onChange={changeHandler(setCode)}
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9]{6}"
              required
            />
          </label>
          <div className="auth-actions">
            <button type="button" onClick={() => setStep('credentials')} disabled={busy}>
              {t('auth.common.back')}
            </button>
            <button type="submit" disabled={busy}>
              {t('auth.setup.verify')}
            </button>
          </div>
        </form>
      ) : null}
      {step === 'recovery' ? (
        <div className="auth-form">
          <h2>{t('auth.setup.recoveryTitle')}</h2>
          <p>{t('auth.setup.recoveryHint')}</p>
          {codeList(codes)}
          <button type="button" onClick={onDone}>
            {t('auth.setup.finish')}
          </button>
        </div>
      ) : null}
    </section>
  )
}

export interface LoginPageProps {
  readonly onPending: (pending: PendingMfa) => void
}

/** Native sign-in form plus the enabled OIDC providers. */
export function LoginPage({ onPending }: LoginPageProps) {
  const t = useTranslation()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [providers, setProviders] = useState<readonly OidcProviderSummary[]>([])
  const [providerError, setProviderError] = useState(false)
  const [error, setError] = useState<ErrorCodeState>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let cancelled = false
    void (async () => {
      try {
        const result = await authApi.listProviders()
        if (!cancelled) setProviders(result.items)
      } catch {
        if (!cancelled) setProviderError(true)
      }
    })()
    return () => {
      cancelled = true
    }
  }, [])

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const identity = username.includes('@')
        ? { email: username.trim() }
        : { username: username.trim() }
      const result = await authApi.login({ ...identity, password })
      onPending({
        challengeId: result.challenge_id,
        nextStep: result.next_step,
        methods: result.methods,
        ...(result.totp_secret === undefined ? {} : { totpSecret: result.totp_secret }),
        ...(result.otpauth_uri === undefined ? {} : { otpauthUri: result.otpauth_uri }),
      })
    } catch (caught) {
      setError(errorCode(caught))
    } finally {
      setBusy(false)
    }
  }

  const startProvider = async (providerId: string) => {
    setBusy(true)
    setError(null)
    try {
      const result = await authApi.beginOidc(providerId)
      window.location.assign(result.authorization_url)
    } catch (caught) {
      setError(errorCode(caught))
      setBusy(false)
    }
  }

  return (
    <section className="auth-page" aria-labelledby="login-title">
      <h1 id="login-title" className="auth__title">
        {t('auth.login.title')}
      </h1>
      {error === null ? null : <ErrorMessage code={error} onDismiss={() => setError(null)} />}
      <form
        className="auth-form"
        onSubmit={(event) => {
          void submit(event)
        }}
      >
        <label className="auth-field">
          <span>{t('auth.login.username')}</span>
          <input
            value={username}
            onChange={changeHandler(setUsername)}
            autoComplete="username"
            required
          />
        </label>
        <label className="auth-field">
          <span>{t('auth.login.password')}</span>
          <input
            type="password"
            value={password}
            onChange={changeHandler(setPassword)}
            autoComplete="current-password"
            required
          />
        </label>
        <button type="submit" disabled={busy}>
          {t('auth.login.submit')}
        </button>
      </form>
      {providers.length === 0 ? null : (
        <div className="auth-providers">
          <h2>{t('auth.login.oidc')}</h2>
          <div className="auth-actions">
            {providers.map((provider) => (
              <button
                key={provider.id}
                type="button"
                disabled={busy}
                onClick={() => void startProvider(provider.id)}
              >
                {provider.display_name}
              </button>
            ))}
          </div>
        </div>
      )}
      {providerError ? <p className="auth-hint">{t('auth.login.providerError')}</p> : null}
    </section>
  )
}

export interface MfaPageProps {
  readonly pending: PendingMfa
  readonly onSession: (session: AuthSession) => void
  readonly onCancel: () => void
}

/** Second-factor verification or first-factor enrollment. */
export function MfaPage({ pending, onSession, onCancel }: MfaPageProps) {
  const t = useTranslation()
  const [method, setMethod] = useState<'totp' | 'recovery_code'>('totp')
  const [code, setCode] = useState('')
  const [enrolledSession, setEnrolledSession] = useState<AuthSession | null>(null)
  const [codes, setCodes] = useState<readonly string[]>([])
  const [error, setError] = useState<ErrorCodeState>(null)
  const [busy, setBusy] = useState(false)
  const enrolling = pending.nextStep === 'mfa_enroll'
  const canUseRecovery = pending.methods.includes('recovery_code')

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      if (enrolling) {
        const result = await authApi.completeEnrollment({
          challenge_id: pending.challengeId,
          code,
        })
        setCodes(result.recovery_codes)
        setEnrolledSession(result.session)
      } else {
        const session = await authApi.verifyMfa({
          challenge_id: pending.challengeId,
          method,
          code,
        })
        onSession(session)
      }
    } catch (caught) {
      setError(errorCode(caught))
    } finally {
      setBusy(false)
    }
  }

  if (codes.length > 0 && enrolledSession !== null) {
    return (
      <section className="auth-page" aria-labelledby="mfa-recovery-title">
        <h1 id="mfa-recovery-title" className="auth__title">
          {t('auth.mfa.recoveryTitle')}
        </h1>
        <p>{t('auth.mfa.recoveryHint')}</p>
        {codeList(codes)}
        <button type="button" onClick={() => onSession(enrolledSession)}>
          {t('auth.mfa.continue')}
        </button>
      </section>
    )
  }

  return (
    <section className="auth-page" aria-labelledby="mfa-title">
      <h1 id="mfa-title" className="auth__title">
        {t('auth.mfa.title')}
      </h1>
      {error === null ? null : <ErrorMessage code={error} onDismiss={() => setError(null)} />}
      <form
        className="auth-form"
        onSubmit={(event) => {
          void submit(event)
        }}
      >
        {enrolling ? (
          <>
            <p>{t('auth.mfa.enrollHint')}</p>
            <p className="auth-field">
              <span>{t('auth.mfa.secret')}</span>
              <code>{pending.totpSecret}</code>
            </p>
            <p className="auth-field">
              <span>{t('auth.mfa.uri')}</span>
              <code className="auth-long-code">{pending.otpauthUri}</code>
            </p>
          </>
        ) : (
          <p>{t('auth.mfa.verifyHint')}</p>
        )}
        {!enrolling && canUseRecovery ? (
          <button
            type="button"
            className="auth-link"
            onClick={() => setMethod(method === 'totp' ? 'recovery_code' : 'totp')}
          >
            {method === 'totp' ? t('auth.mfa.useRecovery') : t('auth.mfa.useTotp')}
          </button>
        ) : null}
        <label className="auth-field">
          <span>{method === 'totp' ? t('auth.mfa.code') : t('auth.mfa.recoveryCode')}</span>
          <input
            value={code}
            onChange={changeHandler(setCode)}
            inputMode={method === 'totp' ? 'numeric' : 'text'}
            autoComplete="one-time-code"
            required
          />
        </label>
        <div className="auth-actions">
          <button type="button" onClick={onCancel} disabled={busy}>
            {t('auth.common.back')}
          </button>
          <button type="submit" disabled={busy}>
            {t('auth.mfa.verify')}
          </button>
        </div>
      </form>
    </section>
  )
}

export interface HomePageProps {
  readonly session: AuthSession
  readonly onLogout: () => void
  readonly onExpired: () => void
}

/** Signed-in account page: sessions, credential change, recovery codes and OIDC links. */
export function HomePage({ session, onLogout, onExpired }: HomePageProps) {
  const t = useTranslation()
  const format = useFormat()
  const [sessions, setSessions] = useState<readonly SessionInfo[]>([])
  const [links, setLinks] = useState<readonly LinkedIdentity[]>([])
  const [providers, setProviders] = useState<readonly OidcProviderSummary[]>([])
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [linkPassword, setLinkPassword] = useState('')
  const [codes, setCodes] = useState<readonly string[]>([])
  const [message, setMessage] = useState('')
  const [error, setError] = useState<ErrorCodeState>(null)
  const [busy, setBusy] = useState(false)

  const handle = async (action: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    try {
      await action()
    } catch (caught) {
      if (caught instanceof AuthApiError && caught.status === 401) {
        onExpired()
        return
      }
      setError(errorCode(caught))
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => {
    let cancelled = false
    void (async () => {
      try {
        const [sessionsResult, linksResult, providersResult] = await Promise.all([
          authApi.listSessions(),
          authApi.listLinks(),
          authApi.listProviders(),
        ])
        if (cancelled) return
        setSessions(sessionsResult.items)
        setLinks(linksResult.items)
        setProviders(providersResult.items)
      } catch (caught) {
        if (cancelled) return
        if (caught instanceof AuthApiError && caught.status === 401) {
          onExpired()
          return
        }
        setError(errorCode(caught))
      }
    })()
    return () => {
      cancelled = true
    }
  }, [onExpired])

  const logout = () =>
    handle(async () => {
      await authApi.logout()
      onLogout()
    })

  const revoke = (sessionId: string) =>
    handle(async () => {
      await authApi.revokeSession(sessionId)
      const result = await authApi.listSessions()
      setSessions(result.items)
    })

  const changePassword = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    void handle(async () => {
      await authApi.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      })
      setCurrentPassword('')
      setNewPassword('')
      setMessage(t('auth.home.passwordChanged'))
    })
  }

  const regenerate = () =>
    handle(async () => {
      const result = await authApi.regenerateRecoveryCodes()
      setCodes(result.recovery_codes)
    })

  const unlink = (identityId: string) =>
    handle(async () => {
      await authApi.unlink(identityId)
      const result = await authApi.listLinks()
      setLinks(result.items)
    })

  const link = (providerId: string) =>
    handle(async () => {
      const result = await authApi.beginOidc(providerId, {
        password: linkPassword,
        redirect_after: '/account',
      })
      window.location.assign(result.authorization_url)
    })

  const linkedProviderIds = new Set(links.map((identity) => identity.provider_id))
  const unlinkedProviders = providers.filter((provider) => !linkedProviderIds.has(provider.id))

  return (
    <section className="auth-page" aria-labelledby="account-title">
      <h1 id="account-title" className="auth__title">
        {t('auth.home.title')}
      </h1>
      <p>{t('auth.home.signedInAs', { username: session.user.username })}</p>
      <p>{t('auth.home.role', { role: session.user.role })}</p>
      {error === null ? null : <ErrorMessage code={error} onDismiss={() => setError(null)} />}
      {message === '' ? null : <p role="status">{message}</p>}
      <button type="button" onClick={() => void logout()} disabled={busy}>
        {t('auth.home.logout')}
      </button>

      <h2>{t('auth.home.sessions')}</h2>
      {sessions.length === 0 ? (
        <p className="auth-hint">{t('auth.home.noSessions')}</p>
      ) : (
        <ul className="auth-list">
          {sessions.map((item) => (
            <li key={item.id}>
              <span>{format.dateTime(new Date(item.created_at))}</span>
              {item.current ? <strong>{t('auth.home.current')}</strong> : null}
              {item.current ? null : (
                <button type="button" disabled={busy} onClick={() => void revoke(item.id)}>
                  {t('auth.home.revoke')}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}

      <h2>{t('auth.home.changePassword')}</h2>
      <form className="auth-form" onSubmit={changePassword}>
        <label className="auth-field">
          <span>{t('auth.home.currentPassword')}</span>
          <input
            type="password"
            value={currentPassword}
            onChange={changeHandler(setCurrentPassword)}
            autoComplete="current-password"
            required
          />
        </label>
        <label className="auth-field">
          <span>{t('auth.home.newPassword')}</span>
          <input
            type="password"
            value={newPassword}
            onChange={changeHandler(setNewPassword)}
            autoComplete="new-password"
            minLength={16}
            required
          />
        </label>
        <button type="submit" disabled={busy}>
          {t('auth.home.updatePassword')}
        </button>
      </form>

      <h2>{t('auth.home.recovery')}</h2>
      <button type="button" disabled={busy} onClick={() => void regenerate()}>
        {t('auth.home.regenerate')}
      </button>
      {codes.length === 0 ? null : codeList(codes)}

      <h2>{t('auth.home.links')}</h2>
      {links.length === 0 ? (
        <p className="auth-hint">{t('auth.home.noLinks')}</p>
      ) : (
        <ul className="auth-list">
          {links.map((identity) => (
            <li key={identity.id}>
              <span>{identity.provider_display_name ?? identity.issuer}</span>
              <button type="button" disabled={busy} onClick={() => void unlink(identity.id)}>
                {t('auth.home.unlink')}
              </button>
            </li>
          ))}
        </ul>
      )}
      {unlinkedProviders.length === 0 ? null : (
        <div className="auth-form">
          <label className="auth-field">
            <span>{t('auth.home.linkPassword')}</span>
            <input
              type="password"
              value={linkPassword}
              onChange={changeHandler(setLinkPassword)}
              autoComplete="current-password"
            />
          </label>
          <div className="auth-actions">
            {unlinkedProviders.map((provider) => (
              <button
                key={provider.id}
                type="button"
                disabled={busy || linkPassword === ''}
                onClick={() => void link(provider.id)}
              >
                {t('auth.home.link', { provider: provider.display_name })}
              </button>
            ))}
          </div>
        </div>
      )}
    </section>
  )
}
