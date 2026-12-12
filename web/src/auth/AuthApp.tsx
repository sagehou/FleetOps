import { useCallback, useEffect, useState } from 'react'

import type { AuthSession, MfaMethod } from '../api/schema.gen.js'
import { useTranslation } from '../i18n'
import { authApi, clearSessionState } from './api'
import { HomePage, LoginPage, MfaPage, SetupPage } from './pages'
import type { AuthView, PendingMfa } from './types'

const MFA_STORAGE_KEY = 'fleetops.mfa'

function readStoredPending(): PendingMfa | null {
  try {
    const raw = window.sessionStorage.getItem(MFA_STORAGE_KEY)
    if (raw === null) return null
    const parsed: unknown = JSON.parse(raw)
    if (typeof parsed !== 'object' || parsed === null) return null
    const candidate = parsed as Partial<PendingMfa>
    if (typeof candidate.challengeId !== 'string' || candidate.challengeId === '') return null
    const nextStep = candidate.nextStep === 'mfa_enroll' ? 'mfa_enroll' : 'mfa_verify'
    const methods: readonly MfaMethod[] = Array.isArray(candidate.methods)
      ? candidate.methods.filter(
          (method): method is MfaMethod => method === 'totp' || method === 'recovery_code',
        )
      : ['totp', 'recovery_code']
    return {
      challengeId: candidate.challengeId,
      nextStep,
      methods,
      ...(typeof candidate.totpSecret === 'string' ? { totpSecret: candidate.totpSecret } : {}),
      ...(typeof candidate.otpauthUri === 'string' ? { otpauthUri: candidate.otpauthUri } : {}),
      ...(typeof candidate.next === 'string' ? { next: candidate.next } : {}),
    }
  } catch {
    return null
  }
}

function storePending(pending: PendingMfa | null): void {
  try {
    if (pending === null) {
      window.sessionStorage.removeItem(MFA_STORAGE_KEY)
    } else {
      window.sessionStorage.setItem(MFA_STORAGE_KEY, JSON.stringify(pending))
    }
  } catch {
    // Storage can be unavailable in a hardened browser; the in-memory state still works.
  }
}

/** Reads the fragment an OIDC redirect uses. It never reaches the server or a log. */
function readFragmentPending(): PendingMfa | null {
  const fragment = window.location.hash.replace(/^#/, '')
  if (fragment === '') return null
  const params = new URLSearchParams(fragment)
  const challengeId = params.get('challenge')
  if (challengeId === null || challengeId === '') return null
  const nextStep = params.get('next_step') === 'mfa_enroll' ? 'mfa_enroll' : 'mfa_verify'
  const totpSecret = params.get('secret')
  const otpauthUri = params.get('uri')
  const next = params.get('next')
  const methods: readonly MfaMethod[] = ['totp', 'recovery_code']
  return {
    challengeId,
    nextStep,
    methods,
    ...(totpSecret === null ? {} : { totpSecret }),
    ...(otpauthUri === null ? {} : { otpauthUri }),
    ...(next === null ? {} : { next }),
  }
}

function replacePath(path: string): void {
  window.history.replaceState({}, '', path)
}

const SAFE_DESTINATION = /^\/(?!\/)[^\r\n\\]*$/

function destination(pending: PendingMfa | null): string {
  const requested = pending?.next ?? '/'
  return SAFE_DESTINATION.test(requested) ? requested : '/'
}

/** Props for {@link AuthApp}. */
export interface AuthAppProps {
  /**
   * `auto` probes the instance (standalone use). `setup` and `login` are used by the console
   * shell, whose session gateway has already decided the route; probing again would race it.
   */
  readonly mode?: 'auto' | 'setup' | 'login' | undefined
  /** Called after a successful login/MFA instead of rendering the standalone account page. */
  readonly onAuthenticated?: (() => void) | undefined
  /** Called after setup completion instead of switching the local view to login. */
  readonly onSetupComplete?: (() => void) | undefined
}

/** The authentication shell. It is mounted inside the LocaleProvider by `App` or `AuthRoute`. */
export function AuthApp({ mode = 'auto', onAuthenticated, onSetupComplete }: AuthAppProps = {}) {
  const t = useTranslation()
  const [view, setView] = useState<AuthView>(
    mode === 'setup' ? 'setup' : mode === 'login' ? 'login' : 'loading',
  )
  const [session, setSession] = useState<AuthSession | null>(null)
  const [pending, setPending] = useState<PendingMfa | null>(null)

  useEffect(() => {
    if (mode !== 'auto') return
    let cancelled = false
    void (async () => {
      try {
        const status = await authApi.setupStatus()
        if (cancelled) return
        if (status.setup_required) {
          replacePath('/setup')
          setView('setup')
          return
        }
        const fromFragment = readFragmentPending()
        if (fromFragment !== null) {
          replacePath('/login')
          storePending(fromFragment)
          setPending(fromFragment)
          setView('mfa')
          return
        }
        const stored = readStoredPending()
        if (stored !== null) {
          setPending(stored)
          setView('mfa')
          return
        }
        try {
          const current = await authApi.session()
          if (cancelled) return
          setSession(current)
          setView('home')
        } catch {
          if (cancelled) return
          replacePath('/login')
          setView('login')
        }
      } catch {
        if (cancelled) return
        setView('login')
      }
    })()
    return () => {
      cancelled = true
    }
  }, [mode])

  const handleSetupDone = useCallback(() => {
    replacePath('/login')
    if (onSetupComplete !== undefined) {
      onSetupComplete()
      return
    }
    setView('login')
  }, [onSetupComplete])

  const handlePending = useCallback((next: PendingMfa) => {
    storePending(next)
    setPending(next)
    replacePath('/login')
    setView('mfa')
  }, [])

  useEffect(() => {
    if (mode === 'setup') {
      setView('setup')
      return
    }
    if (mode !== 'login') return
    const stored = readFragmentPending() ?? readStoredPending()
    if (stored !== null) {
      handlePending(stored)
      return
    }
    replacePath('/login')
    setView('login')
  }, [handlePending, mode])

  const handleSession = useCallback(
    (next: AuthSession) => {
      storePending(null)
      setPending(null)
      if (onAuthenticated !== undefined) {
        onAuthenticated()
        return
      }
      const target = destination(pending)
      setSession(next)
      replacePath(target)
      setView('home')
    },
    [onAuthenticated, pending],
  )

  const handleLogout = useCallback(() => {
    clearSessionState()
    setSession(null)
    replacePath('/login')
    setView('login')
  }, [])

  const handleExpired = useCallback(() => {
    clearSessionState()
    setSession(null)
    storePending(null)
    setPending(null)
    replacePath('/login')
    setView('login')
  }, [])

  if (view === 'loading') {
    return <p className="auth-page">{t('auth.common.loading')}</p>
  }
  if (view === 'setup') {
    return <SetupPage onDone={handleSetupDone} />
  }
  if (view === 'mfa' && pending !== null) {
    return <MfaPage pending={pending} onSession={handleSession} onCancel={handleExpired} />
  }
  if (view === 'home' && session !== null) {
    return <HomePage session={session} onLogout={handleLogout} onExpired={handleExpired} />
  }
  return <LoginPage onPending={handlePending} />
}
