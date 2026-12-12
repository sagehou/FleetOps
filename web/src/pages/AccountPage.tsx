/**
 * Account route.
 *
 * The shell owns navigation and the read-only summary on Settings; this page owns the
 * security-sensitive actions (sessions, credential change, recovery codes and identity links)
 * and always re-reads the auth session so its CSRF token is current.
 */

import { useEffect, useState } from 'react'

import type { AuthSession } from '../api/schema.gen.js'
import { useSession } from '../app/sessionContext'
import { AuthApiError, authApi } from '../auth/api'
import { HomePage } from '../auth/pages'
import { ErrorMessage, useTranslation } from '../i18n'

/** Renders the signed-in account security page. */
export function AccountPage() {
  const t = useTranslation()
  const session = useSession()
  const reload = session.reload
  const [current, setCurrent] = useState<AuthSession | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    void (async () => {
      try {
        const next = await authApi.session()
        if (!cancelled) setCurrent(next)
      } catch (caught) {
        if (cancelled) return
        if (caught instanceof AuthApiError && caught.status === 401) {
          reload()
          return
        }
        setError('unknown')
      }
    })()
    return () => {
      cancelled = true
    }
  }, [reload])

  if (error !== null) return <ErrorMessage code={error} />
  if (current === null) return <p className="auth-page">{t('auth.common.loading')}</p>
  return <HomePage session={current} onLogout={reload} onExpired={reload} />
}
