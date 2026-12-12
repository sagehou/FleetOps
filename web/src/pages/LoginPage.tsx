/**
 * Login route placeholder.
 *
 * Issue #8 replaces the body with the real native login and optional OIDC entry points. The
 * route itself is owned by the shell so an unauthenticated session lands somewhere stable.
 */

import { AuthLayout } from '../components/AuthLayout'
import { useTranslation } from '../i18n'

/** Renders the login placeholder. */
export function LoginPage() {
  const t = useTranslation()

  return (
    <AuthLayout title={t('pages.login.title')}>
      <p className="auth__body">{t('pages.login.body')}</p>
    </AuthLayout>
  )
}
