/**
 * Setup route placeholder.
 *
 * Issue #8 replaces the body with the token-gated Setup Wizard. The shell guarantees that an
 * instance reporting `setup_required` arrives here without showing a login failure or asking
 * the operator to run a CLI command.
 */

import { AuthLayout } from '../components/AuthLayout'
import { useTranslation } from '../i18n'

/** Renders the setup placeholder. */
export function SetupPage() {
  const t = useTranslation()

  return (
    <AuthLayout title={t('pages.setup.title')}>
      <p className="auth__body">{t('pages.setup.body')}</p>
    </AuthLayout>
  )
}
