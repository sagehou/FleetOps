/**
 * The console-shell adapter for the authentication flow.
 *
 * The shell decides whether `/setup` or `/login` is allowed; this component provides the
 * shared auth panel and language picker, then lets {@link AuthApp} own the form and MFA state.
 * A successful login or setup reloads the shell's session gateway instead of rendering the
 * standalone account page, so routing always has one source of truth.
 */

import { useSession } from '../app/sessionContext'
import { LanguagePicker, useTranslation } from '../i18n'
import { AuthApp } from './AuthApp'

/** Props for {@link AuthRoute}. */
export interface AuthRouteProps {
  readonly mode: 'setup' | 'login'
}

/** Renders the setup or sign-in flow inside the shell's auth panel. */
export function AuthRoute({ mode }: AuthRouteProps) {
  const t = useTranslation()
  const session = useSession()

  return (
    <div className="auth">
      <main id="main-content" className="auth__panel">
        <p className="auth__brand">{t('app.name')}</p>
        <div className="auth__language">
          <LanguagePicker />
        </div>
        <AuthApp mode={mode} onAuthenticated={session.reload} onSetupComplete={session.reload} />
      </main>
    </div>
  )
}
