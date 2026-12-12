/**
 * Web Console application shell.
 *
 * The shared locale provider wraps every page; the authentication shell owns routing between the
 * setup wizard, sign-in, MFA and the account page. All user-visible text comes from the catalog —
 * no page keeps its own copy or its own translation helper.
 */
import { AuthApp } from './auth/AuthApp'
import { LanguagePicker, LocaleProvider } from './i18n'

export function App() {
  return (
    <LocaleProvider>
      <main className="app-shell" data-testid="app-shell">
        <header className="app-header">
          <LanguagePicker />
        </header>
        <div className="app-shell__frame">
          <AuthApp />
        </div>
      </main>
    </LocaleProvider>
  )
}
