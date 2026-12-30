/**
 * Console composition root.
 *
 * The provider order is intentional:
 *   - `ThemeProvider` needs no translations and owns the document palette.
 *   - `SessionProvider` loads the one boot fact the routes depend on.
 *   - `LocaleProvider` receives the signed-in profile's language and time zone once known,
 *     but is mounted immediately so the boot screen is translated too.
 *   - `ErrorBoundary` sits inside the localized providers so recovery copy is in the reader's
 *     language.
 *   - `Router` owns navigation for the whole tree.
 *
 * Feature pages consume these contexts; they never create another language, theme or session
 * store.
 */

import { useMemo } from 'react'
import { Toaster } from 'sonner'

import { ApiProvider } from './api/ApiProvider'
import { createApiClient, type ApiClient } from './api/client'
import { createHttpSessionGateway, type SessionGateway } from './api/session'
import { AppRoutes } from './app/AppRoutes'
import { SessionProvider } from './app/SessionProvider'
import { useAccountLocale } from './app/useAccountLocale'
import { useSession } from './app/sessionContext'
import { ErrorBoundary } from './components/ErrorBoundary'
import { LocaleProvider, useTranslation, type LocaleStorage } from './i18n'
import { Router } from './router/Router'
import { createBrowserHistory, type AppHistory } from './router/history'
import { ThemeProvider } from './theme/ThemeProvider'
import { useTheme } from './theme/context'
import type { ThemeStorage } from './theme/theme'

const defaultApiClient = createApiClient()
const defaultSessionGateway = createHttpSessionGateway(defaultApiClient)

/** Browser history is a singleton: StrictMode may render the root twice, but there is one URL. */
let browserHistory: AppHistory | null = null
function defaultBrowserHistory(): AppHistory {
  browserHistory ??= createBrowserHistory()
  return browserHistory
}

/** Props for {@link App}; tests inject the history, boot state and storage. */
export interface AppProps {
  readonly sessionGateway?: SessionGateway | undefined
  readonly apiClient?: ApiClient | undefined
  readonly history?: AppHistory | undefined
  readonly localeStorage?: LocaleStorage | null | undefined
  readonly themeStorage?: ThemeStorage | null | undefined
  readonly acceptedLanguages?: readonly string[] | undefined
}

function Notifications() {
  const { resolved } = useTheme()
  const t = useTranslation()
  return (
    <Toaster
      position="bottom-right"
      theme={resolved}
      customAriaLabel={t('command.notifications')}
      toastOptions={{ closeButtonAriaLabel: t('common.close') }}
      closeButton
    />
  )
}

interface LocalizedAppProps {
  readonly history: AppHistory
  readonly localeStorage: LocaleStorage | null | undefined
  readonly acceptedLanguages: readonly string[] | undefined
}

function LocalizedApp({ history, localeStorage, acceptedLanguages }: LocalizedAppProps) {
  const session = useSession()
  const state = session.status === 'ready' ? session.session : null
  const locale = useAccountLocale(state, localeStorage, session.reload)
  const profile =
    session.status === 'ready' && session.session.kind === 'authenticated'
      ? session.session.profile
      : null
  const profileLocale = profile?.locale_settings.preferred_locale ?? null
  const timeZone = profile?.locale_settings.timezone
  const timeFormat = profile?.locale_settings.time_format

  const localeProps = {
    profileLocale,
    ...locale,
    ...(acceptedLanguages === undefined ? {} : { acceptedLanguages }),
    ...(timeZone === undefined ? {} : { timeZone }),
    ...(timeFormat === undefined ? {} : { timeFormat }),
  }

  return (
    <LocaleProvider preferenceScope={profile?.user_id ?? null} {...localeProps}>
      <ErrorBoundary>
        <Router history={history}>
          <AppRoutes />
        </Router>
        <Notifications />
      </ErrorBoundary>
    </LocaleProvider>
  )
}

/** Renders the console shell and its providers. */
export function App({
  sessionGateway = defaultSessionGateway,
  apiClient = defaultApiClient,
  history,
  localeStorage,
  themeStorage,
  acceptedLanguages,
}: AppProps) {
  const resolvedHistory = useMemo(() => history ?? defaultBrowserHistory(), [history])

  return (
    <ThemeProvider {...(themeStorage === undefined ? {} : { storage: themeStorage })}>
      <ApiProvider client={apiClient}>
        <SessionProvider gateway={sessionGateway}>
          <LocalizedApp
            history={resolvedHistory}
            localeStorage={localeStorage}
            acceptedLanguages={acceptedLanguages}
          />
        </SessionProvider>
      </ApiProvider>
    </ThemeProvider>
  )
}
