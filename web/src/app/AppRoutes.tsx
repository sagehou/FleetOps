/**
 * Route resolution and the boot-state gate.
 *
 * The order is deliberate: load the session, redirect before rendering anything that assumes
 * an authenticated account, then render the matched page under the shell or auth layout. The
 * document title follows the same route table as the sidebar, so both stay translated.
 */

import { useEffect } from 'react'

import { AppShell } from '../components/AppShell'
import { LoadingState } from '../components/LoadingState'
import { ErrorMessage, useTranslation } from '../i18n'
import { NotFoundPage } from '../pages/NotFoundPage'
import { matchRoute } from '../routes'
import { useRouter } from '../router/context'
import { resolveRedirect } from './guards'
import { useSession } from './sessionContext'

function BootScreen() {
  const t = useTranslation()

  return (
    <main id="main-content" className="boot">
      <LoadingState label={t('shell.loading')} />
    </main>
  )
}

function BootError({ onRetry }: { readonly onRetry: () => void }) {
  const t = useTranslation()

  return (
    <main id="main-content" className="boot boot--error">
      <h1 className="boot__title">{t('shell.loadFailed')}</h1>
      <ErrorMessage code="dependency_unavailable" onRetry={onRetry} />
    </main>
  )
}

function Redirect({ to }: { readonly to: string }) {
  const { navigate } = useRouter()

  useEffect(() => {
    navigate(to, { replace: true })
  }, [navigate, to])

  return <BootScreen />
}

/** Renders the current route once the boot state is known. */
export function AppRoutes() {
  const t = useTranslation()
  const { location } = useRouter()
  const session = useSession()
  const match = matchRoute(location.pathname)
  const titleKey = match === null ? 'pages.notFound.title' : match.route.labelKey

  useEffect(() => {
    document.title = t('app.documentTitle', { page: t(titleKey) })
  }, [t, titleKey])

  if (session.status === 'loading') return <BootScreen />
  if (session.status === 'error') return <BootError onRetry={session.reload} />

  const redirect = resolveRedirect(location.pathname, session.session)
  if (redirect !== null) return <Redirect to={redirect} />

  if (match === null) {
    return (
      <AppShell>
        <NotFoundPage />
      </AppShell>
    )
  }

  const Component = match.route.element
  const element = <Component key={location.pathname} params={match.params} />
  if (match.route.layout === 'auth') return element

  return <AppShell>{element}</AppShell>
}
