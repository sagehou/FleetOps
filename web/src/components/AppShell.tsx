/**
 * The authenticated console layout.
 *
 * Navigation comes from the same route table the router matches, so a page cannot be
 * reachable without a nav entry or appear in the nav without a route. The layout is
 * responsive: the sidebar becomes a wrapping header on narrow screens, and content never
 * relies on horizontal scrolling.
 */

import type { ReactNode } from 'react'

import { useTranslation } from '../i18n'
import { NAV_ITEMS } from '../routes'
import { Link } from '../router/Link'
import { useRouter } from '../router/context'
import { isActivePath } from '../router/path'
import { ThemeSelect } from './ThemeSelect'

/** Props for {@link AppShell}. */
export interface AppShellProps {
  readonly children: ReactNode
}

/** Renders the persistent chrome around a page. */
export function AppShell({ children }: AppShellProps) {
  const t = useTranslation()
  const { location } = useRouter()

  return (
    <div className="shell" data-testid="app-shell">
      <a className="skip-link" href="#main-content">
        {t('app.skipToContent')}
      </a>
      <aside className="shell__sidebar">
        <Link className="shell__brand" to="/">
          {t('app.name')}
        </Link>
        <nav className="shell__nav" aria-label={t('app.primaryNavigation')}>
          <ul className="shell__nav-list">
            {NAV_ITEMS.map((item) => {
              const active = isActivePath(location.pathname, item.path)
              return (
                <li key={item.path} className="shell__nav-item">
                  <Link
                    className={
                      active ? 'shell__nav-link shell__nav-link--active' : 'shell__nav-link'
                    }
                    to={item.path}
                    aria-current={active ? 'page' : undefined}
                  >
                    {t(item.labelKey)}
                  </Link>
                </li>
              )
            })}
          </ul>
        </nav>
      </aside>
      <div className="shell__body">
        <header className="shell__topbar">
          <ThemeSelect />
        </header>
        <main id="main-content" className="shell__main">
          {children}
        </main>
      </div>
    </div>
  )
}
