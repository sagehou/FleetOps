/**
 * The authenticated console layout.
 *
 * Navigation comes from the same route table the router matches, grouped into clear domain
 * sections with a 52px header rail aligned 1:1 with the topbar. Global `⌘K` / `Ctrl+K` / `/`
 * opens the shared command palette.
 */

import { useEffect, useState, type ReactNode } from 'react'

import { useSession } from '../app/sessionContext'
import { useTranslation } from '../i18n'
import { NAV_ITEMS, type RouteDefinition } from '../routes'
import { Link } from '../router/Link'
import { useRouter } from '../router/context'
import { isActivePath } from '../router/path'
import { CommandPalette } from './CommandPalette'
import { ThemeSelect } from './ThemeSelect'

/** Props for {@link AppShell}. */
export interface AppShellProps {
  readonly children: ReactNode
}

function NavIcon({ path }: { readonly path: string }) {
  switch (path) {
    case '/':
      return (
        <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
          <rect x="3" y="3" width="7" height="7" rx="1" />
          <rect x="14" y="3" width="7" height="7" rx="1" />
          <rect x="3" y="14" width="7" height="7" rx="1" />
          <rect x="14" y="14" width="7" height="7" rx="1" />
        </svg>
      )
    case '/nodes':
      return (
        <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
          <rect x="3" y="4" width="18" height="7" rx="1.5" />
          <rect x="3" y="13" width="18" height="7" rx="1.5" />
          <path d="M7 7.5h.01M7 16.5h.01" />
        </svg>
      )
    case '/tasks':
      return (
        <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M10 6h10M10 12h10M10 18h10" />
          <path d="M3.5 6l1.5 1.5L7.5 5M3.5 12l1.5 1.5L7.5 11M3.5 18l1.5 1.5L7.5 17" />
        </svg>
      )
    case '/collection-policies':
      return (
        <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12" />
          <circle cx="16" cy="6" r="2" />
          <circle cx="10" cy="12" r="2" />
          <circle cx="18" cy="18" r="2" />
        </svg>
      )
    case '/mcp-clients':
      return (
        <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
          <rect x="4" y="8" width="16" height="12" rx="3" />
          <path d="M12 4v4M9 13v1M15 13v1M2 14v2M22 14v2" />
        </svg>
      )
    case '/settings':
      return (
        <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M12 2.5l8.2 4.75v9.5L12 21.5l-8.2-4.75v-9.5z" />
          <circle cx="12" cy="12" r="3" />
        </svg>
      )
    default:
      return (
        <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
          <circle cx="12" cy="8" r="4" />
          <path d="M4 20a8 8 0 0 1 16 0" />
        </svg>
      )
  }
}

interface NavGroupSpec {
  readonly id: string
  readonly headingKey?:
    'navGroup.fleet' | 'navGroup.operations' | 'navGroup.governance' | 'navGroup.system'
  readonly paths: readonly string[]
}

const NAV_GROUPS: readonly NavGroupSpec[] = [
  { id: 'overview', paths: ['/'] },
  { id: 'fleet', headingKey: 'navGroup.fleet', paths: ['/nodes'] },
  { id: 'operations', headingKey: 'navGroup.operations', paths: ['/tasks'] },
  { id: 'governance', headingKey: 'navGroup.governance', paths: ['/collection-policies'] },
  { id: 'system', headingKey: 'navGroup.system', paths: ['/mcp-clients', '/settings', '/account'] },
]

function initialsOf(name: string): string {
  const trimmed = name.trim()
  if (trimmed === '') return 'FO'
  return trimmed.slice(0, 2).toUpperCase()
}

/** Renders the persistent chrome around a page. */
export function AppShell({ children }: AppShellProps) {
  const t = useTranslation()
  const { location } = useRouter()
  const session = useSession()
  const [cmdkOpen, setCmdkOpen] = useState(false)

  const profile =
    session.status === 'ready' && session.session.kind === 'authenticated'
      ? session.session.profile
      : null

  const byPath = new Map<string, RouteDefinition>(NAV_ITEMS.map((item) => [item.path, item]))

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.defaultPrevented || event.isComposing || cmdkOpen) return
      if (document.querySelector('[aria-modal="true"], dialog[open]') !== null) return
      const target = document.activeElement
      const editing =
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        target instanceof HTMLSelectElement ||
        (target instanceof HTMLElement && target.isContentEditable)
      if (editing) return
      const shortcut = (event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k'
      if (shortcut || event.key === '/') {
        event.preventDefault()
        setCmdkOpen(true)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => {
      window.removeEventListener('keydown', onKeyDown)
    }
  }, [cmdkOpen])

  return (
    <div className="shell" data-testid="app-shell">
      <a className="skip-link" href="#main-content">
        {t('app.skipToContent')}
      </a>
      <header className="shell__topbar">
        <div className="shell__brand-bar">
          <Link className="shell__brand" to="/">
            <span className="shell__brand-mark" aria-hidden="true">
              <svg className="icon" viewBox="0 0 24 24">
                <path d="M4 7l8-4 8 4-8 4z" />
                <path d="M4 12l8 4 8-4M4 17l8 4 8-4" />
              </svg>
            </span>
            {t('app.name')}
          </Link>
        </div>
        <div className="shell__topbar-bar">
          <button
            type="button"
            className="shell__cmd-btn"
            aria-label={t('command.trigger')}
            aria-haspopup="dialog"
            onClick={() => {
              setCmdkOpen(true)
            }}
          >
            <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
              <circle cx="11" cy="11" r="7" />
              <path d="M20 20l-3.5-3.5" />
            </svg>
            <span>{t('command.trigger')}</span>
            <span className="kbd">{t('command.shortcut')}</span>
          </button>
          <div className="shell__topbar-actions">
            <ThemeSelect />
            {profile === null ? null : (
              <Link
                className="shell__avatar"
                to="/account"
                aria-label={profile.display_name || profile.username}
              >
                {initialsOf(profile.display_name || profile.username)}
              </Link>
            )}
          </div>
        </div>
      </header>
      <aside className="shell__sidebar">
        <nav className="shell__nav" aria-label={t('app.primaryNavigation')}>
          {NAV_GROUPS.map((group) => {
            const items = group.paths
              .map((path) => byPath.get(path))
              .filter((item): item is RouteDefinition => item !== undefined)
            if (items.length === 0) return null
            return (
              <div key={group.id} className="shell__nav-group">
                {group.headingKey === undefined ? null : (
                  <div className="shell__nav-heading">{t(group.headingKey)}</div>
                )}
                <ul className="shell__nav-list">
                  {items.map((item) => {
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
                          <NavIcon path={item.path} />
                          <span>{t(item.labelKey)}</span>
                        </Link>
                      </li>
                    )
                  })}
                </ul>
              </div>
            )
          })}
        </nav>
      </aside>
      <main id="main-content" className="shell__main">
        {children}
      </main>
      <CommandPalette
        open={cmdkOpen}
        onClose={() => {
          setCmdkOpen(false)
        }}
      />
    </div>
  )
}
