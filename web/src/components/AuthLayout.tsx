/**
 * The unauthenticated layout used by `/setup` and `/login`.
 *
 * It is intentionally a single narrow panel: Issue #8 replaces the placeholder body with the
 * real wizard/form but keeps the same route and shell integration.
 */

import type { ReactNode } from 'react'

import { LanguagePicker, useTranslation } from '../i18n'

/** Props for {@link AuthLayout}. */
export interface AuthLayoutProps {
  readonly title: string
  readonly children: ReactNode
}

/** Renders the centered authentication panel. */
export function AuthLayout({ title, children }: AuthLayoutProps) {
  const t = useTranslation()

  return (
    <div className="auth">
      <main id="main-content" className="auth__panel" aria-labelledby="page-title">
        <p className="auth__brand">{t('app.name')}</p>
        <h1 id="page-title" className="auth__title">
          {title}
        </h1>
        <div className="auth__language">
          <LanguagePicker />
        </div>
        {children}
      </main>
    </div>
  )
}
