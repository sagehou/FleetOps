/**
 * A standard console page.
 *
 * Every route renders exactly one `h1`, and the page owns the main content landmark. Header
 * actions are optional and already translated by the caller, which keeps layout components
 * free of feature copy.
 */

import type { ReactNode } from 'react'

/** Props for {@link Page}. */
export interface PageProps {
  readonly title: string
  readonly description?: string
  readonly actions?: ReactNode
  readonly children: ReactNode
}

/** Renders a page header and its content. */
export function Page({ title, description, actions, children }: PageProps) {
  return (
    <section className="page" aria-labelledby="page-title">
      <header className="page__header">
        <div className="page__heading">
          <h1 id="page-title" className="page__title">
            {title}
          </h1>
          {description === undefined ? null : <p className="page__description">{description}</p>}
        </div>
        {actions === undefined ? null : <div className="page__actions">{actions}</div>}
      </header>
      {children}
    </section>
  )
}
