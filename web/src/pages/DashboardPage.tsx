/**
 * Dashboard route placeholder.
 *
 * Issue #12 owns the real dashboard. This page proves the route, layout and page-title
 * integration without pre-implementing the feature.
 */

import { Page } from '../components/Page'
import { EmptyState, useTranslation } from '../i18n'

/** Renders the dashboard placeholder. */
export function DashboardPage() {
  const t = useTranslation()

  return (
    <Page title={t('nav.dashboard')}>
      <EmptyState className="empty-state" message={t('pages.placeholder.body')} />
    </Page>
  )
}
