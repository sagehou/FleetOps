/**
 * Tasks route placeholder.
 *
 * Issue #12/#20 own the task list and lifecycle UI; the shell only reserves the route.
 */

import { Page } from '../components/Page'
import { EmptyState, useTranslation } from '../i18n'

/** Renders the tasks placeholder. */
export function TasksPage() {
  const t = useTranslation()

  return (
    <Page title={t('nav.tasks')}>
      <EmptyState className="empty-state" message={t('pages.placeholder.body')} />
    </Page>
  )
}
