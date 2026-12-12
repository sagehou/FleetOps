/**
 * Collection Policies route placeholder.
 *
 * Issue #11/#12 own policy editing; the shell reserves the navigation entry and route so the
 * feature can be added without changing the layout.
 */

import { Page } from '../components/Page'
import { EmptyState, useTranslation } from '../i18n'

/** Renders the collection policies placeholder. */
export function CollectionPoliciesPage() {
  const t = useTranslation()

  return (
    <Page title={t('nav.collectionPolicies')}>
      <EmptyState className="empty-state" message={t('pages.placeholder.body')} />
    </Page>
  )
}
