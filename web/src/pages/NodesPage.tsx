/**
 * Nodes route placeholder.
 *
 * Issue #12 replaces the body with the node list and detail views. The route is already in
 * the shared table so navigation, page title and future `/nodes/:nodeId` links stay together.
 */

import { Page } from '../components/Page'
import { EmptyState, useTranslation } from '../i18n'

/** Renders the nodes placeholder. */
export function NodesPage() {
  const t = useTranslation()

  return (
    <Page title={t('nav.nodes')}>
      <EmptyState className="empty-state" message={t('pages.placeholder.body')} />
    </Page>
  )
}
