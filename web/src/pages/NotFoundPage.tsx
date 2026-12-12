/**
 * Not-found route.
 *
 * A signed-in user who mistypes a URL gets a real page with the shared empty-state action
 * instead of a blank shell or a hard reload.
 */

import { Page } from '../components/Page'
import { EmptyState, useTranslation } from '../i18n'
import { useRouter } from '../router/context'

/** Renders the not-found page. */
export function NotFoundPage() {
  const t = useTranslation()
  const { navigate } = useRouter()

  return (
    <Page title={t('pages.notFound.title')}>
      <EmptyState
        className="empty-state"
        message={t('pages.notFound.body')}
        actionLabel={t('pages.notFound.back')}
        onAction={() => {
          navigate('/')
        }}
      />
    </Page>
  )
}
