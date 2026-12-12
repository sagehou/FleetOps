/**
 * Test render helper.
 *
 * Feature page tests mount the same three providers the console mounts (API, locale, router)
 * without booting the whole app. That keeps a test focused on one page while still exercising
 * the real catalog, `Intl` formatters and in-app links.
 */

import { render, type RenderResult } from '@testing-library/react'
import type { ReactElement } from 'react'

import { ApiProvider } from '../api/ApiProvider'
import type { ApiClient } from '../api/client'
import { LocaleProvider } from '../i18n'
import { Router } from '../router/Router'
import { createMemoryHistory, type AppHistory } from '../router/history'

/** Options for {@link renderWithProviders}. */
export interface ProviderOptions {
  readonly client: ApiClient
  readonly path?: string
  readonly locale?: 'en-US' | 'zh-CN'
}

/** The rendered tree plus the memory history used by navigation assertions. */
export interface ProviderRender extends RenderResult {
  readonly history: AppHistory
}

/** Renders a page with the real providers and an injected API client. */
export function renderWithProviders(
  ui: ReactElement,
  { client, path = '/', locale = 'en-US' }: ProviderOptions,
): ProviderRender {
  const history = createMemoryHistory(path)
  const result = render(
    <ApiProvider client={client}>
      <LocaleProvider
        profileLocale={locale}
        acceptedLanguages={[locale]}
        storage={null}
        timeZone="UTC"
        timeFormat="h24"
      >
        <Router history={history}>{ui}</Router>
      </LocaleProvider>
    </ApiProvider>,
  )
  return { history, ...result }
}
