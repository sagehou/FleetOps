import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { App } from './App'
import type { ApiClient } from './api/client'
import type { SessionGateway, SessionState } from './api/session'
import type { Profile } from './api/schema.gen.js'
import { LOCALE_STORAGE_KEY, type LocaleStorage } from './i18n'
import { createMockApiClient, makeNode } from './test/fixtures'
import { createMemoryHistory } from './router/history'
import { THEME_STORAGE_KEY, type ThemeStorage } from './theme/theme'

const profile: Profile = {
  user_id: 'user-1',
  username: 'admin',
  display_name: 'Administrator',
  locale_settings: { preferred_locale: 'en-US', timezone: 'UTC', time_format: 'h24' },
  mfa_enrolled: true,
  created_at: '2026-01-02T03:04:05Z',
  updated_at: '2026-01-03T04:05:06Z',
}

const authenticated: SessionState = { kind: 'authenticated', profile }
const anonymous: SessionState = { kind: 'anonymous' }
const setupRequired: SessionState = { kind: 'setup_required' }

function memoryLocaleStorage(): LocaleStorage & { read(key: string): string | null } {
  const data = new Map<string, string>()
  return {
    read: (key) => data.get(key) ?? null,
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, value)
    },
    removeItem: (key) => {
      data.delete(key)
    },
  }
}

function memoryThemeStorage(): ThemeStorage & { read(): string | undefined } {
  const data = new Map<string, string>()
  return {
    read: () => data.get(THEME_STORAGE_KEY),
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, value)
    },
  }
}

interface RenderAppOptions {
  readonly state?: SessionState
  readonly path?: string
  readonly gateway?: SessionGateway
  readonly apiClient?: ApiClient
  readonly localeStorage?: LocaleStorage | null
  readonly themeStorage?: ThemeStorage | null
  readonly acceptedLanguages?: readonly string[]
}

function defaultApiClient(): ApiClient {
  return createMockApiClient({
    GET: {
      '/nodes': () => ({ items: [makeNode()], page_info: {} }),
      '/node-groups': () => ({ items: [], page_info: {} }),
      '/agents': () => ({ items: [], page_info: {} }),
      '/events': () => ({ items: [], page_info: {} }),
      '/tasks': () => ({ items: [], page_info: {} }),
      '/collection-policies': () => ({ items: [], page_info: {} }),
    },
  })
}

function renderApp(options: RenderAppOptions = {}) {
  const history = createMemoryHistory(options.path ?? '/')
  const gateway: SessionGateway = options.gateway ?? {
    load: () => Promise.resolve(options.state ?? authenticated),
  }

  const result = render(
    <App
      sessionGateway={gateway}
      apiClient={options.apiClient ?? defaultApiClient()}
      history={history}
      localeStorage={options.localeStorage === undefined ? null : options.localeStorage}
      themeStorage={options.themeStorage === undefined ? null : options.themeStorage}
      acceptedLanguages={options.acceptedLanguages ?? ['en-US']}
    />,
  )

  return { history, result }
}

afterEach(() => {
  document.documentElement.lang = ''
  document.documentElement.dir = ''
  document.documentElement.removeAttribute('data-theme')
  document.documentElement.style.removeProperty('color-scheme')
  document.title = ''
})

describe('App setup and authentication gates', () => {
  it('routes an uninitialized instance to /setup instead of a login failure', async () => {
    const { history } = renderApp({ state: setupRequired, path: '/' })

    expect(await screen.findByRole('heading', { name: 'Initial setup' })).toBeInTheDocument()
    expect(history.location().pathname).toBe('/setup')
    await waitFor(() => {
      expect(document.title).toBe('Initial setup · FleetOps')
    })
  })

  it('keeps /setup when setup is required', async () => {
    const { history } = renderApp({ state: setupRequired, path: '/setup' })

    expect(await screen.findByRole('heading', { name: 'Initial setup' })).toBeInTheDocument()
    expect(history.location().pathname).toBe('/setup')
  })

  it('sends an initialized, signed-out session to /login', async () => {
    const { history } = renderApp({ state: anonymous, path: '/nodes' })

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    expect(history.location().pathname).toBe('/login')
  })

  it('moves an authenticated session out of the login route', async () => {
    const { history } = renderApp({ path: '/login' })

    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
    expect(history.location().pathname).toBe('/')
  })

  it('shows a localized boot error and retries the session load', async () => {
    const load = vi.fn<SessionGateway['load']>()
    load.mockRejectedValueOnce(new Error('control plane unavailable'))
    load.mockResolvedValueOnce(authenticated)

    renderApp({ gateway: { load } })

    expect(
      await screen.findByRole('heading', { name: 'The console could not start.' }),
    ).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))

    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
    expect(load).toHaveBeenCalledTimes(2)
  })

  it('announces the loading state while the boot request is pending', async () => {
    let resolveSession: (state: SessionState) => void = () => undefined
    const pending = new Promise<SessionState>((resolve) => {
      resolveSession = resolve
    })

    renderApp({ gateway: { load: () => pending } })

    expect(screen.getByRole('status')).toHaveTextContent('Loading…')
    await act(async () => {
      resolveSession(authenticated)
      await pending
    })
    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
  })
})

describe('App shell', () => {
  it('renders the navigation and route-title integration', async () => {
    const { history } = renderApp({ path: '/' })

    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
    expect(screen.getByTestId('app-shell')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Nodes' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Tasks' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Collection Policies' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Settings' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Dashboard' })).toHaveAttribute('aria-current', 'page')
    await waitFor(() => {
      expect(document.title).toBe('Dashboard · FleetOps')
    })

    fireEvent.click(screen.getByRole('link', { name: 'Nodes' }))
    expect(await screen.findByRole('heading', { name: 'Nodes' })).toBeInTheDocument()
    expect(history.location().pathname).toBe('/nodes')
    expect(screen.getByRole('link', { name: 'Nodes' })).toHaveAttribute('aria-current', 'page')
  })

  it.each([
    ['/nodes', 'Nodes'],
    ['/tasks', 'Tasks'],
    ['/collection-policies', 'Collection Policies'],
  ])('renders the %s smoke route', async (path, title) => {
    renderApp({ path })

    expect(await screen.findByRole('heading', { name: title })).toBeInTheDocument()
  })

  it('renders a real not-found page inside the shell', async () => {
    const { history } = renderApp({ path: '/missing' })

    expect(await screen.findByRole('heading', { name: 'Page not found' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Back to dashboard' }))
    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
    expect(history.location().pathname).toBe('/')
  })

  it('opens the command palette via keyboard shortcut and navigates', async () => {
    const { history } = renderApp({ path: '/' })

    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
    fireEvent.keyDown(window, { key: 'k', metaKey: true })
    const dialog = screen.getByRole('dialog', { name: 'Open command palette' })
    expect(dialog).toBeInTheDocument()

    fireEvent.click(within(dialog).getByText('Tasks'))
    expect(await screen.findByRole('heading', { name: 'Tasks' })).toBeInTheDocument()
    expect(history.location().pathname).toBe('/tasks')
  })
})

describe('App locale integration', () => {
  it('merges the pre-login choice only into the first account', async () => {
    const storage = memoryLocaleStorage()
    const saveLocale = vi.fn(() => Promise.resolve())
    const state: SessionState = { kind: 'authenticated', profile, saveLocale }
    window.sessionStorage.setItem(LOCALE_STORAGE_KEY, 'zh-CN')
    const first = renderApp({ path: '/settings', state, localeStorage: storage })
    expect(await screen.findByRole('heading', { name: '设置' })).toBeInTheDocument()
    expect(saveLocale).toHaveBeenCalledExactlyOnceWith('zh-CN')
    expect(window.sessionStorage.getItem(LOCALE_STORAGE_KEY)).toBeNull()
    first.result.unmount()

    storage.setItem(LOCALE_STORAGE_KEY, 'zh-CN')
    const next = { ...state, profile: { ...profile, user_id: 'user-2' } }
    renderApp({ path: '/settings', state: next, localeStorage: storage })
    expect(await screen.findByRole('heading', { name: 'Settings' })).toBeInTheDocument()
    expect(saveLocale).toHaveBeenCalledTimes(1)
    fireEvent.change(screen.getByLabelText('Language'), { target: { value: 'auto' } })
    expect(saveLocale).toHaveBeenLastCalledWith('auto')
    expect(storage.read(LOCALE_STORAGE_KEY)).toBe('auto')
    expect(window.sessionStorage.getItem(LOCALE_STORAGE_KEY)).toBeNull()
  })

  it('switches the whole shell to zh-CN from Settings', async () => {
    const localeStorage = memoryLocaleStorage()
    renderApp({ path: '/settings', localeStorage })

    expect(await screen.findByRole('heading', { name: 'Settings' })).toBeInTheDocument()
    const picker = screen.getByLabelText('Language')
    fireEvent.change(picker, { target: { value: 'zh-CN' } })

    expect(await screen.findByRole('heading', { name: '设置' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: '节点' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: '任务' })).toBeInTheDocument()
    expect(localeStorage.read(LOCALE_STORAGE_KEY)).toBe('zh-CN')
    await waitFor(() => {
      expect(document.documentElement.lang).toBe('zh-CN')
    })
    await waitFor(() => {
      expect(document.title).toBe('设置 · FleetOps')
    })
  })

  it('falls back to en-US for an unsupported browser locale', async () => {
    const autoProfile: Profile = {
      ...profile,
      locale_settings: { ...profile.locale_settings, preferred_locale: 'auto' },
    }
    renderApp({
      state: { kind: 'authenticated', profile: autoProfile },
      acceptedLanguages: ['de-DE', 'fr-FR'],
    })

    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
    await waitFor(() => {
      expect(document.documentElement.lang).toBe('en-US')
    })
  })

  it('renders the settings account summary with formatters and status conventions', async () => {
    renderApp({ path: '/settings' })

    expect(await screen.findByRole('heading', { name: 'Settings' })).toBeInTheDocument()
    expect(screen.getByText('admin')).toBeInTheDocument()
    expect(screen.getByText('Enrolled')).toBeInTheDocument()
    expect(screen.getByText('Member since')).toBeInTheDocument()
    expect(screen.getByLabelText('Language')).toBeInTheDocument()
  })
})

describe('App theme integration', () => {
  it('applies and persists an explicit theme choice', async () => {
    const themeStorage = memoryThemeStorage()
    renderApp({ themeStorage })

    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Theme'), { target: { value: 'dark' } })

    await waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe('dark')
    })
    expect(themeStorage.read()).toBe('dark')
  })
})
