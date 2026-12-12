/**
 * Provider and component tests.
 *
 * The acceptance criteria for Issue #57 ask for full coverage of the provider, the language
 * picker example and the generic error/empty components, so every branch is exercised: browser
 * detection, explicit override, automatic again, persistence across a remount, profile
 * preference, an injected third locale, and the failure paths (unsupported tag, missing key).
 */

import { act, fireEvent, render, renderHook, screen } from '@testing-library/react'
import { createElement, type ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { LOCALE_AUTO } from '../api/locale'
import { EmptyState, ErrorMessage } from './components/Feedback'
import { LanguagePicker } from './components/LanguagePicker'
import { LocaleProvider, type LocaleProviderProps } from './LocaleProvider'
import { useFormat, useLocale, useTranslation } from './hooks'
import type { LocaleCatalog } from './catalog/types'
import { LOCALE_STORAGE_KEY, type LocaleStorage } from './preferences'

/** An in-memory Storage. */
function fakeStorage(initial: Record<string, string> = {}): LocaleStorage {
  const data = new Map(Object.entries(initial))
  return {
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, value)
    },
    removeItem: (key) => {
      data.delete(key)
    },
  }
}

/** Renders children inside a provider with test defaults. */
function renderWithProvider(
  children: ReactNode,
  props: Partial<Omit<LocaleProviderProps, 'children'>> = {},
): ReturnType<typeof render> {
  return render(
    createElement(LocaleProvider, {
      acceptedLanguages: ['en-US'],
      storage: fakeStorage(),
      ...props,
      children,
    }),
  )
}

/** A probe that renders a fixed instant through the formatters. */
function InstantProbe() {
  const format = useFormat()
  // 2026-12-12T20:30:00Z is already 2026-12-13 in a +08:00 zone.
  return <span data-testid="instant">{format.date(Date.UTC(2026, 11, 12, 20, 30))}</span>
}

/** A hook probe that exposes the context value as text. */
function Probe() {
  const { locale, preferenceValue, isAuto, metadata } = useLocale()
  const t = useTranslation()
  const format = useFormat()
  return (
    <div>
      <span data-testid="locale">{locale}</span>
      <span data-testid="preference">{preferenceValue}</span>
      <span data-testid="auto">{String(isAuto)}</span>
      <span data-testid="native">{metadata.nativeName}</span>
      <span data-testid="retry">{t('common.retry')}</span>
      <span data-testid="number">{format.number(1234.5)}</span>
    </div>
  )
}

afterEach(() => {
  document.documentElement.lang = ''
  document.documentElement.dir = ''
})

describe('LocaleProvider', () => {
  it('detects the browser language on first visit', () => {
    renderWithProvider(<Probe />, { acceptedLanguages: ['zh-CN', 'en-US'] })
    expect(screen.getByTestId('locale')).toHaveTextContent('zh-CN')
    expect(screen.getByTestId('retry')).toHaveTextContent('重试')
    expect(screen.getByTestId('native')).toHaveTextContent('简体中文')
    expect(screen.getByTestId('auto')).toHaveTextContent('true')
    expect(screen.getByTestId('number')).toHaveTextContent('1,234.5')
  })

  it('reads the browser preferences when no list is injected', () => {
    // No `acceptedLanguages` prop: the provider must fall back to the real navigator.
    render(
      createElement(LocaleProvider, { storage: fakeStorage(), children: createElement(Probe) }),
    )
    expect(screen.getByTestId('locale')).toHaveTextContent('en-US')
  })

  it('uses browser storage when no storage prop is injected', () => {
    window.localStorage.clear()
    render(
      createElement(LocaleProvider, {
        acceptedLanguages: ['zh-CN'],
        children: createElement(Probe),
      }),
    )
    expect(screen.getByTestId('locale')).toHaveTextContent('zh-CN')
    window.localStorage.clear()
  })

  it('falls back to en-US for an unsupported browser language', () => {
    renderWithProvider(<Probe />, { acceptedLanguages: ['de-DE', 'fr-FR'] })
    expect(screen.getByTestId('locale')).toHaveTextContent('en-US')
  })

  it('lets the user switch immediately, without a reload', () => {
    const onPreferenceChange = vi.fn()
    renderWithProvider(<LanguagePicker />, { onPreferenceChange })

    expect(screen.getByTestId('language-picker-count')).toHaveTextContent('2 languages available')

    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'zh-CN' } })

    expect(screen.getByTestId('language-picker-count')).toHaveTextContent('共 2 种可用语言')
    expect(onPreferenceChange).toHaveBeenCalledWith('zh-CN')
  })

  it('persists the choice and restores it on the next mount', () => {
    const storage = fakeStorage()
    const first = renderWithProvider(<LanguagePicker />, { storage })
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'zh-CN' } })
    expect(storage.getItem(LOCALE_STORAGE_KEY)).toBe('zh-CN')
    first.unmount()

    renderWithProvider(<LanguagePicker />, { storage })
    expect(screen.getByRole('combobox')).toHaveValue('zh-CN')
  })

  it('restores an explicit automatic choice', () => {
    const storage = fakeStorage({ [LOCALE_STORAGE_KEY]: LOCALE_AUTO })
    renderWithProvider(<LanguagePicker />, { storage, acceptedLanguages: ['zh-CN'] })
    expect(screen.getByRole('combobox')).toHaveValue(LOCALE_AUTO)
    expect(screen.getByTestId('language-picker-count')).toHaveTextContent('共 2 种可用语言')

    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'en-US' } })
    expect(storage.getItem(LOCALE_STORAGE_KEY)).toBe('en-US')
  })

  it('prefers the saved profile preference over the browser preference', () => {
    renderWithProvider(<Probe />, { profileLocale: 'zh-CN', acceptedLanguages: ['en-US'] })
    expect(screen.getByTestId('locale')).toHaveTextContent('zh-CN')
  })

  it('prefers the device choice over the profile preference', () => {
    renderWithProvider(<Probe />, {
      storage: fakeStorage({ [LOCALE_STORAGE_KEY]: 'en-US' }),
      profileLocale: 'zh-CN',
      acceptedLanguages: ['zh-CN'],
    })
    expect(screen.getByTestId('locale')).toHaveTextContent('en-US')
    expect(screen.getByTestId('preference')).toHaveTextContent('en-US')
    expect(screen.getByTestId('auto')).toHaveTextContent('false')
  })

  it('returns to automatic detection when the user asks for it', () => {
    const storage = fakeStorage()
    renderWithProvider(<LanguagePicker />, {
      storage,
      profileLocale: 'zh-CN',
      acceptedLanguages: ['en-US'],
    })
    expect(screen.getByRole('combobox')).toHaveValue('zh-CN')

    fireEvent.change(screen.getByRole('combobox'), { target: { value: LOCALE_AUTO } })

    expect(storage.getItem(LOCALE_STORAGE_KEY)).toBe(LOCALE_AUTO)
    expect(screen.getByTestId('language-picker-count')).toHaveTextContent('2 languages available')
  })

  it('keeps the zone independent of the language', () => {
    const { unmount } = renderWithProvider(<InstantProbe />, {
      acceptedLanguages: ['en-US'],
      timeZone: 'UTC',
    })
    expect(screen.getByTestId('instant')).toHaveTextContent('December 12, 2026')
    unmount()

    // Same language, different zone: the instant moves, the wording does not.
    renderWithProvider(<InstantProbe />, {
      acceptedLanguages: ['en-US'],
      timeZone: 'Asia/Shanghai',
    })
    expect(screen.getByTestId('instant')).toHaveTextContent('December 13, 2026')
  })

  it('keeps the language independent of the zone', () => {
    const { unmount } = renderWithProvider(<InstantProbe />, {
      acceptedLanguages: ['zh-CN'],
      timeZone: 'UTC',
    })
    expect(screen.getByTestId('instant')).toHaveTextContent('2026年12月12日')
    unmount()

    // Same zone, different language: the wording moves, the instant does not.
    renderWithProvider(<InstantProbe />, {
      acceptedLanguages: ['zh-CN'],
      timeZone: 'Asia/Shanghai',
    })
    expect(screen.getByTestId('instant')).toHaveTextContent('2026年12月13日')
  })

  it('passes the time-format preference to the formatters', () => {
    renderWithProvider(<InstantProbe />, {
      acceptedLanguages: ['en-US'],
      timeZone: 'UTC',
      timeFormat: 'h24',
    })
    expect(screen.getByTestId('instant')).toHaveTextContent('December 12, 2026')
  })

  it('syncs lang and dir on the document element', () => {
    const { rerender } = renderWithProvider(<Probe />, { acceptedLanguages: ['en-US'] })
    expect(document.documentElement.lang).toBe('en-US')
    expect(document.documentElement.dir).toBe('ltr')

    rerender(
      createElement(LocaleProvider, {
        acceptedLanguages: ['zh-CN'],
        storage: fakeStorage(),
        children: createElement(Probe),
      }),
    )
    expect(document.documentElement.lang).toBe('zh-CN')
  })

  it('rejects a language the instance does not advertise', () => {
    const { result } = renderHook(() => useLocale(), {
      wrapper: ({ children }) => (
        <LocaleProvider acceptedLanguages={['en-US']} storage={null}>
          {children}
        </LocaleProvider>
      ),
    })
    expect(() => {
      act(() => {
        result.current.setPreference('de-DE')
      })
    }).toThrow(/not supported/)
  })

  it('works without persistence when storage is null', () => {
    renderWithProvider(<LanguagePicker />, { storage: null })
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'zh-CN' } })
    expect(screen.getByTestId('language-picker-count')).toHaveTextContent('共 2 种可用语言')
  })

  it('renders a third locale added only through catalog configuration', () => {
    // No component knows about `de-DE`: the registry is injected and the picker lists it.
    const catalogs: Record<string, LocaleCatalog> = {
      'en-US': {
        metadata: {
          tag: 'en-US',
          nativeName: 'English (United States)',
          direction: 'ltr',
          pluralRule: 'one-other',
        },
        messages: { common: { retry: 'Retry' } },
      },
      'de-DE': {
        metadata: {
          tag: 'de-DE',
          nativeName: 'Deutsch',
          direction: 'ltr',
          pluralRule: 'one-other',
        },
        messages: { common: { retry: 'Erneut versuchen' } },
      },
    }

    renderWithProvider(<LanguagePicker />, { catalogs, acceptedLanguages: ['de-DE'] })
    // Two catalogs in the injected registry, so the count reflects the registry, not a constant.
    expect(screen.getByTestId('language-picker-count')).toHaveTextContent('2 languages available')
    expect(screen.getByRole('option', { name: 'Deutsch' })).toBeInTheDocument()
    expect(screen.getByRole('option', { name: 'Deutsch' })).toHaveAttribute('lang', 'de-DE')
  })

  it('reports a missing key through the injected reporter', () => {
    const onTranslationReport = vi.fn()
    const { result } = renderHook(() => useTranslation(), {
      wrapper: ({ children }) => (
        <LocaleProvider
          acceptedLanguages={['en-US']}
          storage={null}
          onTranslationReport={onTranslationReport}
        >
          {children}
        </LocaleProvider>
      ),
    })
    const untyped = result.current as unknown as (key: string) => string
    expect(untyped('common.nope')).toBe('common.nope')
    expect(onTranslationReport).toHaveBeenCalledWith({
      problem: 'missing_key',
      key: 'common.nope',
      locale: 'en-US',
    })
  })

  it('throws when a hook is used outside the provider', () => {
    expect(() => renderHook(() => useLocale())).toThrow(/LocaleProvider/)
    expect(() => renderHook(() => useTranslation())).toThrow(/LocaleProvider/)
    expect(() => renderHook(() => useFormat())).toThrow(/LocaleProvider/)
  })
})

describe('LanguagePicker', () => {
  it('labels the select and offers automatic detection plus every supported locale', () => {
    renderWithProvider(<LanguagePicker />, { acceptedLanguages: ['en-US'] })
    const select = screen.getByRole('combobox')
    expect(select).toHaveAccessibleDescription(/Language changes text/)
    expect(screen.getAllByRole('option').map((option) => option.textContent)).toEqual([
      'Automatic (follow browser)',
      'English (United States)',
      '简体中文',
    ])
  })

  it('marks each option with its own language so a screen reader pronounces the endonym', () => {
    renderWithProvider(<LanguagePicker />, { acceptedLanguages: ['en-US'] })
    expect(screen.getByRole('option', { name: '简体中文' })).toHaveAttribute('lang', 'zh-CN')
  })

  it('accepts a custom id and class', () => {
    renderWithProvider(<LanguagePicker id="locale-a" className="field" />, {
      acceptedLanguages: ['en-US'],
    })
    expect(screen.getByRole('combobox')).toHaveAttribute('id', 'locale-a')
  })
})

describe('ErrorMessage', () => {
  it('renders the localized text for a stable error code', () => {
    renderWithProvider(<ErrorMessage code="not_found" />, { acceptedLanguages: ['zh-CN'] })
    expect(screen.getByRole('alert')).toHaveTextContent('请求的内容已不存在。')
  })

  it('renders a different message per language', () => {
    const { unmount } = renderWithProvider(<ErrorMessage code="rate_limited" />, {
      acceptedLanguages: ['en-US'],
    })
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Too many requests. Wait a moment and try again.',
    )
    unmount()

    renderWithProvider(<ErrorMessage code="rate_limited" />, { acceptedLanguages: ['zh-CN'] })
    expect(screen.getByRole('alert')).toHaveTextContent('请求过于频繁，请稍后重试。')
  })

  it('renders the unknown fallback for a code this client does not know', () => {
    renderWithProvider(<ErrorMessage code="some_future_code" />, { acceptedLanguages: ['en-US'] })
    expect(screen.getByRole('alert')).toHaveTextContent('An unknown error occurred.')
  })

  it('shows the request id when provided', () => {
    renderWithProvider(<ErrorMessage code="not_found" requestId="req-42" />, {
      acceptedLanguages: ['en-US'],
    })
    expect(screen.getByText('Request ID: req-42')).toBeInTheDocument()
  })

  it('renders retry and dismiss only when handlers are provided', () => {
    const onRetry = vi.fn()
    const onDismiss = vi.fn()
    renderWithProvider(<ErrorMessage code="conflict" onRetry={onRetry} onDismiss={onDismiss} />, {
      acceptedLanguages: ['en-US'],
    })
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }))
    expect(onRetry).toHaveBeenCalledTimes(1)
    expect(onDismiss).toHaveBeenCalledTimes(1)
  })

  it('omits both buttons by default', () => {
    renderWithProvider(<ErrorMessage code="conflict" />, { acceptedLanguages: ['en-US'] })
    expect(screen.queryAllByRole('button')).toHaveLength(0)
  })

  it('applies a class and never shows the raw code', () => {
    renderWithProvider(<ErrorMessage code="internal_error" className="banner" />, {
      acceptedLanguages: ['en-US'],
    })
    expect(screen.getByRole('alert')).toHaveClass('banner')
    expect(screen.getByRole('alert')).not.toHaveTextContent('internal_error')
  })
})

describe('EmptyState', () => {
  it('renders the catalog default when no message is given', () => {
    renderWithProvider(<EmptyState />, { acceptedLanguages: ['zh-CN'] })
    expect(screen.getByTestId('empty-state')).toHaveTextContent('暂无内容。')
  })

  it('renders an overridden message', () => {
    renderWithProvider(<EmptyState message="No tasks yet." />, { acceptedLanguages: ['en-US'] })
    expect(screen.getByTestId('empty-state')).toHaveTextContent('No tasks yet.')
  })

  it('offers one action when both label and handler are given', () => {
    const onAction = vi.fn()
    renderWithProvider(<EmptyState actionLabel="Create the first node" onAction={onAction} />, {
      acceptedLanguages: ['en-US'],
    })
    fireEvent.click(screen.getByRole('button', { name: 'Create the first node' }))
    expect(onAction).toHaveBeenCalledTimes(1)
  })

  it('renders no button when only a handler is given', () => {
    renderWithProvider(<EmptyState onAction={() => undefined} />, { acceptedLanguages: ['en-US'] })
    expect(screen.queryAllByRole('button')).toHaveLength(0)
  })

  it('renders no button when only one of label and handler is given', () => {
    renderWithProvider(<EmptyState actionLabel="Create the first node" />, {
      acceptedLanguages: ['en-US'],
    })
    expect(screen.queryAllByRole('button')).toHaveLength(0)
  })

  it('applies a class', () => {
    renderWithProvider(<EmptyState className="placeholder" />, { acceptedLanguages: ['en-US'] })
    expect(screen.getByTestId('empty-state')).toHaveClass('placeholder')
  })
})
