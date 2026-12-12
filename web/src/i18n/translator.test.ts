/**
 * Translator tests.
 *
 * These cover the three things a translation service must never get wrong: falling back instead
 * of showing nothing, selecting a plural form the locale actually uses, and refusing to render a
 * sentence that is missing an argument without saying so.
 */

import { describe, expect, it, vi } from 'vitest'

import { messages as enUSMessages } from './catalog/locales/en-US'
import { messages as zhCNMessages } from './catalog/locales/zh-CN'
import type { Catalog, Translator } from './catalog/types'

/** The canonical key space every translator instance is typed against. */
type AppCatalog = typeof enUSMessages
import { createFormatters } from './format'
import {
  consoleReporter,
  createTranslator,
  isPluralMessage,
  lookupMessage,
  reportsToConsole,
  type TranslationReport,
} from './translator'

/** Builds a translator for one locale with an explicit report sink. */
function translatorFor(
  locale: 'en-US' | 'zh-CN',
  messages: Catalog = locale === 'en-US' ? enUSMessages : zhCNMessages,
): { t: Translator<AppCatalog>; reports: TranslationReport[] } {
  const reports: TranslationReport[] = []
  const t = createTranslator<AppCatalog>({
    locale,
    messages,
    fallback: enUSMessages,
    formatters: createFormatters({ locale, timeZone: 'UTC' }),
    onReport: (report) => reports.push(report),
  })
  return { t, reports }
}

describe('createTranslator', () => {
  it('renders a plain message in the active locale', () => {
    expect(translatorFor('en-US').t('common.retry')).toBe('Retry')
    expect(translatorFor('zh-CN').t('common.retry')).toBe('重试')
  })

  it('interpolates a string argument', () => {
    expect(translatorFor('en-US').t('common.requestId', { requestId: 'req-1' })).toBe(
      'Request ID: req-1',
    )
    expect(translatorFor('zh-CN').t('common.requestId', { requestId: 'req-1' })).toBe(
      '请求 ID：req-1',
    )
  })

  it('formats numeric arguments with the active locale', () => {
    expect(translatorFor('en-US').t('locale.picker.available', { count: 2 })).toBe(
      '2 languages available',
    )
    expect(translatorFor('zh-CN').t('locale.picker.available', { count: 2 })).toBe(
      '共 2 种可用语言',
    )
  })

  it('selects the en-US one form for a count of one', () => {
    expect(translatorFor('en-US').t('locale.picker.available', { count: 1 })).toBe(
      '1 language available',
    )
  })

  it('falls back to the other form when the locale has no category for the count', () => {
    // zh-CN declares only `other`; the CLDR rule never selects `one`, so a count of 1 must not
    // fall through to an English "language" fragment.
    const { t, reports } = translatorFor('zh-CN')
    expect(t('locale.picker.available', { count: 1 })).toBe('共 1 种可用语言')
    expect(reports).toEqual([])
  })

  it('falls back to other when the active catalog lacks the selected category', () => {
    // en-US selects `one` for a count of 1; a catalog that only has `other` must still render a
    // complete sentence instead of an empty string.
    const partial: Catalog = {
      locale: { picker: { available: { other: '{count, number} languages' } } },
    }
    const { t } = translatorFor('en-US', partial)
    expect(t('locale.picker.available', { count: 1 })).toBe('1 languages')
  })

  it('falls back to the canonical catalog for a key the locale lacks', () => {
    const partial: Catalog = { common: { retry: 'Erneut versuchen' } }
    const { t, reports } = translatorFor('en-US', partial)
    expect(t('common.retry')).toBe('Erneut versuchen')
    expect(t('common.dismiss')).toBe('Dismiss')
    expect(reports).toEqual([])
  })

  it('reports a key that exists in no catalog and renders the key itself', () => {
    const { t, reports } = translatorFor('en-US')
    const untyped = t as unknown as (key: string) => string
    expect(untyped('common.nope')).toBe('common.nope')
    expect(reports).toEqual([{ problem: 'missing_key', key: 'common.nope', locale: 'en-US' }])
  })

  it('reports a namespace used as a leaf', () => {
    const { t, reports } = translatorFor('en-US')
    const untyped = t as unknown as (key: string) => string
    expect(untyped('common')).toBe('common')
    expect(reports[0]?.problem).toBe('missing_key')
  })

  it('reports a missing argument but still renders the rest', () => {
    const { t, reports } = translatorFor('en-US')
    const untyped = t as unknown as (key: string, params?: Record<string, unknown>) => string
    expect(untyped('common.requestId')).toBe('Request ID: {requestId}')
    expect(reports).toEqual([
      {
        problem: 'missing_parameter',
        key: 'common.requestId',
        locale: 'en-US',
        detail: ['requestId'],
      },
    ])
  })

  it('reports a missing plural count and renders the other form', () => {
    const { t, reports } = translatorFor('en-US')
    const untyped = t as unknown as (key: string, params?: Record<string, unknown>) => string
    expect(untyped('locale.picker.available')).toBe('{count, number} languages available')
    expect(reports.map((report) => report.problem)).toEqual([
      'missing_plural_count',
      'missing_parameter',
    ])
  })

  it('matches the contract plural rules for both locales', () => {
    const enFormats = createFormatters({ locale: 'en-US' })
    const zhFormats = createFormatters({ locale: 'zh-CN' })
    expect(enFormats.plural(1)).toBe('one')
    expect(enFormats.plural(2)).toBe('other')
    expect(zhFormats.plural(1)).toBe('other')
  })
})

describe('lookupMessage', () => {
  it('walks a dotted path', () => {
    expect(lookupMessage(enUSMessages, 'common.retry')).toBe('Retry')
  })

  it('returns undefined for a path through a leaf', () => {
    expect(lookupMessage(enUSMessages, 'common.retry.deeper')).toBeUndefined()
  })

  it('returns undefined for an unknown segment', () => {
    expect(lookupMessage(enUSMessages, 'common.nope')).toBeUndefined()
  })
})

describe('isPluralMessage', () => {
  it('recognizes a plural message', () => {
    expect(isPluralMessage({ one: 'a', other: 'b' })).toBe(true)
  })

  it('rejects a plain string, null, a namespace and an invalid other', () => {
    expect(isPluralMessage('text')).toBe(false)
    expect(isPluralMessage(null)).toBe(false)
    expect(isPluralMessage({ nested: { other: 'x' } })).toBe(false)
    expect(isPluralMessage({ other: 1 })).toBe(false)
  })
})

describe('reporting', () => {
  it('reports to the console by default in test builds', () => {
    expect(reportsToConsole()).toBe(true)
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    consoleReporter({ problem: 'missing_key', key: 'common.nope', locale: 'en-US' })
    expect(warn).toHaveBeenCalledWith('[i18n] missing_key: common.nope [en-US]')
    consoleReporter({
      problem: 'missing_parameter',
      key: 'common.requestId',
      locale: 'en-US',
      detail: ['requestId'],
    })
    expect(warn).toHaveBeenLastCalledWith(
      '[i18n] missing_parameter: common.requestId [en-US] (requestId)',
    )
  })

  it('stays silent by default in a production build', () => {
    vi.stubEnv('DEV', false)
    vi.stubEnv('MODE', 'production')
    try {
      expect(reportsToConsole()).toBe(false)
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
      const t = createTranslator<AppCatalog>({
        locale: 'en-US',
        messages: {},
        fallback: enUSMessages,
      })
      const untyped = t as unknown as (key: string) => string
      // A production build renders the key but does not spam the console: CI is what guarantees
      // the key exists, so a report here would only be noise for the reader.
      expect(untyped('common.nope')).toBe('common.nope')
      expect(warn).not.toHaveBeenCalled()
    } finally {
      vi.unstubAllEnvs()
    }
  })

  it('warns through the default reporter when no sink is injected', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const t = createTranslator<AppCatalog>({
      locale: 'en-US',
      messages: {},
      fallback: enUSMessages,
    })
    const untyped = t as unknown as (key: string) => string
    untyped('common.nope')
    expect(warn).toHaveBeenCalled()
  })
})
