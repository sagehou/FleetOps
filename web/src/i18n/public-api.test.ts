/**
 * The public API surface.
 *
 * Issue #6, #8, #12 and #13 import from this directory and nothing deeper. This test fails if an
 * export disappears, which turns "please do not break the consumers" into a check: it also
 * imports the barrel, so a re-export that no longer resolves is caught here rather than in a
 * feature branch.
 */

import { describe, expect, it } from 'vitest'

import * as i18n from './index'

describe('public i18n API', () => {
  it('exports the provider and hooks', () => {
    expect(typeof i18n.LocaleProvider).toBe('function')
    expect(typeof i18n.useLocale).toBe('function')
    expect(typeof i18n.useTranslation).toBe('function')
    expect(typeof i18n.useFormat).toBe('function')
  })

  it('exports the shared components', () => {
    expect(typeof i18n.LanguagePicker).toBe('function')
    expect(typeof i18n.ErrorMessage).toBe('function')
    expect(typeof i18n.EmptyState).toBe('function')
  })

  it('exports the catalog registry and the canonical catalog', () => {
    expect(Object.keys(i18n.CATALOGS)).toEqual(['en-US', 'zh-CN'])
    expect(i18n.SUPPORTED_LOCALES).toEqual(['en-US', 'zh-CN'])
    expect(i18n.CANONICAL_MESSAGES).toBe(i18n.CATALOGS['en-US'].messages)
    expect(i18n.findCatalog('zh-CN')?.metadata.tag).toBe('zh-CN')
    expect(i18n.supportedLocales()).toHaveLength(2)
  })

  it('exports formatting and translation helpers for non-React callers', () => {
    expect(typeof i18n.createFormatters).toBe('function')
    expect(typeof i18n.detectTimeZone).toBe('function')
    expect(typeof i18n.createTranslator).toBe('function')
    expect(typeof i18n.lookupMessage).toBe('function')
    expect(i18n.detectTimeZone()).not.toBe('')
  })

  it('exports preference handling so a non-React surface can reuse the rules', () => {
    expect(typeof i18n.resolveSessionLocale).toBe('function')
    expect(typeof i18n.profileMergePatch).toBe('function')
    expect(typeof i18n.readLocalPreference).toBe('function')
    expect(typeof i18n.writeLocalPreference).toBe('function')
    expect(typeof i18n.selectionValue).toBe('function')
    expect(typeof i18n.browserLanguages).toBe('function')
    expect(typeof i18n.defaultLocaleStorage).toBe('function')
    expect(typeof i18n.isAutoPreference).toBe('function')
    expect(typeof i18n.preferenceValue).toBe('function')
    expect(i18n.LOCALE_STORAGE_KEY).toBe('fleetops.locale')
  })
})
