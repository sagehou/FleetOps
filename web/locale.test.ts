/**
 * Tests for the client-side locale and time zone negotiation rules.
 *
 * The point of these tests is the priority order and the independence of the two preferences,
 * not browser behaviour: no real browser or system locale is involved.
 */

import { describe, expect, it } from 'vitest'

import {
  FALLBACK_LOCALE,
  canonicalizeLocale,
  isExplicitLocale,
  isSupportedLocale,
  isWellFormedLocalePreference,
  isWellFormedTimeZonePreference,
  localeOnlyPatch,
  resolveLocale,
  timeZoneOnlyPatch,
  validatePreferencePatch,
} from './locale'

const SUPPORTED = ['zh-CN', 'en-US']

describe('canonicalizeLocale', () => {
  it('maps equivalent spellings to one value', () => {
    expect(canonicalizeLocale('zh-cn')).toBe('zh-CN')
    expect(canonicalizeLocale('ZH-CN')).toBe('zh-CN')
    expect(canonicalizeLocale('en-us')).toBe('en-US')
    expect(canonicalizeLocale('zh-Hant-TW')).toBe('zh-Hant-TW')
  })
})

describe('isWellFormedLocalePreference', () => {
  it('accepts auto and structurally valid BCP-47 tags only', () => {
    expect(isWellFormedLocalePreference('auto')).toBe(true)
    expect(isWellFormedLocalePreference('zh-CN')).toBe(true)
    expect(isWellFormedLocalePreference('zh_CN')).toBe(false)
    expect(isWellFormedLocalePreference('')).toBe(false)
  })

  it('treats a language-only tag as structurally valid but unsupported', () => {
    // `fr` is valid BCP-47; whether it is supported is a separate check.
    expect(isWellFormedLocalePreference('fr')).toBe(true)
    expect(isSupportedLocale('fr', SUPPORTED)).toBe(false)
  })
})

describe('isWellFormedTimeZonePreference', () => {
  it('accepts auto and structurally valid IANA identifiers only', () => {
    expect(isWellFormedTimeZonePreference('auto')).toBe(true)
    expect(isWellFormedTimeZonePreference('Etc/UTC')).toBe(true)
    expect(isWellFormedTimeZonePreference('America/New_York')).toBe(true)
    expect(isWellFormedTimeZonePreference('')).toBe(false)
    expect(isWellFormedTimeZonePreference('/UTC')).toBe(false)
    expect(isWellFormedTimeZonePreference('Asia/')).toBe(false)
  })
})

describe('isSupportedLocale', () => {
  it('matches case-insensitively', () => {
    expect(isSupportedLocale('zh-cn', SUPPORTED)).toBe(true)
    expect(isSupportedLocale('EN-US', SUPPORTED)).toBe(true)
    expect(isSupportedLocale('fr-FR', SUPPORTED)).toBe(false)
  })
})

describe('resolveLocale', () => {
  it('gives an explicit selection priority over everything else', () => {
    expect(
      resolveLocale({
        explicit: 'zh-CN',
        profile: 'en-US',
        accepted: ['en-US'],
        supported: SUPPORTED,
      }),
    ).toBe('zh-CN')
  })

  it('falls back to the saved profile preference before browser languages', () => {
    expect(
      resolveLocale({ profile: 'zh-CN', accepted: ['en-US', 'en-GB'], supported: SUPPORTED }),
    ).toBe('zh-CN')
  })

  it('uses browser languages when nothing is saved', () => {
    expect(
      resolveLocale({
        profile: 'auto',
        accepted: ['fr-FR', 'zh-CN', 'en-US'],
        supported: SUPPORTED,
      }),
    ).toBe('zh-CN')
  })

  it('ignores Accept-Language quality weights', () => {
    expect(resolveLocale({ accepted: ['fr-FR;q=0.9', 'zh-CN;q=0.8'], supported: SUPPORTED })).toBe(
      'zh-CN',
    )
  })

  it('falls back to en-US when nothing matches', () => {
    expect(resolveLocale({ accepted: ['fr-FR', 'de-DE'], supported: SUPPORTED })).toBe(
      FALLBACK_LOCALE,
    )
    expect(resolveLocale({ supported: SUPPORTED })).toBe(FALLBACK_LOCALE)
  })

  it('ignores a stale local selection for a removed locale instead of throwing', () => {
    expect(resolveLocale({ explicit: 'ja-JP', accepted: ['zh-CN'], supported: SUPPORTED })).toBe(
      'zh-CN',
    )
  })
})

describe('isExplicitLocale', () => {
  it('distinguishes a saved choice from automatic detection', () => {
    expect(isExplicitLocale({ preferred_locale: 'auto' })).toBe(false)
    expect(isExplicitLocale({ preferred_locale: 'zh-CN' })).toBe(true)
  })
})

describe('validatePreferencePatch', () => {
  it('reports unsupported values separately from malformed ones', () => {
    expect(validatePreferencePatch({ preferred_locale: 'fr-FR' }, SUPPORTED)).toEqual([
      { field: 'preferred_locale', code: 'unsupported_value' },
    ])
    expect(validatePreferencePatch({ preferred_locale: 'en_US' }, SUPPORTED)).toEqual([
      { field: 'preferred_locale', code: 'invalid_format' },
    ])
    expect(validatePreferencePatch({ timezone: 'Asia/' }, SUPPORTED)).toEqual([
      { field: 'timezone', code: 'invalid_format' },
    ])
    expect(
      validatePreferencePatch({ preferred_locale: 'zh-CN', timezone: 'Asia/Shanghai' }, SUPPORTED),
    ).toEqual([])
  })
})

describe('single-field patches', () => {
  it('never carry the sibling preference', () => {
    // This is what keeps the two preferences independent: a patch for one field must not send a
    // stale copy of the other, which would silently overwrite a newer server-side value.
    expect(Object.keys(localeOnlyPatch('zh-CN'))).toEqual(['preferred_locale'])
    expect(Object.keys(timeZoneOnlyPatch('Asia/Shanghai'))).toEqual(['timezone'])
  })
})
