/**
 * Preference, resolution and persistence tests.
 *
 * These pin the four-level priority order and the two properties that are easy to regress: the
 * device choice survives a reload, and no locale operation ever reads or writes a time zone.
 */

import { describe, expect, it, vi } from 'vitest'

import { FALLBACK_LOCALE, LOCALE_AUTO, TIME_ZONE_AUTO } from '../api/locale'
import {
  LOCALE_STORAGE_KEY,
  browserLanguages,
  defaultLocaleStorage,
  isAutoPreference,
  preferenceValue,
  profileMergePatch,
  readLocalPreference,
  resolveSessionLocale,
  selectionValue,
  writeLocalPreference,
  type LocaleStorage,
} from './preferences'

const SUPPORTED = ['en-US', 'zh-CN']

/** An in-memory Storage with a failure switch. */
function fakeStorage(
  initial: Record<string, string> = {},
): LocaleStorage & { dump(): Record<string, string> } {
  const data = new Map(Object.entries(initial))
  return {
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, value)
    },
    removeItem: (key) => {
      data.delete(key)
    },
    dump: () => Object.fromEntries(data),
  }
}

describe('readLocalPreference', () => {
  it('returns unset when nothing is stored', () => {
    expect(readLocalPreference(fakeStorage(), SUPPORTED)).toEqual({ kind: 'unset' })
  })

  it('returns unset when storage is unavailable', () => {
    expect(readLocalPreference(null, SUPPORTED)).toEqual({ kind: 'unset' })
    expect(readLocalPreference(undefined, SUPPORTED)).toEqual({ kind: 'unset' })
  })

  it('reads an explicit auto choice', () => {
    expect(
      readLocalPreference(fakeStorage({ [LOCALE_STORAGE_KEY]: LOCALE_AUTO }), SUPPORTED),
    ).toEqual({
      kind: 'auto',
    })
  })

  it('canonicalizes a stored tag', () => {
    expect(readLocalPreference(fakeStorage({ [LOCALE_STORAGE_KEY]: 'zh-cn' }), SUPPORTED)).toEqual({
      kind: 'tag',
      tag: 'zh-CN',
    })
  })

  it('treats a tag the instance no longer supports as unset', () => {
    // An administrator removed a catalog; a stale local value must not pin the UI to a language
    // the instance cannot render.
    expect(readLocalPreference(fakeStorage({ [LOCALE_STORAGE_KEY]: 'de-DE' }), SUPPORTED)).toEqual({
      kind: 'unset',
    })
  })

  it('treats a throwing storage as unset', () => {
    const storage: LocaleStorage = {
      getItem: () => {
        throw new DOMException('denied', 'SecurityError')
      },
      setItem: vi.fn(),
      removeItem: vi.fn(),
    }
    expect(readLocalPreference(storage, SUPPORTED)).toEqual({ kind: 'unset' })
  })
})

describe('writeLocalPreference', () => {
  it('stores the choice under the documented key', () => {
    const storage = fakeStorage()
    writeLocalPreference(storage, 'zh-CN')
    expect(storage.dump()).toEqual({ [LOCALE_STORAGE_KEY]: 'zh-CN' })
  })

  it('stores auto explicitly so it is distinguishable from never having chosen', () => {
    const storage = fakeStorage()
    writeLocalPreference(storage, LOCALE_AUTO)
    expect(storage.dump()).toEqual({ [LOCALE_STORAGE_KEY]: LOCALE_AUTO })
  })

  it('swallows a storage failure', () => {
    const storage: LocaleStorage = {
      getItem: () => null,
      setItem: () => {
        throw new DOMException('full', 'QuotaExceededError')
      },
      removeItem: vi.fn(),
    }
    expect(() => {
      writeLocalPreference(storage, 'zh-CN')
    }).not.toThrow()
    expect(() => {
      writeLocalPreference(null, 'zh-CN')
    }).not.toThrow()
  })

  it('never writes a time zone key', () => {
    const storage = fakeStorage()
    writeLocalPreference(storage, 'zh-CN')
    expect(Object.keys(storage.dump())).toEqual([LOCALE_STORAGE_KEY])
    expect(storage.dump()[LOCALE_STORAGE_KEY]).not.toBe(TIME_ZONE_AUTO)
  })
})

describe('resolveSessionLocale', () => {
  it('prefers the explicit device choice over everything else', () => {
    expect(
      resolveSessionLocale({
        preference: { kind: 'tag', tag: 'zh-CN' },
        profile: 'en-US',
        accepted: ['en-US'],
        supported: SUPPORTED,
      }),
    ).toBe('zh-CN')
  })

  it('uses the profile preference when the device has no choice', () => {
    expect(
      resolveSessionLocale({
        preference: { kind: 'unset' },
        profile: 'zh-CN',
        accepted: ['en-US'],
        supported: SUPPORTED,
      }),
    ).toBe('zh-CN')
  })

  it('uses the browser preference when neither device nor profile chose', () => {
    expect(
      resolveSessionLocale({
        preference: { kind: 'unset' },
        profile: LOCALE_AUTO,
        accepted: ['fr-FR', 'zh-CN', 'en-US'],
        supported: SUPPORTED,
      }),
    ).toBe('zh-CN')
  })

  it('falls back to en-US when nothing supported matches', () => {
    expect(
      resolveSessionLocale({
        preference: { kind: 'unset' },
        accepted: ['de-DE', 'fr-FR'],
        supported: SUPPORTED,
      }),
    ).toBe(FALLBACK_LOCALE)
  })

  it('re-detects immediately after the user asks for automatic', () => {
    // The account still holds zh-CN; the explicit `auto` must win without waiting for the
    // profile update to round-trip, otherwise the picker would appear not to work.
    expect(
      resolveSessionLocale({
        preference: { kind: 'auto' },
        profile: 'zh-CN',
        accepted: ['en-US'],
        supported: SUPPORTED,
      }),
    ).toBe('en-US')
  })

  it('follows a saved auto profile into browser detection', () => {
    expect(
      resolveSessionLocale({
        preference: { kind: 'unset' },
        profile: LOCALE_AUTO,
        accepted: ['zh-CN'],
        supported: SUPPORTED,
      }),
    ).toBe('zh-CN')
  })

  it('handles an empty supported list and unset accepted list', () => {
    expect(resolveSessionLocale({ preference: { kind: 'unset' }, supported: [] })).toBe(
      FALLBACK_LOCALE,
    )
  })

  it('ignores a device tag the instance no longer supports', () => {
    expect(
      resolveSessionLocale({
        preference: { kind: 'tag', tag: 'de-DE' },
        accepted: ['en-US'],
        supported: SUPPORTED,
      }),
    ).toBe('en-US')
  })
})

describe('selectionValue', () => {
  it('shows a device tag while the device has one', () => {
    expect(selectionValue({ kind: 'tag', tag: 'zh-CN' }, 'en-US', SUPPORTED)).toBe('zh-CN')
  })

  it('shows automatic after an explicit automatic choice', () => {
    expect(selectionValue({ kind: 'auto' }, 'zh-CN', SUPPORTED)).toBe(LOCALE_AUTO)
  })

  it('shows the account preference before the device has chosen', () => {
    expect(selectionValue({ kind: 'unset' }, 'zh-CN', SUPPORTED)).toBe('zh-CN')
  })

  it('shows automatic when the account preference is absent, auto or unsupported', () => {
    expect(selectionValue({ kind: 'unset' }, null, SUPPORTED)).toBe(LOCALE_AUTO)
    expect(selectionValue({ kind: 'unset' }, undefined, SUPPORTED)).toBe(LOCALE_AUTO)
    expect(selectionValue({ kind: 'unset' }, LOCALE_AUTO, SUPPORTED)).toBe(LOCALE_AUTO)
    expect(selectionValue({ kind: 'unset' }, 'de-DE', SUPPORTED)).toBe(LOCALE_AUTO)
  })

  it('canonicalizes the account preference it displays', () => {
    expect(selectionValue({ kind: 'unset' }, 'ZH-cn', SUPPORTED)).toBe('zh-CN')
  })
})

describe('preference helpers', () => {
  it('reports auto for both unset and explicit auto', () => {
    expect(isAutoPreference({ kind: 'unset' })).toBe(true)
    expect(isAutoPreference({ kind: 'auto' })).toBe(true)
    expect(isAutoPreference({ kind: 'tag', tag: 'zh-CN' })).toBe(false)
  })

  it('maps the preference onto the picker value', () => {
    expect(preferenceValue({ kind: 'unset' })).toBe(LOCALE_AUTO)
    expect(preferenceValue({ kind: 'auto' })).toBe(LOCALE_AUTO)
    expect(preferenceValue({ kind: 'tag', tag: 'zh-CN' })).toBe('zh-CN')
  })
})

describe('profileMergePatch', () => {
  it('merges a pre-login choice into an account that has none', () => {
    expect(profileMergePatch({ kind: 'tag', tag: 'zh-CN' }, LOCALE_AUTO)).toEqual({
      preferred_locale: 'zh-CN',
    })
  })

  it('merges an explicit auto choice', () => {
    expect(profileMergePatch({ kind: 'auto' }, 'zh-CN')).toEqual({ preferred_locale: LOCALE_AUTO })
  })

  it('does nothing when the device never chose', () => {
    expect(profileMergePatch({ kind: 'unset' }, 'zh-CN')).toBeNull()
  })

  it('does nothing when the account already matches', () => {
    expect(profileMergePatch({ kind: 'tag', tag: 'zh-CN' }, 'zh-cn')).toBeNull()
  })

  it('does nothing when both are automatic', () => {
    expect(profileMergePatch({ kind: 'auto' }, LOCALE_AUTO)).toBeNull()
  })

  it('sends preferred_locale only, so a merge cannot overwrite the time zone', () => {
    const patch = profileMergePatch({ kind: 'tag', tag: 'zh-CN' }, null)
    expect(patch).toEqual({ preferred_locale: 'zh-CN' })
    expect(Object.keys(patch ?? {})).not.toContain('timezone')
  })
})

describe('browserLanguages', () => {
  it('returns the ordered language list', () => {
    expect(browserLanguages({ languages: ['zh-CN', 'en-US'], language: 'zh-CN' })).toEqual([
      'zh-CN',
      'en-US',
    ])
  })

  it('falls back to the single language', () => {
    expect(browserLanguages({ languages: [], language: 'en-US' })).toEqual(['en-US'])
  })

  it('returns an empty list when the runtime has no navigator', () => {
    const original = globalThis.navigator
    Object.defineProperty(globalThis, 'navigator', { value: undefined, configurable: true })
    try {
      expect(browserLanguages()).toEqual([])
    } finally {
      Object.defineProperty(globalThis, 'navigator', { value: original, configurable: true })
    }
  })

  it('returns an empty list when the language is empty', () => {
    expect(browserLanguages({ languages: [], language: '' })).toEqual([])
  })

  it('reads the real navigator by default', () => {
    expect(Array.isArray(browserLanguages())).toBe(true)
  })
})

describe('defaultLocaleStorage', () => {
  it('returns the browser localStorage in a DOM environment', () => {
    expect(defaultLocaleStorage()).toBe(window.localStorage)
  })

  it('returns null when access throws', () => {
    const descriptor = Object.getOwnPropertyDescriptor(window, 'localStorage')
    Object.defineProperty(window, 'localStorage', {
      configurable: true,
      get: () => {
        throw new DOMException('denied', 'SecurityError')
      },
    })
    try {
      expect(defaultLocaleStorage()).toBeNull()
    } finally {
      if (descriptor === undefined) {
        Reflect.deleteProperty(window, 'localStorage')
      } else {
        Object.defineProperty(window, 'localStorage', descriptor)
      }
    }
  })
})
