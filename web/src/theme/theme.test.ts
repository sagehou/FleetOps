import { afterEach, describe, expect, it, vi } from 'vitest'

import {
  THEME_STORAGE_KEY,
  applyTheme,
  defaultThemeStorage,
  isThemePreference,
  readThemePreference,
  resolveTheme,
  systemPrefersDark,
  watchSystemTheme,
  writeThemePreference,
  type ThemeStorage,
} from './theme'

function fakeStorage(
  initialValue: string | null = null,
): ThemeStorage & { readonly value: string | null } {
  let value = initialValue
  return {
    get value() {
      return value
    },
    getItem: (key) => (key === THEME_STORAGE_KEY ? value : null),
    setItem: (key, next) => {
      if (key === THEME_STORAGE_KEY) value = next
    },
  }
}

afterEach(() => {
  vi.unstubAllGlobals()
  document.documentElement.removeAttribute('data-theme')
  document.documentElement.style.removeProperty('color-scheme')
})

describe('theme helpers', () => {
  it('recognises only the supported preferences', () => {
    expect(isThemePreference('system')).toBe(true)
    expect(isThemePreference('light')).toBe(true)
    expect(isThemePreference('dark')).toBe(true)
    expect(isThemePreference('blue')).toBe(false)
  })

  it('reads a valid preference and falls back to system for invalid or unavailable storage', () => {
    expect(readThemePreference(fakeStorage('dark'))).toBe('dark')
    expect(readThemePreference(fakeStorage('blue'))).toBe('system')
    expect(readThemePreference(fakeStorage(null))).toBe('system')
    expect(readThemePreference(null)).toBe('system')
    expect(
      readThemePreference({
        getItem: () => {
          throw new Error('blocked')
        },
        setItem: () => undefined,
      }),
    ).toBe('system')
  })

  it('writes the preference and tolerates a blocked store', () => {
    const storage = fakeStorage()
    writeThemePreference(storage, 'dark')
    expect(storage.value).toBe('dark')

    expect(() => {
      writeThemePreference(
        {
          getItem: () => null,
          setItem: () => {
            throw new Error('full')
          },
        },
        'light',
      )
    }).not.toThrow()
    expect(() => {
      writeThemePreference(null, 'light')
    }).not.toThrow()
  })

  it('resolves the system preference against the media query result', () => {
    expect(resolveTheme('system', true)).toBe('dark')
    expect(resolveTheme('system', false)).toBe('light')
    expect(resolveTheme('light', true)).toBe('light')
    expect(resolveTheme('dark', false)).toBe('dark')
  })

  it('reads and watches the system colour scheme', () => {
    expect(systemPrefersDark({} as Window)).toBe(false)

    let change: ((event: MediaQueryListEvent) => void) | undefined
    const removeEventListener = vi.fn()
    const query = {
      matches: true,
      addEventListener: (_type: string, listener: (event: MediaQueryListEvent) => void) => {
        change = listener
      },
      removeEventListener,
    } as unknown as MediaQueryList
    const target = { matchMedia: vi.fn(() => query) } as unknown as Window
    const listener = vi.fn()

    expect(systemPrefersDark(target)).toBe(true)
    const unsubscribe = watchSystemTheme(target, listener)
    change?.({ matches: false } as MediaQueryListEvent)
    expect(listener).toHaveBeenCalledWith(false)
    unsubscribe()
    expect(removeEventListener).toHaveBeenCalled()
  })

  it('returns a no-op subscription when media queries are unavailable', () => {
    const target = {} as Window
    const unsubscribe = watchSystemTheme(target, vi.fn())
    expect(unsubscribe()).toBeUndefined()
  })

  it('applies the resolved theme to the document', () => {
    applyTheme(document, 'dark')
    expect(document.documentElement.dataset.theme).toBe('dark')
    expect(document.documentElement.style.getPropertyValue('color-scheme')).toBe('dark')

    applyTheme(document, 'light')
    expect(document.documentElement.dataset.theme).toBe('light')
  })

  it('returns browser storage when available', () => {
    expect(defaultThemeStorage()).toBe(window.localStorage)
  })
})
