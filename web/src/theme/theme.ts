/**
 * Theme preference helpers.
 *
 * Theme is a rendering preference, not a security or locale setting: it is stored on the
 * device only, never sent to the API, and switching it must not re-render translations. The
 * `system` preference follows `prefers-color-scheme` and updates live.
 */

/** What the user selected. */
export type ThemePreference = 'system' | 'light' | 'dark'

/** What is actually applied to the document. */
export type ResolvedTheme = 'light' | 'dark'

/** Device storage key holding the choice. */
export const THEME_STORAGE_KEY = 'fleetops.theme'

/** The subset of the Storage API this module needs. */
export interface ThemeStorage {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
}

/** Reports whether a stored value is a known theme preference. */
export function isThemePreference(value: string): value is ThemePreference {
  return value === 'system' || value === 'light' || value === 'dark'
}

/** Reads the device preference; an unavailable or invalid store means `system`. */
export function readThemePreference(storage: ThemeStorage | null | undefined): ThemePreference {
  if (storage === null || storage === undefined) return 'system'
  try {
    const raw = storage.getItem(THEME_STORAGE_KEY)
    return raw !== null && isThemePreference(raw) ? raw : 'system'
  } catch {
    return 'system'
  }
}

/** Persists the device preference; a failing write still applies in memory. */
export function writeThemePreference(
  storage: ThemeStorage | null | undefined,
  preference: ThemePreference,
): void {
  if (storage === null || storage === undefined) return
  try {
    storage.setItem(THEME_STORAGE_KEY, preference)
  } catch {
    // Storage can be full or disabled in a locked-down profile; the current session keeps
    // the selected theme because the provider holds it in state.
  }
}

/** Resolves the preference against the current system setting. */
export function resolveTheme(
  preference: ThemePreference,
  systemPrefersDark: boolean,
): ResolvedTheme {
  if (preference === 'system') return systemPrefersDark ? 'dark' : 'light'
  return preference
}

/** Reads the operating-system preference, defaulting to light when unavailable. */
export function systemPrefersDark(target: Window = window): boolean {
  if (typeof target.matchMedia !== 'function') return false
  return target.matchMedia('(prefers-color-scheme: dark)').matches
}

/** Subscribes to system colour-scheme changes; returns the unsubscribe function. */
export function watchSystemTheme(
  target: Window,
  listener: (prefersDark: boolean) => void,
): () => void {
  if (typeof target.matchMedia !== 'function') return () => undefined
  const query = target.matchMedia('(prefers-color-scheme: dark)')
  if (typeof query.addEventListener !== 'function') return () => undefined
  const handleChange = (event: MediaQueryListEvent): void => {
    listener(event.matches)
  }
  query.addEventListener('change', handleChange)
  return () => {
    query.removeEventListener('change', handleChange)
  }
}

/** Applies the resolved theme to the document root. */
export function applyTheme(target: Document, theme: ResolvedTheme): void {
  target.documentElement.dataset.theme = theme
  target.documentElement.style.setProperty('color-scheme', theme)
}

/** Returns browser storage, or `null` when it is unavailable. */
export function defaultThemeStorage(): ThemeStorage | null {
  if (typeof window === 'undefined') return null
  try {
    return window.localStorage
  } catch {
    return null
  }
}
