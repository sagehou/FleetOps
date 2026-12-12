/**
 * Applies and exposes the device theme.
 *
 * The provider owns the only theme state in the console. It writes the choice to local
 * storage, follows the operating system live while the preference is `system`, and keeps the
 * document's `data-theme` attribute and `color-scheme` in sync so form controls and
 * `:lang`-independent styling agree with the rendered palette.
 */

import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'

import { ThemeContext, type ThemeContextValue } from './context'
import {
  applyTheme,
  defaultThemeStorage,
  readThemePreference,
  resolveTheme,
  systemPrefersDark,
  watchSystemTheme,
  writeThemePreference,
  type ThemePreference,
  type ThemeStorage,
} from './theme'

/** Props for {@link ThemeProvider}. */
export interface ThemeProviderProps {
  readonly children: ReactNode
  /** Storage override for tests; `null` disables persistence. */
  readonly storage?: ThemeStorage | null | undefined
}

/** Provides the resolved theme and the setter. */
export function ThemeProvider({ children, storage }: ThemeProviderProps) {
  const store = useMemo(() => (storage === undefined ? defaultThemeStorage() : storage), [storage])
  const [preference, setPreferenceState] = useState<ThemePreference>(() =>
    readThemePreference(store),
  )
  const [systemDark, setSystemDark] = useState(() => systemPrefersDark())

  useEffect(() => {
    if (typeof window === 'undefined') return undefined
    return watchSystemTheme(window, setSystemDark)
  }, [])

  const resolved = resolveTheme(preference, systemDark)

  useEffect(() => {
    if (typeof document === 'undefined') return
    applyTheme(document, resolved)
  }, [resolved])

  const setPreference = useCallback(
    (next: ThemePreference) => {
      writeThemePreference(store, next)
      setPreferenceState(next)
    },
    [store],
  )

  const value = useMemo<ThemeContextValue>(
    () => ({ preference, resolved, setPreference }),
    [preference, resolved, setPreference],
  )

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
}
