/**
 * Theme context and hook.
 *
 * Kept in its own module so the provider component only exports a component (React Fast
 * Refresh) and every consumer imports one hook.
 */

import { createContext, useContext } from 'react'

import type { ResolvedTheme, ThemePreference } from './theme'

/** What a consumer may read or change about the theme. */
export interface ThemeContextValue {
  /** The user's selection, including `system`. */
  readonly preference: ThemePreference
  /** The theme actually applied to the document. */
  readonly resolved: ResolvedTheme
  /** Changes the selection and persists it on this device. */
  readonly setPreference: (preference: ThemePreference) => void
}

/** The theme value, or `null` outside a provider. */
export const ThemeContext = createContext<ThemeContextValue | null>(null)

/** Returns the theme value; throws outside a provider so a missing provider is loud. */
export function useTheme(): ThemeContextValue {
  const value = useContext(ThemeContext)
  if (value === null) {
    throw new Error('useTheme must be used inside a ThemeProvider')
  }
  return value
}
