/**
 * The single i18n React context.
 *
 * One context, one provider, no second language state anywhere: a feature page reads the
 * translator and formatters from here instead of keeping its own locale, its own detection or
 * its own catalog. `react-refresh` requires component-only modules, so the context object and
 * the hooks live in their own files.
 */

import { createContext } from 'react'

import type { AppTranslator } from './catalog/registry'
import type { LocaleMetadataEntry } from './catalog/types'
import type { Formatters } from './format'
import type { LocalPreference } from './preferences'

/** Everything a consumer may read or change about the current language. */
export interface LocaleContextValue {
  /** The resolved tag in use, always a supported one. Never `auto`. */
  readonly locale: string
  /** Picker metadata for {@link locale}. */
  readonly metadata: LocaleMetadataEntry
  /** The device selection: `unset`, `auto`, or an explicit tag. */
  readonly preference: LocalPreference
  /** The value to show in a picker: `auto` or a tag. */
  readonly preferenceValue: string
  /** True while the browser preference decides the locale. */
  readonly isAuto: boolean
  /** Switches the language. Takes effect immediately, no reload, no re-login. */
  readonly setPreference: (preference: string) => void
  /** Locales offered by the instance, for the picker. */
  readonly supported: readonly LocaleMetadataEntry[]
  /** Type-safe translator for {@link locale}. */
  readonly t: AppTranslator
  /** `Intl` formatters bound to {@link locale} and the independent time zone. */
  readonly format: Formatters
}

/** The context value, or `null` outside a provider. */
export const LocaleContext = createContext<LocaleContextValue | null>(null)
