/**
 * Locale hooks.
 *
 * Kept apart from the provider component so React Fast Refresh stays hot: a module that
 * exports a component must not export anything else.
 */

import { useContext } from 'react'

import { LocaleContext, type LocaleContextValue } from './context'

/** Returns the whole i18n value; throws outside a provider so a missing provider is loud. */
export function useLocale(): LocaleContextValue {
  const value = useContext(LocaleContext)
  if (value === null) {
    throw new Error('useLocale must be used inside a LocaleProvider')
  }
  return value
}

/** Returns the type-safe translator. */
export function useTranslation(): LocaleContextValue['t'] {
  return useLocale().t
}

/** Returns the `Intl` formatters bound to the current locale. */
export function useFormat(): LocaleContextValue['format'] {
  return useLocale().format
}
