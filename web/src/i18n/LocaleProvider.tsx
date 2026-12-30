/**
 * The i18n provider.
 *
 * It owns the one piece of language state in the console: the device selection. Everything else
 * (the resolved locale, the translator, the formatters) is derived, so switching the language
 * re-renders consumers immediately and no page reload or re-login is involved.
 *
 * What it deliberately does *not* do:
 *   - it does not infer a language from IP geolocation;
 *   - it does not touch the time zone preference; the zone is passed in and only reaches the
 *     `Intl` formatters;
 *   - it does not call the Profile API. The shell that mounts it (#6) decides what to persist
 *     through `onPreferenceChange`, which keeps API ownership with #3/#4.
 */

import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'

import { LOCALE_AUTO, canonicalizeLocale, isSupportedLocale } from '../api/locale'
import type { TimeFormatPreference } from '../api/schema.gen.js'
import {
  CANONICAL_MESSAGES,
  CATALOGS,
  catalogOrCanonical,
  supportedLocales as metadataOf,
  type AppCatalog,
} from './catalog/registry'
import type { LocaleCatalog } from './catalog/types'
import { LocaleContext, type LocaleContextValue } from './context'
import { createFormatters } from './format'
import {
  browserLanguages,
  defaultLocaleStorage,
  isAutoPreference,
  readLocalPreference,
  resolveSessionLocale,
  selectionValue,
  writeLocalPreference,
  type LocaleStorage,
} from './preferences'
import { createTranslator, type TranslationReporter } from './translator'

/** Props for {@link LocaleProvider}. */
export interface LocaleProviderProps {
  readonly children: ReactNode
  /** Catalogs to render. Defaults to the shipped set; tests and new locales inject their own. */
  readonly catalogs?: Readonly<Record<string, LocaleCatalog>>
  /** Saved account preference, or `null` when signed out. */
  readonly profileLocale?: string | null
  /** Reset the device selection when entering or leaving an account without remounting routes. */
  readonly preferenceScope?: string | null
  /** Browser languages; defaults to `navigator`. Tests pass a fixed list. */
  readonly acceptedLanguages?: readonly string[] | undefined
  /** Device storage for the pre-login choice; `null` disables persistence. */
  readonly storage?: LocaleStorage | null | undefined
  /** IANA zone or `auto`; formatting only, never persisted here. */
  readonly timeZone?: string | undefined
  /** 12/24-hour override; formatting only. */
  readonly timeFormat?: TimeFormatPreference | undefined
  /** Called after a language switch so the shell can persist the choice to the Profile. */
  readonly onPreferenceChange?: (preference: string) => void
  /** Receives translator diagnostics; defaults to the dev/test console reporter. */
  readonly onTranslationReport?: TranslationReporter
}

/**
 * Provides the resolved locale, translator and formatters.
 *
 * Mount it once, above the router: every feature page then reads the same language through
 * `useLocale`, `useTranslation` and `useFormat` instead of holding its own state.
 */
export function LocaleProvider({
  children,
  catalogs = CATALOGS,
  profileLocale = null,
  preferenceScope = null,
  acceptedLanguages,
  storage,
  timeZone,
  timeFormat,
  onPreferenceChange,
  onTranslationReport,
}: LocaleProviderProps) {
  const supportedTags = useMemo(() => Object.keys(catalogs), [catalogs])
  const store = storage === undefined ? defaultLocaleStorage() : storage

  // Reset only this provider's selection. Remounting the router would detach its history
  // listener during the authenticated redirect from /login.
  const [scope, setScope] = useState(preferenceScope)
  const [preference, setLocalPreference] = useState(() => readLocalPreference(store, supportedTags))
  if (scope !== preferenceScope) {
    setScope(preferenceScope)
    setLocalPreference(readLocalPreference(store, supportedTags))
  }

  const accepted = useMemo(() => acceptedLanguages ?? browserLanguages(), [acceptedLanguages])

  const locale = useMemo(
    () =>
      resolveSessionLocale({
        preference,
        profile: profileLocale,
        accepted,
        supported: supportedTags,
      }),
    [accepted, preference, profileLocale, supportedTags],
  )

  const catalog = catalogOrCanonical(locale, catalogs)
  const metadata = catalog.metadata

  const format = useMemo(
    () => createFormatters({ locale, timeZone, timeFormat }),
    [locale, timeFormat, timeZone],
  )

  const t = useMemo(
    () =>
      // The key space comes from the canonical catalog; every locale is validated against it at
      // compile time (`satisfies`) and in CI (tools/i18n), so this stays exact for all locales.
      createTranslator<AppCatalog>({
        locale,
        messages: catalog.messages,
        fallback: CANONICAL_MESSAGES,
        formatters: format,
        ...(onTranslationReport === undefined ? {} : { onReport: onTranslationReport }),
      }),
    [catalog, format, locale, onTranslationReport],
  )

  const setPreference = useCallback(
    (next: string) => {
      const normalized = next === LOCALE_AUTO ? LOCALE_AUTO : canonicalizeLocale(next)
      if (normalized !== LOCALE_AUTO && !isSupportedLocale(normalized, supportedTags)) {
        // An unsupported tag cannot come from the picker, so this is a programming error and
        // silently ignoring it would leave the UI and the stored value disagreeing.
        throw new RangeError(`locale ${next} is not supported by this instance`)
      }
      writeLocalPreference(store, normalized)
      setLocalPreference(
        normalized === LOCALE_AUTO ? { kind: 'auto' } : { kind: 'tag', tag: normalized },
      )
      onPreferenceChange?.(normalized)
    },
    [onPreferenceChange, store, supportedTags],
  )

  // Keep the document metadata in sync so assistive technology and `:lang()` selectors see the
  // language the UI actually renders.
  useEffect(() => {
    document.documentElement.lang = locale
    document.documentElement.dir = metadata.direction
  }, [locale, metadata.direction])

  const value = useMemo<LocaleContextValue>(
    () => ({
      locale,
      metadata,
      preference,
      preferenceValue: selectionValue(preference, profileLocale, supportedTags),
      isAuto: isAutoPreference(preference),
      setPreference,
      supported: metadataOf(catalogs),
      t,
      format,
    }),
    [
      catalogs,
      format,
      locale,
      metadata,
      preference,
      profileLocale,
      setPreference,
      supportedTags,
      t,
    ],
  )

  return <LocaleContext.Provider value={value}>{children}</LocaleContext.Provider>
}
