/**
 * Where the language choice lives.
 *
 * Two storage locations exist by design, and this module is the only place that knows about
 * both:
 *
 *   - The **local** selection is written before login so a first-time visitor's choice survives
 *     a refresh. It is a device choice, not an account setting.
 *   - The **profile** preference is the account setting that follows a user across devices.
 *
 * Negotiation itself is not implemented here: {@link resolveSessionLocale} feeds the values into
 * the Issue #3 resolver (`api/locale.ts`), which owns the priority order. Time zone is
 * deliberately absent from this module — locale and zone are independent preferences and no
 * locale write may touch a zone.
 */

import {
  FALLBACK_LOCALE,
  LOCALE_AUTO,
  canonicalizeLocale,
  isSupportedLocale,
  localeOnlyPatch,
  resolveLocale,
} from '../api/locale'
import type { ProfilePreferencesUpdate } from '../api/schema.gen.js'

/** Local storage key holding the device's language selection. */
export const LOCALE_STORAGE_KEY = 'fleetops.locale'

/** The subset of the Storage API this module needs; a fake satisfies it in tests. */
export interface LocaleStorage {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
  removeItem(key: string): void
}

/**
 * The device's selection.
 *
 * `unset` and `auto` are different states: `unset` means "never chosen here", so a saved
 * account preference still applies; `auto` means "the user explicitly asked to re-detect", so
 * the browser preference applies immediately even if the account still holds an older tag.
 */
export type LocalPreference =
  | { readonly kind: 'unset' }
  | { readonly kind: 'auto' }
  | { readonly kind: 'tag'; readonly tag: string }

/** The stored value to show in the picker: `auto` or a tag. */
export function preferenceValue(preference: LocalPreference): string {
  switch (preference.kind) {
    case 'tag':
      return preference.tag
    case 'auto':
    case 'unset':
      return LOCALE_AUTO
  }
}

/**
 * The value a picker should display.
 *
 * A device choice wins, an explicit `auto` shows automatic, and before the user has chosen on
 * this device the account preference is what is actually in effect — showing "automatic" while
 * rendering Chinese would describe the storage, not the language the reader sees. Once the user
 * picks anything here, the device choice takes over.
 */
export function selectionValue(
  preference: LocalPreference,
  profile: string | null | undefined,
  supported: readonly string[],
): string {
  if (preference.kind === 'tag') return preference.tag
  if (preference.kind === 'auto') return LOCALE_AUTO
  if (profile !== null && profile !== undefined && profile !== LOCALE_AUTO) {
    if (isSupportedLocale(profile, supported)) return canonicalizeLocale(profile)
  }
  return LOCALE_AUTO
}

/** Whether the current selection should follow browser detection. */
export function isAutoPreference(preference: LocalPreference): boolean {
  return preference.kind !== 'tag'
}

/**
 * Reads the stored device selection.
 *
 * A stale tag — a catalog an administrator removed, or a hand-edited value — is treated as
 * "never chosen" rather than surfaced, so a leftover value cannot pin the UI to a language the
 * instance cannot render.
 */
export function readLocalPreference(
  storage: LocaleStorage | null | undefined,
  supported: readonly string[],
): LocalPreference {
  if (storage === null || storage === undefined) return { kind: 'unset' }
  let raw: string | null
  try {
    raw = storage.getItem(LOCALE_STORAGE_KEY)
  } catch {
    // Access can throw in a locked-down browser profile; an unavailable store means no saved
    // choice, not a broken page.
    return { kind: 'unset' }
  }
  if (raw === null) return { kind: 'unset' }
  if (raw === LOCALE_AUTO) return { kind: 'auto' }
  return isSupportedLocale(raw, supported)
    ? { kind: 'tag', tag: canonicalizeLocale(raw) }
    : { kind: 'unset' }
}

/**
 * Persists the device selection.
 *
 * `auto` is stored explicitly (not removed) so the next visit can tell "asked for automatic"
 * from "never chose". A failing write is swallowed for the same reason as a failing read: the
 * session keeps the choice in memory and the page still works.
 */
export function writeLocalPreference(
  storage: LocaleStorage | null | undefined,
  preference: string,
): void {
  if (storage === null || storage === undefined) return
  try {
    storage.setItem(LOCALE_STORAGE_KEY, preference)
  } catch {
    // Storage can be full or disabled; the in-memory selection still applies to this session.
  }
}

/** Options for {@link resolveSessionLocale}. */
export interface ResolveSessionLocaleInput {
  /** The device selection. */
  readonly preference: LocalPreference
  /** `ProfilePreferences.preferred_locale`, or `null` when signed out or not yet loaded. */
  readonly profile?: string | null
  /** Browser/OS languages, most-preferred first (`navigator.languages`). */
  readonly accepted?: readonly string[]
  /** Locales the instance advertises. */
  readonly supported: readonly string[]
}

/**
 * Resolves the locale to render with.
 *
 * The three inputs map onto the Issue #3 priority order without re-implementing it:
 *
 *   - an explicit device choice is passed as the explicit selection (highest priority);
 *   - an explicit `auto` clears the profile for this session, so re-detection is immediate and
 *     does not wait for the profile update to round-trip;
 *   - otherwise the profile preference is offered next, then the browser list, then `en-US`.
 */
export function resolveSessionLocale(input: ResolveSessionLocaleInput): string {
  const supported = input.supported.length === 0 ? [FALLBACK_LOCALE] : input.supported
  switch (input.preference.kind) {
    case 'tag':
      return resolveLocale({
        explicit: input.preference.tag,
        profile: null,
        accepted: input.accepted ?? [],
        supported,
      })
    case 'auto':
      return resolveLocale({
        explicit: null,
        profile: null,
        accepted: input.accepted ?? [],
        supported,
      })
    case 'unset':
      return resolveLocale({
        explicit: null,
        profile: input.profile ?? null,
        accepted: input.accepted ?? [],
        supported,
      })
  }
}

/**
 * Builds the profile patch that merges a pre-login choice into the account.
 *
 * Returns `null` when there is nothing to merge, so the login flow can call it unconditionally.
 * The patch carries `preferred_locale` only: sending the time zone here would let a language
 * change overwrite a zone chosen on another device.
 */
export function profileMergePatch(
  preference: LocalPreference,
  profile: string | null | undefined,
): ProfilePreferencesUpdate | null {
  if (preference.kind === 'unset') return null
  const local = preferenceValue(preference)
  const saved = profile ?? null
  if (saved !== null && canonicalizeLocale(saved) === canonicalizeLocale(local)) return null
  if (saved === LOCALE_AUTO && local === LOCALE_AUTO) return null
  return localeOnlyPatch(local)
}

/**
 * Returns the browser's languages, most-preferred first.
 *
 * `navigator.languages` is used when available; the single `navigator.language` is the fallback
 * for runtimes that do not expose the list. IP geolocation is never consulted.
 */
export function browserLanguages(nav?: Pick<Navigator, 'language' | 'languages'>): string[] {
  const source = nav ?? (typeof navigator === 'undefined' ? undefined : navigator)
  if (source === undefined) return []
  // `Navigator.languages` is `readonly string[]` in lib.dom but `any[]` in some environments, so
  // the values are filtered rather than trusted.
  const list: unknown = source.languages
  if (Array.isArray(list)) {
    const tags = list.filter((tag): tag is string => typeof tag === 'string')
    if (tags.length > 0) return tags
  }
  return source.language === '' ? [] : [source.language]
}

/** Returns the browser storage, or `null` when it is unavailable (SSR, disabled cookies). */
export function defaultLocaleStorage(): LocaleStorage | null {
  if (typeof window === 'undefined') return null
  try {
    return window.localStorage
  } catch {
    return null
  }
}
