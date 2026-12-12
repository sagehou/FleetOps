/**
 * Locale negotiation and preference handling for API clients.
 *
 * This module is the client half of the Issue #3 locale contract. It is deliberately plain
 * TypeScript with no framework dependency so that the Web app, the CLI and any future adapter
 * share one implementation instead of each re-deriving the priority order.
 *
 * The rules, in order:
 *   1. An explicit user selection wins.
 *   2. Otherwise a saved profile preference wins.
 *   3. Otherwise the first supported accepted browser/OS preference wins.
 *   4. Otherwise the fallback is `en-US`.
 * IP geolocation is never consulted. Locale and time zone are independent: nothing here reads
 * or writes a time zone.
 */

import type {
  LocalePreference,
  ProfilePreferences,
  ProfilePreferencesUpdate,
} from './schema.gen.js'

/** Fixed fallback for this release. */
export const FALLBACK_LOCALE = 'en-US'

/** Stored value meaning "re-resolve on each session". */
export const LOCALE_AUTO = 'auto'

/** Stored value meaning "use the detected device zone". */
export const TIME_ZONE_AUTO = 'auto'

/** Subset of BCP-47 the contract accepts: language, optional script, optional region. */
const BCP47_PATTERN = /^[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?$/

/** IANA identifier or the literal `auto`. */
const TIME_ZONE_PATTERN = /^auto$|^[A-Za-z][A-Za-z0-9_+-]*(\/[A-Za-z0-9_+-]+)*$/

/**
 * Canonicalizes a tag so `zh-cn` and `zh-CN` cannot become two stored preferences.
 */
export function canonicalizeLocale(tag: string): string {
  const [language, ...rest] = tag.trim().split('-')
  // `noUncheckedIndexedAccess` is enabled workspace-wide: split() is never empty, but the
  // compiler cannot know it, so an absent language degrades to the trimmed input.
  if (language === undefined) return tag.trim()
  const canonical = [language.toLowerCase()]
  for (const part of rest) {
    if (part.length === 4) {
      canonical.push(part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    } else if (part.length === 2 || part.length === 3) {
      canonical.push(part.toUpperCase())
    } else {
      canonical.push(part)
    }
  }
  return canonical.join('-')
}

/** Reports whether a value is `auto` or a structurally valid BCP-47 tag. */
export function isWellFormedLocalePreference(value: string): boolean {
  if (value === LOCALE_AUTO) return true
  return BCP47_PATTERN.test(value)
}

/** Reports whether a value is `auto` or a structurally valid IANA identifier. */
export function isWellFormedTimeZonePreference(value: string): boolean {
  return TIME_ZONE_PATTERN.test(value)
}

/** Reports whether the tag is in the supported set (case-insensitive). */
export function isSupportedLocale(tag: string, supported: readonly string[]): boolean {
  const canonical = canonicalizeLocale(tag)
  return supported.some((candidate) => canonicalizeLocale(candidate) === canonical)
}

export interface ResolveLocaleInput {
  /** The user's explicit selection for this session, if any. */
  explicit?: string | null
  /** The saved profile preference, if the user is signed in. */
  profile?: LocalePreference | null
  /** `navigator.languages` or an `Accept-Language` list, already split into tags. */
  accepted?: readonly string[]
  /** Locales the instance advertises. */
  supported: readonly string[]
}

/**
 * Resolves the locale to render with.
 *
 * An explicitly selected but unsupported tag is ignored rather than thrown, because a client
 * may hold a stale local selection from a locale an admin has since removed. The response is
 * always a supported tag, so callers never have to fall back themselves.
 */
export function resolveLocale(input: ResolveLocaleInput): string {
  const supported = input.supported.length > 0 ? input.supported : [FALLBACK_LOCALE]
  const explicit = input.explicit?.trim()
  if (explicit && explicit !== LOCALE_AUTO && isSupportedLocale(explicit, supported)) {
    return canonicalizeLocale(explicit)
  }
  const saved = input.profile?.trim()
  if (saved && saved !== LOCALE_AUTO && isSupportedLocale(saved, supported)) {
    return canonicalizeLocale(saved)
  }
  for (const candidate of input.accepted ?? []) {
    // `en-US,en;q=0.9` style values carry quality weights; only the tag is relevant here.
    const tag = candidate.split(';')[0]?.trim()
    if (tag && isSupportedLocale(tag, supported)) {
      return canonicalizeLocale(tag)
    }
  }
  return FALLBACK_LOCALE
}

/**
 * Reports whether the resolved locale came from an explicit or saved choice rather than from
 * detection. The settings UI uses this to decide whether to show "restore automatic detection".
 */
export function isExplicitLocale(
  preferences: Pick<ProfilePreferences, 'preferred_locale'>,
): boolean {
  return preferences.preferred_locale !== LOCALE_AUTO
}

export interface PreferenceValidationIssue {
  field: 'preferred_locale' | 'timezone' | 'time_format'
  code: 'invalid_format' | 'unsupported_value'
}

/**
 * Validates a preference patch before it is sent.
 *
 * The server performs the same check and remains authoritative; this exists so a form can show
 * a field-level error without a round trip. Nothing is normalized here: sending a silently
 * repaired value would hide a bad catalog entry.
 */
export function validatePreferencePatch(
  patch: ProfilePreferencesUpdate,
  supported: readonly string[],
): PreferenceValidationIssue[] {
  const issues: PreferenceValidationIssue[] = []
  if (patch.preferred_locale !== undefined) {
    const locale = patch.preferred_locale
    if (!isWellFormedLocalePreference(locale)) {
      issues.push({ field: 'preferred_locale', code: 'invalid_format' })
    } else if (locale !== LOCALE_AUTO && !isSupportedLocale(locale, supported)) {
      issues.push({ field: 'preferred_locale', code: 'unsupported_value' })
    }
  }
  if (patch.timezone !== undefined && !isWellFormedTimeZonePreference(patch.timezone)) {
    issues.push({ field: 'timezone', code: 'invalid_format' })
  }
  if (patch.time_format !== undefined && !['auto', 'h12', 'h24'].includes(patch.time_format)) {
    issues.push({ field: 'time_format', code: 'invalid_format' })
  }
  return issues
}

/**
 * Builds a patch for one field without touching the other.
 *
 * Callers must use this instead of constructing an object literal with both keys: sending the
 * unchanged sibling field would let a stale form value overwrite a newer preference, which is
 * exactly the independence the contract requires.
 */
export function localeOnlyPatch(locale: string): ProfilePreferencesUpdate {
  return { preferred_locale: locale }
}

/** Builds a time-zone-only patch. */
export function timeZoneOnlyPatch(timeZone: string): ProfilePreferencesUpdate {
  return { timezone: timeZone }
}
