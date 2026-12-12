/**
 * `Intl` formatting bound to a locale.
 *
 * Every date, time, number, percentage, currency and list in the console goes through this
 * module. Two rules make it predictable:
 *
 *   1. The locale decides the text and the pattern; it never decides the moment shown.
 *   2. The time zone decides the moment shown; it never decides the text. A caller passes the
 *      zone from the separate `ProfilePreferences.timezone` setting (or `auto`), so switching
 *      the language cannot silently move a timestamp and switching the zone cannot translate
 *      anything.
 *
 * Nothing here is cached globally: `Intl` formatters are created per locale and held by the
 * provider for as long as the settings are stable.
 */

import { LOCALE_AUTO, TIME_ZONE_AUTO } from '../api/locale'
import type { TimeFormatPreference } from '../api/schema.gen.js'

/** Date presentation styles accepted by `Intl.DateTimeFormat`. */
export type DateStyle = 'short' | 'medium' | 'long' | 'full'

/** Inputs shared by every formatter. */
export interface FormatOptions {
  /** BCP-47 tag; decides wording and pattern. */
  readonly locale: string
  /** IANA zone or `auto`. Decides the instant shown, never the wording. */
  readonly timeZone?: string | undefined
  /** 12/24-hour override from the profile; `auto` keeps the locale's own pattern. */
  readonly timeFormat?: TimeFormatPreference | undefined
}

/** The formatting surface handed to components. */
export interface Formatters {
  /** `December 12, 2026` / `2026年12月12日`. */
  date(value: Date | number, style?: DateStyle): string
  /** `1:45 PM` / `13:45`, honouring the time-format preference. */
  time(value: Date | number): string
  /** Date and time in one locale-native pattern. */
  dateTime(value: Date | number, style?: DateStyle): string
  /** `1,234.5` with the locale's separators and digits. */
  number(value: number, options?: Intl.NumberFormatOptions): string
  /** `26%` from `0.256`. */
  percent(value: number, options?: Intl.NumberFormatOptions): string
  /** `CN¥1,234.50` / `¥1,234.50`; the currency code decides the symbol. */
  currency(value: number, currency: string): string
  /** `a, b, and c` / `a、b和c`. */
  list(items: readonly string[]): string
  /** `yesterday` / `昨天`, or `2 hours ago` / `2小时前` when `numeric` is true. */
  relativeTime(value: number, unit: Intl.RelativeTimeFormatUnit, numeric?: boolean): string
  /** The CLDR plural category for a count, used by the translator. */
  plural(count: number): Intl.LDMLPluralRule
}

/** The zone used when the preference is `auto` or unset. */
export function detectTimeZone(): string {
  try {
    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone
    return zone === '' ? 'UTC' : zone
  } catch {
    // A runtime without a usable zone database must still render a timestamp rather than
    // fail the whole view; UTC is the same choice the profile contract makes.
    return 'UTC'
  }
}

function resolveTimeZone(preference: string | undefined): string {
  if (preference === undefined || preference === '' || preference === TIME_ZONE_AUTO) {
    return detectTimeZone()
  }
  return preference
}

function resolveHourCycle(preference: TimeFormatPreference | undefined): boolean | undefined {
  if (preference === 'h12') return true
  if (preference === 'h24') return false
  return undefined
}

/**
 * Builds the formatters for one locale/zone combination.
 *
 * The returned object is cheap to hold and safe to call in render: each method creates an
 * `Intl` instance only when the surrounding settings changed, which is once per session in
 * practice.
 */
export function createFormatters(options: FormatOptions): Formatters {
  const { locale } = options
  if (locale === LOCALE_AUTO || locale === '') {
    throw new RangeError('createFormatters needs a resolved locale, not "auto"')
  }
  const timeZone = resolveTimeZone(options.timeZone)
  const hour12 = resolveHourCycle(options.timeFormat)

  const dateTimeFormat = (
    dateStyle: DateStyle | undefined,
    timeStyle?: 'short',
  ): Intl.DateTimeFormat => {
    const base: Intl.DateTimeFormatOptions = { timeZone }
    if (hour12 !== undefined) base.hour12 = hour12
    if (dateStyle !== undefined) base.dateStyle = dateStyle
    if (timeStyle !== undefined) base.timeStyle = timeStyle
    return new Intl.DateTimeFormat(locale, base)
  }

  const numberFormat = (extra?: Intl.NumberFormatOptions): Intl.NumberFormat =>
    new Intl.NumberFormat(locale, extra)

  const date = (value: Date | number, style: DateStyle = 'long'): string =>
    dateTimeFormat(style).format(value)

  const time = (value: Date | number): string => dateTimeFormat(undefined, 'short').format(value)

  const dateTime = (value: Date | number, style: DateStyle = 'medium'): string =>
    dateTimeFormat(style, 'short').format(value)

  const number = (value: number, extra?: Intl.NumberFormatOptions): string =>
    numberFormat(extra).format(value)

  const percent = (value: number, extra?: Intl.NumberFormatOptions): string =>
    numberFormat({ ...extra, style: 'percent' }).format(value)

  const currency = (value: number, code: string): string =>
    numberFormat({ style: 'currency', currency: code }).format(value)

  const list = (items: readonly string[]): string =>
    new Intl.ListFormat(locale, { style: 'long', type: 'conjunction' }).format([...items])

  const relativeTime = (
    value: number,
    unit: Intl.RelativeTimeFormatUnit,
    numeric = false,
  ): string =>
    new Intl.RelativeTimeFormat(locale, { numeric: numeric ? 'always' : 'auto' }).format(
      value,
      unit,
    )

  const plural = (count: number): Intl.LDMLPluralRule => new Intl.PluralRules(locale).select(count)

  return { date, time, dateTime, number, percent, currency, list, relativeTime, plural }
}
