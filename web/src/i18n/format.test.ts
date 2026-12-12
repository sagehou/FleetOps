/**
 * `Intl` formatting tests.
 *
 * Two properties matter and are easy to lose: the output must be recognisably native in both
 * languages (that is what the catalog translation is for), and the time zone must be able to
 * change the displayed instant without changing a single word of text.
 */

import { describe, expect, it } from 'vitest'

import { createFormatters, detectTimeZone } from './format'

// 2026-12-12T13:45:00Z, chosen so a date-boundary shift is visible in a +08:00 zone.
const INSTANT = Date.UTC(2026, 11, 12, 13, 45, 0)
// 2026-12-12T20:30:00Z is already 2026-12-13 in Shanghai.
const LATE_INSTANT = Date.UTC(2026, 11, 12, 20, 30, 0)

const enUS = createFormatters({ locale: 'en-US', timeZone: 'UTC' })
const zhCN = createFormatters({ locale: 'zh-CN', timeZone: 'UTC' })

describe('locale decides the wording', () => {
  it('formats a date', () => {
    expect(enUS.date(INSTANT)).toBe('December 12, 2026')
    expect(zhCN.date(INSTANT)).toBe('2026年12月12日')
  })

  it('formats a time with the locale default hour cycle', () => {
    expect(enUS.time(INSTANT)).toBe('1:45 PM')
    expect(zhCN.time(INSTANT)).toBe('13:45')
  })

  it('formats a date and time together', () => {
    expect(enUS.dateTime(INSTANT)).toBe('Dec 12, 2026, 1:45 PM')
    expect(zhCN.dateTime(INSTANT)).toBe('2026年12月12日 13:45')
  })

  it('formats a number', () => {
    expect(enUS.number(1234.5)).toBe('1,234.5')
    expect(zhCN.number(1234.5)).toBe('1,234.5')
  })

  it('formats a percentage', () => {
    expect(enUS.percent(0.256)).toBe('26%')
    expect(zhCN.percent(0.256)).toBe('26%')
  })

  it('formats a currency with the locale currency symbol', () => {
    expect(enUS.currency(1234.5, 'CNY')).toBe('CN¥1,234.50')
    expect(zhCN.currency(1234.5, 'CNY')).toBe('¥1,234.50')
    expect(enUS.currency(1234.5, 'USD')).toBe('$1,234.50')
  })

  it('formats a list with the locale conjunction', () => {
    expect(enUS.list(['a', 'b', 'c'])).toBe('a, b, and c')
    expect(zhCN.list(['a', 'b', 'c'])).toBe('a、b和c')
  })

  it('formats relative time', () => {
    expect(enUS.relativeTime(-1, 'day')).toBe('yesterday')
    expect(zhCN.relativeTime(-1, 'day')).toBe('昨天')
    expect(enUS.relativeTime(-2, 'hour', true)).toBe('2 hours ago')
    expect(zhCN.relativeTime(-2, 'hour', true)).toBe('2小时前')
  })

  it('selects the CLDR plural category', () => {
    expect(enUS.plural(1)).toBe('one')
    expect(enUS.plural(2)).toBe('other')
    expect(zhCN.plural(1)).toBe('other')
  })
})

describe('time format preference', () => {
  it('honours h12 and h24 independently of the locale', () => {
    const enH24 = createFormatters({ locale: 'en-US', timeZone: 'UTC', timeFormat: 'h24' })
    const zhH12 = createFormatters({ locale: 'zh-CN', timeZone: 'UTC', timeFormat: 'h12' })
    expect(enH24.time(INSTANT)).toBe('13:45')
    expect(zhH12.time(INSTANT)).toContain('1:45')
  })

  it('leaves the 12/24-hour choice to the locale when the preference is auto', () => {
    const auto = createFormatters({ locale: 'en-US', timeZone: 'UTC', timeFormat: 'auto' })
    expect(auto.time(INSTANT)).toBe('1:45 PM')
  })
})

describe('time zone is independent of locale', () => {
  it('shifts the instant without changing the wording', () => {
    const utc = createFormatters({ locale: 'zh-CN', timeZone: 'UTC' })
    const shanghai = createFormatters({ locale: 'zh-CN', timeZone: 'Asia/Shanghai' })

    expect(utc.date(LATE_INSTANT)).toBe('2026年12月12日')
    expect(shanghai.date(LATE_INSTANT)).toBe('2026年12月13日')
    expect(shanghai.time(LATE_INSTANT)).toBe('04:30')
  })

  it('keeps the language when only the zone changes', () => {
    const shanghai = createFormatters({ locale: 'en-US', timeZone: 'Asia/Shanghai' })
    expect(shanghai.date(LATE_INSTANT)).toBe('December 13, 2026')
  })

  it('treats auto as the detected zone', () => {
    const auto = createFormatters({ locale: 'en-US', timeZone: 'auto' })
    expect(auto.date(INSTANT)).toBe(
      new Intl.DateTimeFormat('en-US', {
        dateStyle: 'long',
        timeZone: detectTimeZone(),
      }).format(INSTANT),
    )
  })
})

describe('detectTimeZone', () => {
  it('returns a non-empty IANA identifier', () => {
    expect(detectTimeZone()).not.toBe('')
  })

  it('falls back to UTC when the runtime has no zone database', () => {
    const original = Intl.DateTimeFormat
    // A runtime with no ICU zone data throws here; the formatter must still render a timestamp.
    Intl.DateTimeFormat = (() => {
      throw new RangeError('no zone data')
    }) as unknown as typeof Intl.DateTimeFormat
    try {
      expect(detectTimeZone()).toBe('UTC')
    } finally {
      Intl.DateTimeFormat = original
    }
  })
})

describe('createFormatters guards', () => {
  it('rejects a locale that is still auto', () => {
    expect(() => createFormatters({ locale: 'auto' })).toThrow(/resolved locale/)
    expect(() => createFormatters({ locale: '' })).toThrow(/resolved locale/)
  })

  it('treats an empty time zone as unset', () => {
    const formatters = createFormatters({ locale: 'en-US', timeZone: '' })
    expect(formatters.date(INSTANT)).not.toBe('')
    expect(formatters.time(INSTANT)).not.toBe('')
  })

  it('accepts an unset time zone as detection', () => {
    const formatters = createFormatters({ locale: 'en-US' })
    expect(formatters.time(INSTANT)).not.toBe('')
  })
})
