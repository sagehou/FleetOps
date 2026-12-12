/**
 * The translation service.
 *
 * One translator instance owns one resolved locale and reads one catalog. It:
 *
 *   - looks a dotted key up in the catalog, falling back to the canonical `en-US` catalog and
 *     reporting the miss instead of showing an empty string;
 *   - selects the CLDR plural category from the `count` argument and falls back to `other` when
 *     the locale does not carry that category;
 *   - substitutes `{name}` / `{name, number}` / `{name, percent}` placeholders with `Intl`
 *     formatting, so a sentence is never assembled from concatenated fragments.
 *
 * Missing keys are a bug, not a runtime condition to hide: the report hook lets development and
 * test builds say so, while a production build still renders readable text.
 */

import type { Catalog, PluralMessage, Translator } from './catalog/types'
import { interpolate, type PlaceholderFormatter } from './catalog/placeholder'
import { FALLBACK_LOCALE } from '../api/locale'
import { createFormatters, type Formatters } from './format'

/** The fallback tag every catalog is validated against. */
export const CANONICAL_LOCALE = FALLBACK_LOCALE

/** Why a lookup could not use the catalog text. */
export type TranslationProblem =
  /** The key exists in no catalog: the caller's key is wrong or the catalog is incomplete. */
  | 'missing_key'
  /** A placeholder had no matching argument, or its type was wrong. */
  | 'missing_parameter'
  /** A plural message was called without a numeric `count`. */
  | 'missing_plural_count'

/** One diagnostic emitted by the translator. */
export interface TranslationReport {
  readonly problem: TranslationProblem
  readonly key: string
  readonly locale: string
  /** Placeholder or parameter names that caused the report. */
  readonly detail?: readonly string[]
}

/** Receives translator diagnostics. */
export type TranslationReporter = (report: TranslationReport) => void

/**
 * Options for {@link createTranslator}.
 *
 * The key space is derived from `fallback` — the canonical catalog — rather than from the
 * active one, so every locale shares one compile-time key set and a partially translated
 * catalog cannot narrow it.
 */
export interface TranslatorOptions<C extends Catalog> {
  /** The resolved locale tag. Never `auto`. */
  readonly locale: string
  /** The catalog for {@link locale}. Runtime data; its keys are not the type source. */
  readonly messages: Catalog
  /** The canonical catalog: the type source for keys and the fallback for a missing one. */
  readonly fallback: C
  /** Formatters used for `{n, number}` and plural selection; defaults to `locale` alone. */
  readonly formatters?: Formatters
  /** Diagnostic sink. Defaults to a console warning in development and test builds. */
  readonly onReport?: TranslationReporter
}

/** Reports whether a catalog leaf is a plural message. */
export function isPluralMessage(value: unknown): value is PluralMessage {
  if (typeof value !== 'object' || value === null) return false
  const candidate: Record<string, unknown> = { ...value }
  return typeof candidate['other'] === 'string'
}

/**
 * Walks a dotted key through the catalog.
 *
 * The path is split here rather than concatenated at the call site: a key is a literal from the
 * catalog's type, so a typo cannot compile and unused-key analysis can see every use.
 */
export function lookupMessage(messages: Catalog, key: string): unknown {
  let node: unknown = messages
  for (const segment of key.split('.')) {
    if (typeof node !== 'object' || node === null) return undefined
    node = (node as Record<string, unknown>)[segment]
  }
  return node
}

/** The console reporter used by development and test builds. */
export function consoleReporter(report: TranslationReport): void {
  const suffix = report.detail === undefined ? '' : ` (${report.detail.join(', ')})`
  console.warn(`[i18n] ${report.problem}: ${report.key} [${report.locale}]${suffix}`)
}

/** Reports whether diagnostics should reach the console by default. */
export function reportsToConsole(): boolean {
  return import.meta.env.DEV === true || import.meta.env.MODE === 'test'
}

/**
 * Creates the translator for one catalog.
 *
 * The returned function is typed against `C`, so `t('errors.not_found')` and
 * `t('locale.picker.available', { count: 3 })` are both checked against the catalog shape:
 * a key that does not exist, a missing placeholder or a string where a number is declared is a
 * compile error.
 */
export function createTranslator<C extends Catalog>(options: TranslatorOptions<C>): Translator<C> {
  const formatters = options.formatters ?? createFormatters({ locale: options.locale })
  const report = options.onReport ?? (reportsToConsole() ? consoleReporter : () => undefined)

  const formatValue: PlaceholderFormatter = (value, kind) =>
    kind === 'percent' ? formatters.percent(value) : formatters.number(value)

  const render = (
    key: string,
    message: string,
    params: Readonly<Record<string, unknown>>,
  ): string => {
    const { text, missing } = interpolate(message, params, formatValue)
    if (missing.length > 0) {
      report({ problem: 'missing_parameter', key, locale: options.locale, detail: missing })
    }
    return text
  }

  const translate = (key: string, params?: Readonly<Record<string, unknown>>): string => {
    const raw = lookupMessage(options.messages, key) ?? lookupMessage(options.fallback, key)
    const args = params ?? {}

    if (typeof raw === 'string') {
      return render(key, raw, args)
    }

    if (isPluralMessage(raw)) {
      const count = args['count']
      if (typeof count !== 'number' || !Number.isFinite(count)) {
        report({ problem: 'missing_plural_count', key, locale: options.locale })
        return render(key, raw.other, args)
      }
      const category = formatters.plural(count)
      return render(key, raw[category] ?? raw.other, args)
    }

    // A missing key or a namespace used as a leaf is a catalog bug. Returning the key keeps the
    // failure visible in the UI, where a screenshot shows it immediately.
    report({ problem: 'missing_key', key, locale: options.locale })
    return key
  }

  return translate as Translator<C>
}
