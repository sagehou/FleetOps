/**
 * Placeholder grammar shared by the runtime translator and the catalog validator.
 *
 * A message is a template with two placeholder kinds:
 *   `{name}`           — the argument is inserted as text
 *   `{name, number}`   — the argument is formatted with `Intl.NumberFormat`
 *   `{name, percent}`  — the argument is formatted as a percentage
 *
 * Text outside placeholders is inserted verbatim; a translated sentence is never assembled by
 * concatenating fragments, because word order, spacing and punctuation are locale-specific.
 *
 * This module has no imports at all: `tools/i18n/validate.mjs` loads it with plain `node`, so
 * it must not need a bundler to resolve a dependency.
 */

/** The kinds of argument a message may declare. */
export type PlaceholderKind = 'string' | 'number' | 'percent'

/** One parsed placeholder. */
export interface PlaceholderSpec {
  readonly name: string
  readonly kind: PlaceholderKind
}

/** Matches one well-formed placeholder body, capturing its name and optional kind. */
const PLACEHOLDER_BODY = /^\{([A-Za-z][A-Za-z0-9_]*)(?:,\s*(number|percent))?\}$/

/** Matches one well-formed placeholder anywhere in a message. */
const PLACEHOLDER = /\{([A-Za-z][A-Za-z0-9_]*)(?:,\s*(number|percent))?\}/g

/** The interpolation kinds spelled out in the grammar, for error messages and validation. */
export const PLACEHOLDER_KINDS: readonly PlaceholderKind[] = ['number', 'percent']

/** Extracts the placeholders of a message in the order they appear. */
export function parsePlaceholders(template: string): PlaceholderSpec[] {
  const specs: PlaceholderSpec[] = []
  for (const match of template.matchAll(PLACEHOLDER)) {
    const name = match[1]
    if (name === undefined) continue
    const kind = match[2] === 'number' ? 'number' : match[2] === 'percent' ? 'percent' : 'string'
    specs.push({ name, kind })
  }
  return specs
}

/**
 * Reports every malformed placeholder in a message.
 *
 * The validator calls this so a typo like `{count, Number}` or `{ count }` fails CI instead of
 * silently rendering a literal brace in the UI. Returning messages (not a boolean) keeps the
 * failure actionable.
 */
export function findTemplateProblems(template: string): string[] {
  const problems: string[] = []
  let index = 0
  while (index < template.length) {
    const open = template.indexOf('{', index)
    const strayClose = template.indexOf('}', index)
    if (open === -1) {
      if (strayClose !== -1) {
        problems.push(`unmatched "}" at position ${String(strayClose)}`)
      }
      break
    }
    if (strayClose !== -1 && strayClose < open) {
      problems.push(`unmatched "}" at position ${String(strayClose)}`)
      index = strayClose + 1
      continue
    }
    const close = template.indexOf('}', open + 1)
    if (close === -1) {
      problems.push(`unterminated placeholder starting at position ${String(open)}`)
      break
    }
    const body = template.slice(open + 1, close)
    if (!PLACEHOLDER_BODY.test(`{${body}}`)) {
      problems.push(
        `invalid placeholder "{${body}}" (want "{name}", "{name, number}" or "{name, percent}")`,
      )
    }
    index = close + 1
  }
  return problems
}

/** Renders a formatted argument: numbers and percentages go through `Intl`. */
export type PlaceholderFormatter = (value: number, kind: 'number' | 'percent') => string

/** The result of interpolating a message. */
export interface InterpolatedMessage {
  readonly text: string
  /** Placeholder names whose argument was missing; reported by the translator. */
  readonly missing: readonly string[]
}

/**
 * Substitutes the message's placeholders.
 *
 * A missing or wrongly typed argument is left as the literal placeholder text and reported
 * instead of being replaced with `undefined`: a visible `{count}` in a screenshot is easier to
 * diagnose than the word "undefined", and the translator reports it in development.
 */
export function interpolate(
  template: string,
  params: Readonly<Record<string, unknown>>,
  format: PlaceholderFormatter,
): InterpolatedMessage {
  const missing: string[] = []
  const text = template.replace(PLACEHOLDER, (literal, name: string, kind: string | undefined) => {
    const value = params[name]
    if (kind === 'number' || kind === 'percent') {
      if (typeof value !== 'number' || !Number.isFinite(value)) {
        missing.push(name)
        return literal
      }
      return format(value, kind)
    }
    if (typeof value === 'string') return value
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
      return String(value)
    }
    // An object or a null argument cannot be printed as text; report it instead of rendering
    // `[object Object]` into the page.
    missing.push(name)
    return literal
  })
  return { text, missing }
}
