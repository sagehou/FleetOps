/**
 * Placeholder grammar tests.
 *
 * The same functions feed the translator and the CI validator, so these cases document exactly
 * which message shapes are legal: anything accepted here must render, anything rejected here
 * fails the build.
 */

import { describe, expect, it } from 'vitest'

import { findTemplateProblems, interpolate, parsePlaceholders } from './placeholder'

/** A formatter that makes the kind visible instead of depending on ICU data. */
const format = (value: number, kind: 'number' | 'percent'): string => `${kind}:${value}`

describe('parsePlaceholders', () => {
  it('extracts names in order', () => {
    expect(parsePlaceholders('{a} and {b}')).toEqual([
      { name: 'a', kind: 'string' },
      { name: 'b', kind: 'string' },
    ])
  })

  it('reads the optional kind', () => {
    expect(parsePlaceholders('{count, number} of {share, percent}')).toEqual([
      { name: 'count', kind: 'number' },
      { name: 'share', kind: 'percent' },
    ])
  })

  it('returns nothing for a message without placeholders', () => {
    expect(parsePlaceholders('Nothing to show yet.')).toEqual([])
  })

  it('ignores a malformed placeholder rather than throwing', () => {
    // Reporting is findTemplateProblems' job; the parser must stay total so a broken catalog
    // degrades to visible text instead of a crashed page.
    expect(parsePlaceholders('{ count }')).toEqual([])
  })
})

describe('findTemplateProblems', () => {
  it('accepts the three legal shapes', () => {
    expect(findTemplateProblems('{name}')).toEqual([])
    expect(findTemplateProblems('{count, number} files')).toEqual([])
    expect(findTemplateProblems('{share, percent} used')).toEqual([])
  })

  it('accepts text without placeholders', () => {
    expect(findTemplateProblems('Nothing to show yet.')).toEqual([])
  })

  it('rejects an unterminated placeholder', () => {
    expect(findTemplateProblems('open {name')).toEqual([
      'unterminated placeholder starting at position 5',
    ])
  })

  it('rejects an unmatched closing brace', () => {
    expect(findTemplateProblems('done }')).toEqual(['unmatched "}" at position 5'])
  })

  it('rejects a stray closing brace before a placeholder', () => {
    expect(findTemplateProblems('} {name}')).toEqual(['unmatched "}" at position 0'])
  })

  it('rejects an unsupported kind', () => {
    expect(findTemplateProblems('{count, Number}')).toEqual([
      'invalid placeholder "{count, Number}" (want "{name}", "{name, number}" or "{name, percent}")',
    ])
  })

  it('rejects a padded name', () => {
    expect(findTemplateProblems('{ count }')).toHaveLength(1)
  })

  it('rejects an empty placeholder', () => {
    expect(findTemplateProblems('{}')).toHaveLength(1)
  })

  it('reports every problem in one pass', () => {
    expect(findTemplateProblems('{a} { b } {c')).toEqual([
      'invalid placeholder "{ b }" (want "{name}", "{name, number}" or "{name, percent}")',
      expect.stringContaining('unterminated placeholder'),
    ])
  })
})

describe('interpolate', () => {
  it('substitutes a string argument', () => {
    const result = interpolate('Request ID: {requestId}', { requestId: 'abc' }, format)
    expect(result).toEqual({ text: 'Request ID: abc', missing: [] })
  })

  it('formats numeric arguments by kind', () => {
    expect(interpolate('{count, number} items', { count: 3 }, format).text).toBe('number:3 items')
    expect(interpolate('{share, percent}', { share: 0.25 }, format).text).toBe('percent:0.25')
  })

  it('keeps the literal placeholder and reports a missing argument', () => {
    expect(interpolate('Hi {name}', {}, format)).toEqual({ text: 'Hi {name}', missing: ['name'] })
  })

  it('reports a non-numeric argument for a numeric placeholder', () => {
    expect(interpolate('{count, number}', { count: 'three' }, format)).toEqual({
      text: '{count, number}',
      missing: ['count'],
    })
  })

  it('reports a non-finite number', () => {
    expect(interpolate('{count, number}', { count: Number.NaN }, format).missing).toEqual(['count'])
    expect(
      interpolate('{count, number}', { count: Number.POSITIVE_INFINITY }, format).missing,
    ).toEqual(['count'])
  })

  it('reports a null argument', () => {
    expect(interpolate('{name}', { name: null }, format).missing).toEqual(['name'])
  })

  it('stringifies a non-string argument for a text placeholder', () => {
    expect(interpolate('{value}', { value: 42 }, format).text).toBe('42')
  })
})
