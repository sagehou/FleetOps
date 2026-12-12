/**
 * Catalog tests.
 *
 * The CI validator (`tools/i18n/validate.mjs`) is the gate; these tests keep the same
 * guarantees visible in the ordinary test run and pin the properties the type system cannot
 * express — a locale's plural categories, its picker metadata and the error-code coverage.
 */

import { describe, expect, it } from 'vitest'

import contractManifest from '../../api/contract.manifest.json'
import { metadata as enUSMetadata, messages as enUSMessages } from './locales/en-US'
import { metadata as zhCNMetadata, messages as zhCNMessages } from './locales/zh-CN'
import { findTemplateProblems, parsePlaceholders } from './placeholder'
import {
  CATALOGS,
  CANONICAL_MESSAGES,
  SUPPORTED_LOCALES,
  catalogOrCanonical,
  findCatalog,
  supportedLocales,
} from './registry'
import type { Catalog, PluralMessage } from './types'

/** Flattens a catalog to `dotted.key -> leaf`. */
function flatten(
  node: Catalog,
  prefix = '',
  out = new Map<string, unknown>(),
): Map<string, unknown> {
  for (const [segment, value] of Object.entries(node)) {
    const key = prefix === '' ? segment : `${prefix}.${segment}`
    if (typeof value === 'string' || isPlural(value)) {
      out.set(key, value)
      continue
    }
    flatten(value, key, out)
  }
  return out
}

function isPlural(value: unknown): value is PluralMessage {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as PluralMessage).other === 'string'
  )
}

/** Every message variant of one leaf, as plain strings. */
function variantsOf(leaf: unknown): string[] {
  if (isPlural(leaf)) {
    const variants: string[] = []
    for (const value of Object.values(leaf)) {
      if (typeof value === 'string') variants.push(value)
    }
    return variants
  }
  return typeof leaf === 'string' ? [leaf] : []
}

const enKeys = flatten(enUSMessages)
const zhKeys = flatten(zhCNMessages)

describe('catalog parity', () => {
  it('ships the two initial locales', () => {
    expect(SUPPORTED_LOCALES).toEqual(['en-US', 'zh-CN'])
    expect(supportedLocales().map((locale) => locale.tag)).toEqual(['en-US', 'zh-CN'])
  })

  it('has the same key set in every locale', () => {
    expect([...zhKeys.keys()].sort()).toEqual([...enKeys.keys()].sort())
  })

  it('uses the same leaf kind in every locale', () => {
    for (const [key, enLeaf] of enKeys) {
      expect(isPlural(zhKeys.get(key)), `${key} should keep the leaf kind`).toBe(isPlural(enLeaf))
    }
  })

  it('uses the same placeholders in every locale', () => {
    for (const [key, enLeaf] of enKeys) {
      const enSignature = signatures(enLeaf)
      const zhSignature = signatures(zhKeys.get(key))
      expect(zhSignature, `${key} placeholders`).toEqual(enSignature)
    }
  })

  it('has no empty message in any locale', () => {
    for (const [key, leaf] of [...enKeys, ...zhKeys]) {
      for (const text of variantsOf(leaf)) {
        expect(text, `${key} must not be empty`).not.toBe('')
      }
    }
  })

  it('has a well-formed template in every message', () => {
    for (const [key, leaf] of [...enKeys, ...zhKeys]) {
      for (const text of variantsOf(leaf)) {
        expect(findTemplateProblems(text), `${key}: ${text}`).toEqual([])
      }
    }
  })
})

/** Placeholder names and kinds of one leaf, order-independent. */
function signatures(leaf: unknown): string[] {
  if (typeof leaf === 'string') {
    return parsePlaceholders(leaf)
      .map((spec) => `${spec.name}:${spec.kind}`)
      .sort()
  }
  if (isPlural(leaf)) {
    return [...new Set(Object.values(leaf).flatMap((variant) => signatures(variant)))].sort()
  }
  return []
}

describe('plural categories', () => {
  it('declares only categories the locale can select', () => {
    const cases = [
      { tag: 'en-US', catalog: enUSMessages, metadata: enUSMetadata },
      { tag: 'zh-CN', catalog: zhCNMessages, metadata: zhCNMetadata },
    ] as const

    for (const { tag, catalog, metadata } of cases) {
      const selectable = new Intl.PluralRules(tag).resolvedOptions().pluralCategories
      for (const [key, leaf] of flatten(catalog)) {
        if (!isPlural(leaf)) continue
        expect(Object.keys(leaf), `${key} in ${tag}`).toContain('other')
        for (const category of Object.keys(leaf)) {
          expect(selectable, `${key}.${category} in ${tag}`).toContain(category)
        }
      }
      expect(metadata.pluralRule).toBe(tag === 'zh-CN' ? 'other-only' : 'one-other')
    }
  })

  it('gives zh-CN only an other form, because Chinese has one plural form', () => {
    const available = zhKeys.get('locale.picker.available')
    expect(isPlural(available)).toBe(true)
    expect(Object.keys(available as PluralMessage)).toEqual(['other'])
  })
})

describe('picker metadata', () => {
  it.each([
    ['en-US', 'English (United States)', 'ltr'],
    ['zh-CN', '简体中文', 'ltr'],
  ])('describes %s', (tag, nativeName, direction) => {
    const catalog = CATALOGS[tag as keyof typeof CATALOGS]
    expect(catalog.metadata.tag).toBe(tag)
    expect(catalog.metadata.nativeName).toBe(nativeName)
    expect(catalog.metadata.direction).toBe(direction)
  })

  it('never repeats a native name across locales', () => {
    const names = supportedLocales().map((locale) => locale.nativeName)
    expect(new Set(names).size).toBe(names.length)
  })
})

/** The generated `ErrorCode` values, read from the Issue #3 contract manifest. */
const API_ERROR_CODES: readonly string[] = (
  contractManifest.enums.find((entry) => entry.schema === 'ErrorCode')?.values ?? []
).map(String)

describe('error codes', () => {
  it('covers the contract error codes', () => {
    // A missing or renamed enum in the manifest would make the loop below vacuous.
    expect(API_ERROR_CODES.length).toBeGreaterThan(0)
  })

  it('translates every API error code plus the unknown fallback', () => {
    for (const code of API_ERROR_CODES) {
      expect(enKeys.has(`errors.${code}`), `en-US errors.${code}`).toBe(true)
      expect(zhKeys.has(`errors.${code}`), `zh-CN errors.${code}`).toBe(true)
    }
    expect(enKeys.has('errors.unknown')).toBe(true)
    expect(zhKeys.has('errors.unknown')).toBe(true)
  })
})

describe('registry lookups', () => {
  it('finds a catalog by tag, tolerating casing', () => {
    expect(findCatalog('zh-CN')?.metadata.tag).toBe('zh-CN')
    expect(findCatalog('ZH-cn')?.metadata.tag).toBe('zh-CN')
  })

  it('returns undefined for an unknown tag', () => {
    expect(findCatalog('de-DE')).toBeUndefined()
  })

  it('falls back to the canonical catalog for an unknown or absent tag', () => {
    expect(catalogOrCanonical('de-DE').messages).toBe(CANONICAL_MESSAGES)
    expect(catalogOrCanonical('de-DE', {}).messages).toBe(CANONICAL_MESSAGES)
  })

  it('returns the requested catalog when it exists in an injected registry', () => {
    const injected = { 'zh-CN': CATALOGS['zh-CN'] }
    expect(catalogOrCanonical('zh-CN', injected).metadata.tag).toBe('zh-CN')
  })

  it('uses the canonical catalog as the runtime fallback source', () => {
    expect(CANONICAL_MESSAGES).toBe(enUSMessages)
  })
})
