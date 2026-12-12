/**
 * The shipped locale catalogs and the canonical key space.
 *
 * Adding a language is a catalog-only change: drop a module in `locales/`, add it to
 * {@link CATALOGS}, and the validator plus the type checker enforce key and placeholder
 * parity. No component, hook or provider knows a specific tag, which is what makes the third
 * locale a configuration change rather than a code change.
 */

import { FALLBACK_LOCALE } from '../../api/locale'
import type { CatalogKey, LocaleCatalog, LocaleMetadataEntry, Translator } from './types'
import { messages as enUSMessages, metadata as enUSMetadata } from './locales/en-US'
import { messages as zhCNMessages, metadata as zhCNMetadata } from './locales/zh-CN'

/**
 * The canonical catalog type.
 *
 * Derived from the `as const` module rather than from the `Messages` interface so that keys
 * and placeholder names stay literal types: that is what makes `t()` reject a typo and demand
 * the `{count}` argument.
 */
export type AppCatalog = typeof enUSMessages

/** Every valid translation key. */
export type AppMessageKey = CatalogKey<AppCatalog>

/** The type-safe translator every consumer shares. */
export type AppTranslator = Translator<AppCatalog>

/** The catalog set the provider uses when none is injected. */
export const CATALOGS = {
  'en-US': { metadata: enUSMetadata, messages: enUSMessages },
  'zh-CN': { metadata: zhCNMetadata, messages: zhCNMessages },
} as const satisfies Record<string, LocaleCatalog>

/** Shipped tags, in picker order. */
export const SUPPORTED_LOCALES: readonly string[] = Object.keys(CATALOGS)

/** The canonical catalog, also the runtime fallback for a missing key. */
export const CANONICAL_MESSAGES = enUSMessages

/** Looks a catalog up by tag, tolerating casing but not an unknown tag. */
export function findCatalog(
  tag: string,
  catalogs: Readonly<Record<string, LocaleCatalog>> = CATALOGS,
): LocaleCatalog | undefined {
  if (Object.hasOwn(catalogs, tag)) return catalogs[tag]
  const lower = tag.toLowerCase()
  for (const candidate of Object.keys(catalogs)) {
    if (candidate.toLowerCase() === lower) return catalogs[candidate]
  }
  return undefined
}

/**
 * Returns the catalog for a tag, falling back to the canonical catalog.
 *
 * The provider resolves a locale from the registry's own tags, so a miss here means an injected
 * registry is inconsistent with itself; falling back keeps the page rendering rather than
 * throwing during render, and the canonical catalog is the same text the API would return.
 */
export function catalogOrCanonical(
  tag: string,
  catalogs: Readonly<Record<string, LocaleCatalog>> = CATALOGS,
): LocaleCatalog {
  return findCatalog(tag, catalogs) ?? catalogs[FALLBACK_LOCALE] ?? CATALOGS[FALLBACK_LOCALE]
}

/** The picker metadata for every supported locale. */
export function supportedLocales(
  catalogs: Readonly<Record<string, LocaleCatalog>> = CATALOGS,
): readonly LocaleMetadataEntry[] {
  return Object.values(catalogs).map((catalog) => catalog.metadata)
}
