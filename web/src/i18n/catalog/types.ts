/**
 * Catalog types and the compile-time key/parameter machinery.
 *
 * A catalog is a nested object of namespaces whose leaves are either a plain string or a
 * plural message. Keys are dotted paths into that object, and both the key space and the
 * parameters a message requires are derived from the canonical catalog's *literal* type: a
 * wrong key or a missing `{count}` argument is a compile error, not a runtime surprise.
 * Building a key by string concatenation defeats both checks and is forbidden (docs/I18N.md).
 *
 * Types only — no runtime cost.
 */

/** CLDR plural categories. A locale declares the subset its rule selects; `other` is required. */
export type PluralCategory = 'zero' | 'one' | 'two' | 'few' | 'many' | 'other'

/**
 * A pluralized message.
 *
 * `other` is mandatory because CLDR guarantees that category. A locale without a `one` form
 * leaves it out rather than duplicating the `other` text, so untranslated duplicates cannot
 * accumulate and a missing category still renders a complete sentence.
 */
export interface PluralMessage {
  readonly other: string
  readonly zero?: string
  readonly one?: string
  readonly two?: string
  readonly few?: string
  readonly many?: string
}

/** One translatable leaf: a plain message or a plural message. */
export type Message = string | PluralMessage

/** A nested catalog of namespaces. A namespace may not also be a leaf. */
export interface Catalog {
  readonly [segment: string]: Message | Catalog
}

/** Plural selection strategy a locale's catalog declares, so adding a locale needs no code. */
export type PluralRule = 'one-other' | 'other-only'

/** Everything the language picker and `<html>` need to know about a locale. */
export interface LocaleMetadataEntry {
  /** Canonical BCP-47 tag; also the catalog module's file name. */
  readonly tag: string
  /** Endonym shown in the language picker; never translated by another locale. */
  readonly nativeName: string
  /** Writing direction applied to the document element. */
  readonly direction: 'ltr' | 'rtl'
  /** Plural categories this locale's messages may carry. */
  readonly pluralRule: PluralRule
}

/** One locale's messages plus its picker metadata. */
export interface LocaleCatalog {
  readonly metadata: LocaleMetadataEntry
  readonly messages: Catalog
}

/** Every locale a provider instance can render, keyed by canonical tag. */
export interface CatalogRegistry {
  readonly [tag: string]: LocaleCatalog
}

/** Reports whether a catalog value is a leaf rather than a nested namespace. */
type IsMessage<T> = T extends string ? true : T extends PluralMessage ? true : false

/** Resolves a dotted key to the message type it names. */
export type MessageAt<C, P extends string> = P extends `${infer Head}.${infer Rest}`
  ? Head extends keyof C
    ? MessageAt<C[Head], Rest>
    : never
  : P extends keyof C
    ? C[P]
    : never

/** The dotted key space of a catalog. */
export type CatalogKey<C> = {
  [K in keyof C & string]: IsMessage<C[K]> extends true ? K : `${K}.${CatalogKey<C[K]>}`
}[keyof C & string]

/** Trims leading spaces from a placeholder spec such as `count, number`. */
type TrimStart<S extends string> = S extends ` ${infer Rest}` ? TrimStart<Rest> : S

/** Parses one `{name, kind}` spec into its name and interpolation kind. */
type SpecOf<S extends string> = S extends `${infer Name},${infer Kind}`
  ? { readonly name: TrimStart<Name>; readonly kind: TrimStart<Kind> }
  : { readonly name: TrimStart<S>; readonly kind: 'string' }

/** Every placeholder spec appearing in a message. */
type PlaceholderSpecs<S extends string> = S extends `${string}{${infer Spec}}${infer Rest}`
  ? SpecOf<Spec> | PlaceholderSpecs<Rest>
  : never

/** The object one placeholder contributes to the parameter type. */
type EntryOf<S> = S extends { readonly name: infer Name extends string; readonly kind: infer Kind }
  ? { readonly [P in Name]: Kind extends 'number' | 'percent' ? number : string }
  : never

/** Collapses a union into an intersection so several placeholders become one object. */
type UnionToIntersection<U> = (U extends unknown ? (arg: U) => void : never) extends (
  arg: infer I,
) => void
  ? I
  : never

/**
 * Normalizes "no placeholders" (an empty union, which intersects to `never`) into an empty
 * object so that `keyof` is `never` and the call takes no second argument.
 */
type Normalize<P> = [P] extends [never]
  ? Record<never, never>
  : unknown extends P
    ? Record<never, never>
    : P

/** The parameters a message requires. Messages without placeholders need none. */
export type ParamsOf<M> = M extends PluralMessage
  ? Normalize<UnionToIntersection<EntryOf<PlaceholderSpecs<M[keyof M] & string>>>>
  : M extends string
    ? Normalize<UnionToIntersection<EntryOf<PlaceholderSpecs<M>>>>
    : Record<never, never>

/**
 * The trailing arguments of a translation call: absent for a message with no placeholders,
 * required otherwise. A tuple keeps `t('key')` and `t('key', { count })` both exact.
 */
export type ParamsArgs<P> = keyof P extends never ? [] : [params: P]

/** The type-safe translation function for one catalog. */
export type Translator<C extends Catalog = Catalog> = <K extends CatalogKey<C>>(
  key: K,
  ...args: ParamsArgs<ParamsOf<MessageAt<C, K>>>
) => string
