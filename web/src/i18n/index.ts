/**
 * Public i18n surface.
 *
 * Feature issues import from here and nowhere else: `LocaleProvider`, `useLocale`,
 * `useTranslation`, `useFormat`, the feedback components and the types. Importing a catalog
 * module or the translator directly would let a page bypass the provider (and therefore the
 * user's language), so those stay internal to this directory.
 */

export { LocaleProvider, type LocaleProviderProps } from './LocaleProvider'
export { useFormat, useLocale, useTranslation } from './hooks'
export {
  EmptyState,
  ErrorMessage,
  type EmptyStateProps,
  type ErrorMessageProps,
} from './components/Feedback'
export { LanguagePicker, type LanguagePickerProps } from './components/LanguagePicker'
export {
  CATALOGS,
  CANONICAL_MESSAGES,
  SUPPORTED_LOCALES,
  findCatalog,
  supportedLocales,
  type AppCatalog,
  type AppMessageKey,
  type AppTranslator,
} from './catalog/registry'
export type {
  Catalog,
  CatalogKey,
  LocaleCatalog,
  LocaleMetadataEntry,
  Message,
  ParamsArgs,
  ParamsOf,
  PluralMessage,
  Translator,
} from './catalog/types'
export { createFormatters, detectTimeZone, type DateStyle, type Formatters } from './format'
export {
  LOCALE_STORAGE_KEY,
  browserLanguages,
  defaultLocaleStorage,
  isAutoPreference,
  preferenceValue,
  profileMergePatch,
  readLocalPreference,
  resolveSessionLocale,
  selectionValue,
  writeLocalPreference,
  type LocalPreference,
  type LocaleStorage,
} from './preferences'
export {
  createTranslator,
  lookupMessage,
  type TranslationProblem,
  type TranslationReport,
  type TranslationReporter,
  type TranslatorOptions,
} from './translator'
