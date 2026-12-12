/**
 * The language picker.
 *
 * This is the reference control for the "switch language at any time" requirement: it lists
 * only the locales the instance advertises, offers automatic detection as an explicit option,
 * and applies the change on the same click. Feature pages reuse it instead of building their
 * own select, so no page can drift into a second language-state mechanism.
 */

import { LOCALE_AUTO } from '../../api/locale'
import { useLocale } from '../hooks'

/** Props for {@link LanguagePicker}. */
export interface LanguagePickerProps {
  /** Id used to associate the label with the select; unique if several pickers exist. */
  readonly id?: string
  /** Extra class for layout at the call site. */
  readonly className?: string
}

/**
 * Renders the language select with its label and hint.
 *
 * The option text is each locale's endonym, never translated by the active locale: a user who
 * cannot read the current language must still recognise their own.
 */
export function LanguagePicker({ id = 'language-picker', className }: LanguagePickerProps) {
  const { t, supported, preferenceValue, setPreference } = useLocale()
  const hintId = `${id}-hint`

  return (
    <div className={className}>
      <label htmlFor={id}>{t('locale.picker.label')}</label>
      <select
        id={id}
        aria-describedby={hintId}
        value={preferenceValue}
        onChange={(event) => {
          setPreference(event.target.value)
        }}
      >
        <option value={LOCALE_AUTO}>{t('locale.picker.auto')}</option>
        {supported.map((locale) => (
          <option key={locale.tag} value={locale.tag} lang={locale.tag}>
            {locale.nativeName}
          </option>
        ))}
      </select>
      <p id={hintId}>{t('locale.picker.hint')}</p>
      <p data-testid="language-picker-count">
        {t('locale.picker.available', { count: supported.length })}
      </p>
    </div>
  )
}
