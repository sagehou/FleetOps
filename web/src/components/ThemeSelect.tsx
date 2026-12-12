/**
 * The theme switch.
 *
 * It reads and writes the one theme context, so no page keeps a second copy of the choice.
 * Option labels are catalog entries; the selected value is a machine token.
 */

import { useTranslation } from '../i18n'
import { useTheme } from '../theme/context'
import { isThemePreference } from '../theme/theme'

/** Props for {@link ThemeSelect}. */
export interface ThemeSelectProps {
  /** Unique id when more than one select is rendered on a page. */
  readonly id?: string
}

/** Renders the theme select used in the console top bar. */
export function ThemeSelect({ id = 'theme-select' }: ThemeSelectProps) {
  const t = useTranslation()
  const { preference, setPreference } = useTheme()

  return (
    <div className="theme-select">
      <label className="theme-select__label" htmlFor={id}>
        {t('theme.label')}
      </label>
      <select
        id={id}
        className="theme-select__control"
        value={preference}
        onChange={(event) => {
          const next = event.target.value
          if (isThemePreference(next)) setPreference(next)
        }}
      >
        <option value="system">{t('theme.system')}</option>
        <option value="light">{t('theme.light')}</option>
        <option value="dark">{t('theme.dark')}</option>
      </select>
    </div>
  )
}
