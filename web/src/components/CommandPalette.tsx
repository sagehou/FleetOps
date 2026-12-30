/**
 * Global command palette powered by `cmdk`.
 *
 * Gives keyboard-first operators fast navigation across every registered console route and
 * local device theme switching. Uses only the shared router, theme context and i18n catalog.
 */

import { Command } from 'cmdk'
import { useEffect, useLayoutEffect, useRef } from 'react'
import { toast } from 'sonner'

import { useTranslation } from '../i18n'
import { NAV_ITEMS } from '../routes'
import { useRouter } from '../router/context'
import { useTheme } from '../theme/context'
import type { ThemePreference } from '../theme/theme'

/** Props for {@link CommandPalette}. */
export interface CommandPaletteProps {
  readonly open: boolean
  readonly onClose: () => void
}

const THEME_CHOICES: readonly {
  readonly value: ThemePreference
  readonly labelKey: 'theme.system' | 'theme.light' | 'theme.dark'
}[] = [
  { value: 'system', labelKey: 'theme.system' },
  { value: 'light', labelKey: 'theme.light' },
  { value: 'dark', labelKey: 'theme.dark' },
]

/** Renders the modal command palette when open. */
export function CommandPalette({ open, onClose }: CommandPaletteProps) {
  const t = useTranslation()
  const { navigate } = useRouter()
  const { setPreference } = useTheme()

  const modal = useRef<HTMLDialogElement>(null)
  const search = useRef<HTMLInputElement>(null)

  useLayoutEffect(() => {
    const dialog = modal.current
    if (!open || dialog === null) return
    const previous = document.activeElement
    if (typeof dialog.showModal === 'function') dialog.showModal()
    else dialog.open = true
    search.current?.focus()
    return () => {
      dialog.close?.()
      if (previous instanceof HTMLElement && previous.isConnected) previous.focus()
    }
  }, [open])

  useEffect(() => {
    if (!open) return
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.isComposing) return
      if (event.key === 'Tab') {
        // cmdk uses aria-activedescendant. Its input is the only tab stop.
        event.preventDefault()
        search.current?.focus()
      }
      if (event.key === 'Escape') {
        event.preventDefault()
        onClose()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => {
      window.removeEventListener('keydown', onKeyDown)
    }
  }, [open, onClose])

  if (!open) return null

  const go = (path: string): void => {
    onClose()
    navigate(path)
  }

  const pickTheme = (preference: ThemePreference): void => {
    setPreference(preference)
    onClose()
    toast.success(t('command.themeChanged'))
  }

  return (
    <dialog
      ref={modal}
      className="cmdk-backdrop"
      aria-label={t('command.openLabel')}
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <div className="cmdk">
        <Command label={t('command.openLabel')}>
          <div className="cmdk__input-wrap">
            <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
              <circle cx="11" cy="11" r="7" />
              <path d="M20 20l-3.5-3.5" />
            </svg>
            <Command.Input
              className="cmdk__input"
              placeholder={t('command.placeholder')}
              ref={search}
            />
            <span className="kbd">{t('command.escape')}</span>
          </div>
          <Command.List className="cmdk__list" label={t('command.suggestions')}>
            <Command.Empty className="cmdk__empty">{t('command.empty')}</Command.Empty>
            <Command.Group heading={t('command.groupNavigation')}>
              {NAV_ITEMS.map((item) => (
                <Command.Item
                  key={item.path}
                  className="cmdk__item"
                  value={`${t(item.labelKey)} ${item.path}`}
                  onSelect={() => {
                    go(item.path)
                  }}
                >
                  <span>{t(item.labelKey)}</span>
                  <span className="cmdk__hint mono">{item.path}</span>
                </Command.Item>
              ))}
            </Command.Group>
            <Command.Group heading={t('command.groupTheme')}>
              {THEME_CHOICES.map((choice) => (
                <Command.Item
                  key={choice.value}
                  className="cmdk__item"
                  value={`${t('theme.label')} ${t(choice.labelKey)} ${choice.value}`}
                  onSelect={() => {
                    pickTheme(choice.value)
                  }}
                >
                  <span>
                    {t('theme.label')}: {t(choice.labelKey)}
                  </span>
                </Command.Item>
              ))}
            </Command.Group>
          </Command.List>
        </Command>
      </div>
    </dialog>
  )
}
