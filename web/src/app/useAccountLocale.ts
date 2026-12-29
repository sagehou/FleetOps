import { useEffect, useState } from 'react'

import type { SessionState } from '../api/session'
import {
  LOCALE_STORAGE_KEY,
  SUPPORTED_LOCALES,
  defaultLocaleStorage,
  profileMergePatch,
  readLocalPreference,
  writeLocalPreference,
  type LocaleStorage,
} from '../i18n'

// Only an explicit choice made before login in this tab can become an account write.
// The device fallback in localStorage may belong to the previous signed-in user.
function pendingChoice(): LocaleStorage {
  let choice: string | null = null
  try {
    choice = window.sessionStorage.getItem(LOCALE_STORAGE_KEY)
  } catch {
    // Storage may be unavailable. Keep the choice in memory across session.reload().
  }
  return {
    getItem: () => choice,
    setItem(key, value) {
      choice = value
      window.sessionStorage.setItem(key, value)
    },
    removeItem(key) {
      choice = null
      try {
        window.sessionStorage.removeItem(key)
      } catch {
        // The in-memory choice has already been consumed.
      }
    },
  }
}

export function useAccountLocale(
  state: SessionState | null,
  storage: LocaleStorage | null | undefined,
  reload: () => void,
) {
  const [pending] = useState(pendingChoice)
  const account = state?.kind === 'authenticated' ? state : null
  const device = storage === undefined ? defaultLocaleStorage() : storage

  useEffect(() => {
    if (account === null) return
    const preference = readLocalPreference(pending, SUPPORTED_LOCALES)
    pending.removeItem(LOCALE_STORAGE_KEY)
    const saved = account.profile.locale_settings.preferred_locale
    const patch = profileMergePatch(preference, saved)
    if (patch?.preferred_locale !== undefined) {
      void account.saveLocale?.(patch.preferred_locale).catch(reload)
    }
  }, [account, pending, reload])

  return {
    // A connected profile starts with only this tab's pending choice, then the server
    // preference. Subsequent changes remain visible even when the write fails.
    storage:
      account === null
        ? device
        : {
            getItem: (key: string) => {
              const choice = pending.getItem(key)
              if (choice !== null || account.saveLocale !== undefined) return choice
              return device?.getItem(key) ?? null
            },
            setItem: (key: string, value: string) => device?.setItem(key, value),
            removeItem: (key: string) => device?.removeItem(key),
          },
    onPreferenceChange(value: string) {
      if (account === null) {
        writeLocalPreference(pending, value)
      } else if (account.saveLocale !== undefined) {
        void account.saveLocale(value).catch(reload)
      }
    },
  }
}
