import { ApiError, type ApiClient, type RequestOptions } from './client'
import { clearCsrfToken, getCsrfToken } from './csrf'
import { localeOnlyPatch, validatePreferencePatch } from './locale'
import type { AuthSession, Profile, ProfilePreferences } from './schema.gen.js'
import { SUPPORTED_LOCALES } from '../i18n'

function settings(profile: Profile, userId: string): ProfilePreferences | null {
  if (profile.user_id !== userId) return null
  const value = profile.locale_settings
  if (
    typeof value?.preferred_locale !== 'string' ||
    typeof value.timezone !== 'string' ||
    validatePreferencePatch(value, SUPPORTED_LOCALES).length !== 0
  ) {
    return null
  }
  if (value.timezone !== 'auto') {
    // Reject a syntactically valid but unknown zone before giving it to the provider.
    new Intl.DateTimeFormat('en-US', { timeZone: value.timezone })
  }
  return value
}

/** Only a matching Profile read enables writes. Identity always comes from the session. */
export async function loadProfileLocale(
  client: ApiClient,
  session: AuthSession,
  options: RequestOptions,
) {
  const userId = session.user.id
  const token = session.csrf_token
  try {
    const timeout = AbortSignal.timeout(3000)
    const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout
    const profile = await client.get<Profile>('/profile', { ...options, signal })
    const preferences = settings(profile, userId)
    if (preferences === null || !token) return null

    // Serialize changes and coalesce intermediate selections while a request is pending.
    let saved = preferences.preferred_locale
    let revision = 0
    let tail = Promise.resolve()
    function saveLocale(locale: string): Promise<void> {
      const request = ++revision
      const write = tail.then(async () => {
        if (
          request !== revision ||
          options.signal?.aborted ||
          getCsrfToken() !== token ||
          locale === saved
        ) {
          return
        }
        const patch = localeOnlyPatch(locale)
        if (validatePreferencePatch(patch, SUPPORTED_LOCALES).length !== 0) return
        try {
          const deadline = AbortSignal.timeout(5000)
          const result = await client.patch<Profile>('/profile', patch, {
            signal: options.signal ? AbortSignal.any([options.signal, deadline]) : deadline,
            headers: { 'X-CSRF-Token': token },
          })
          saved = settings(result, userId)?.preferred_locale ?? ''
        } catch (error) {
          if (
            error instanceof ApiError &&
            error.status === 401 &&
            !options.signal?.aborted &&
            getCsrfToken() === token
          ) {
            clearCsrfToken()
            throw error
          }
          // A lost response may have committed. Do not suppress a later explicit reset.
          saved = ''
        }
      })
      tail = write.catch(() => undefined)
      return write
    }
    return { preferences, saveLocale }
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) throw error
    // The optional profile endpoint may be unavailable on older Control Planes.
    return null
  }
}
