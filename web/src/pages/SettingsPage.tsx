/**
 * Settings route.
 *
 * The shell owns the appearance controls and the read-only account summary. Account editing,
 * MFA enrollment and session management belong to Issue #8; the values here are rendered
 * through the shared formatters and status components rather than hand-formatted.
 */

import { OidcSettings } from './OidcSettings'
import { Page } from '../components/Page'
import { StatusBadge } from '../components/StatusBadge'
import { ThemeSelect } from '../components/ThemeSelect'
import { Timestamp } from '../components/Timestamp'
import { useSession } from '../app/sessionContext'
import { LanguagePicker, useTranslation } from '../i18n'

/** Renders language, theme and the signed-in account summary. */
export function SettingsPage() {
  const t = useTranslation()
  const session = useSession()
  const profile =
    session.status === 'ready' && session.session.kind === 'authenticated'
      ? session.session.profile
      : null

  return (
    <Page title={t('nav.settings')}>
      <div className="settings">
        <section className="panel" aria-labelledby="settings-appearance">
          <h2 id="settings-appearance" className="panel__title">
            {t('pages.settings.appearance')}
          </h2>
          <ThemeSelect id="theme-select-settings" />
          <LanguagePicker className="settings__language" />
        </section>

        {profile === null ? null : (
          <section className="panel" aria-labelledby="settings-account">
            <h2 id="settings-account" className="panel__title">
              {t('pages.settings.account')}
            </h2>
            <dl className="details">
              <div className="details__row">
                <dt>{t('pages.settings.username')}</dt>
                <dd>{profile.username}</dd>
              </div>
              <div className="details__row">
                <dt>{t('pages.settings.memberSince')}</dt>
                <dd>
                  <Timestamp value={profile.created_at} />
                </dd>
              </div>
              <div className="details__row">
                <dt>{t('pages.settings.mfa')}</dt>
                <dd>
                  <StatusBadge
                    tone={profile.mfa_enrolled === true ? 'success' : 'warning'}
                    label={
                      profile.mfa_enrolled === true
                        ? t('pages.settings.mfaEnrolled')
                        : t('pages.settings.mfaMissing')
                    }
                  />
                </dd>
              </div>
            </dl>
          </section>
        )}
        {profile === null ? null : <OidcSettings key={profile.user_id} />}
      </div>
    </Page>
  )
}
