/**
 * MCP client configuration route (Issue #39).
 *
 * The page owns no template of its own: the server renders the entry from the saved record and the
 * current contract, and the CLI installs the same rendering through the same generator. The page
 * only collects the alias, client, endpoint, credential reference and permissions, then shows the
 * paste-ready result with a copy action. A credential never reaches this page: the template names a
 * keystore reference and an environment placeholder.
 */

import { useCallback, useState } from 'react'

import type { ApiError } from '../api/client'
import { useApiClient } from '../api/context'
import {
  deleteMcpClientConfig,
  listMcpClientConfigs,
  listMcpClientProfiles,
  saveMcpClientConfig,
  type McpClientConfig,
  type McpClientConfigInput,
} from '../api/mcpclients'
import { toApiError, useApiQuery } from '../api/useApiQuery'
import { LoadingState } from '../components/LoadingState'
import { Page } from '../components/Page'
import { QueryError } from '../components/QueryError'
import { EmptyState, ErrorMessage, useTranslation } from '../i18n'

type CopyState = 'idle' | 'copied' | 'failed'

type AuthKind = 'static_token' | 'oauth_client'

interface FormState {
  readonly alias: string
  readonly profile: string
  readonly endpoint: string
  readonly auth: AuthKind
  readonly credentialRef: string
  readonly scopes: string
}

const EMPTY_FORM: FormState = {
  alias: '',
  profile: '',
  endpoint: '',
  auth: 'static_token',
  credentialRef: '',
  scopes: 'mcp.read',
}

/** Renders the saved MCP client configurations and their generated templates. */
export function McpClientConfigPage() {
  const t = useTranslation()
  const client = useApiClient()

  const loadProfiles = useCallback(
    (signal: AbortSignal) => listMcpClientProfiles(client, signal),
    [client],
  )
  const loadConfigs = useCallback(
    (signal: AbortSignal) => listMcpClientConfigs(client, signal),
    [client],
  )
  const profilesQuery = useApiQuery(loadProfiles)
  const configsQuery = useApiQuery(loadConfigs)

  const profiles = profilesQuery.state.status === 'ready' ? profilesQuery.state.data : []
  const configs = configsQuery.state.status === 'ready' ? configsQuery.state.data : []

  const [form, setForm] = useState<FormState>(EMPTY_FORM)
  const [selectedAlias, setSelectedAlias] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | undefined>(undefined)
  const [notice, setNotice] = useState<'saved' | 'removed' | null>(null)
  const [copyState, setCopyState] = useState<CopyState>('idle')

  // The first profile is the default choice. It is derived rather than written back into the form
  // state, so a profile catalogue that arrives after the first render needs no effect.
  const activeProfile = form.profile === '' ? (profiles[0]?.id ?? '') : form.profile

  const selected: McpClientConfig | null =
    configs.find((config) => config.alias === selectedAlias) ?? null

  const startNew = (): void => {
    const first = profiles[0]
    setForm({ ...EMPTY_FORM, profile: first?.id ?? '' })
    setSelectedAlias('')
    setNotice(null)
    setError(undefined)
    setCopyState('idle')
  }

  const edit = (config: McpClientConfig): void => {
    setForm({
      alias: config.alias,
      profile: config.profile,
      endpoint: config.endpoint,
      auth: config.auth_kind,
      credentialRef: config.credential_ref,
      scopes: config.scopes.join(', '),
    })
    setSelectedAlias(config.alias)
    setNotice(null)
    setError(undefined)
    setCopyState('idle')
  }

  const save = (): void => {
    if (busy) return
    const input: McpClientConfigInput = {
      profile: activeProfile,
      endpoint: form.endpoint.trim(),
      auth_kind: form.auth,
      credential_ref: form.credentialRef.trim(),
      scopes: form.scopes
        .split(',')
        .map((scope) => scope.trim())
        .filter((scope) => scope !== ''),
    }
    setBusy(true)
    setError(undefined)
    setNotice(null)
    void saveMcpClientConfig(client, form.alias.trim(), input)
      .then((saved) => {
        setSelectedAlias(saved.alias)
        setNotice('saved')
        configsQuery.reload()
      })
      .catch((reason: unknown) => {
        setError(toApiError(reason))
      })
      .finally(() => {
        setBusy(false)
      })
  }

  const remove = (): void => {
    if (selected === null || busy) return
    setBusy(true)
    setError(undefined)
    setNotice(null)
    void deleteMcpClientConfig(client, selected.alias)
      .then(() => {
        setSelectedAlias('')
        setForm(EMPTY_FORM)
        setNotice('removed')
        configsQuery.reload()
      })
      .catch((reason: unknown) => {
        setError(toApiError(reason))
      })
      .finally(() => {
        setBusy(false)
      })
  }

  const copyTemplate = (snippet: string): void => {
    const clipboard: Clipboard | undefined = navigator.clipboard
    if (clipboard === undefined) {
      setCopyState('failed')
      return
    }
    void clipboard
      .writeText(snippet)
      .then(() => {
        setCopyState('copied')
      })
      .catch(() => {
        setCopyState('failed')
      })
  }

  if (profilesQuery.state.status === 'loading' || configsQuery.state.status === 'loading') {
    return (
      <Page title={t('mcp.title')}>
        <LoadingState label={t('common.loading')} />
      </Page>
    )
  }

  if (profilesQuery.state.status === 'error') {
    return (
      <Page title={t('mcp.title')}>
        <QueryError error={profilesQuery.state.error} onRetry={profilesQuery.reload} />
      </Page>
    )
  }

  if (configsQuery.state.status === 'error') {
    return (
      <Page title={t('mcp.title')}>
        <QueryError error={configsQuery.state.error} onRetry={configsQuery.reload} />
      </Page>
    )
  }

  return (
    <Page
      title={t('mcp.title')}
      description={t('mcp.description')}
      actions={
        <button type="button" className="button button--secondary" onClick={startNew}>
          {t('mcp.new')}
        </button>
      }
    >
      {notice === 'saved' ? (
        <p className="notice notice--success" role="status">
          {t('mcp.saved')}
        </p>
      ) : null}
      {notice === 'removed' ? (
        <p className="notice notice--success" role="status">
          {t('mcp.removed')}
        </p>
      ) : null}

      <section className="panel" aria-labelledby="mcp-form-title">
        <h2 id="mcp-form-title" className="panel__title">
          {t('mcp.formTitle')}
        </h2>
        <div className="toolbar">
          <div className="toolbar__field">
            <label className="field__label" htmlFor="mcp-alias">
              {t('mcp.alias')}
            </label>
            <input
              id="mcp-alias"
              className="field__control"
              value={form.alias}
              onChange={(event) => {
                setForm((current) => ({ ...current, alias: event.target.value }))
              }}
            />
            <p className="text-muted">{t('mcp.aliasHint')}</p>
          </div>
          <div className="toolbar__field">
            <label className="field__label" htmlFor="mcp-profile">
              {t('mcp.profile')}
            </label>
            <select
              id="mcp-profile"
              className="field__control"
              value={activeProfile}
              onChange={(event) => {
                setForm((current) => ({ ...current, profile: event.target.value }))
              }}
            >
              {profiles.map((profile) => (
                <option key={profile.id} value={profile.id}>
                  {profile.display_name}
                </option>
              ))}
            </select>
          </div>
          <div className="toolbar__field toolbar__field--grow">
            <label className="field__label" htmlFor="mcp-endpoint">
              {t('mcp.endpoint')}
            </label>
            <input
              id="mcp-endpoint"
              className="field__control"
              value={form.endpoint}
              onChange={(event) => {
                setForm((current) => ({ ...current, endpoint: event.target.value }))
              }}
            />
          </div>
        </div>
        <div className="toolbar">
          <div className="toolbar__field">
            <label className="field__label" htmlFor="mcp-auth">
              {t('mcp.auth')}
            </label>
            <select
              id="mcp-auth"
              className="field__control"
              value={form.auth}
              onChange={(event) => {
                const value: AuthKind =
                  event.target.value === 'oauth_client' ? 'oauth_client' : 'static_token'
                setForm((current) => ({ ...current, auth: value }))
              }}
            >
              <option value="static_token">{t('mcp.authStatic')}</option>
              <option value="oauth_client">{t('mcp.authOAuth')}</option>
            </select>
          </div>
          <div className="toolbar__field toolbar__field--grow">
            <label className="field__label" htmlFor="mcp-credential-ref">
              {t('mcp.credentialRef')}
            </label>
            <input
              id="mcp-credential-ref"
              className="field__control"
              value={form.credentialRef}
              onChange={(event) => {
                setForm((current) => ({ ...current, credentialRef: event.target.value }))
              }}
            />
            <p className="text-muted">{t('mcp.credentialRefHint')}</p>
          </div>
        </div>
        <div className="toolbar">
          <div className="toolbar__field toolbar__field--grow">
            <label className="field__label" htmlFor="mcp-scopes">
              {t('mcp.scopes')}
            </label>
            <input
              id="mcp-scopes"
              className="field__control"
              value={form.scopes}
              onChange={(event) => {
                setForm((current) => ({ ...current, scopes: event.target.value }))
              }}
            />
            <p className="text-muted">{t('mcp.scopesHint')}</p>
          </div>
        </div>
        {error === undefined ? null : (
          <p className="text-danger" role="alert">
            <ErrorMessage code={error.code} />
          </p>
        )}
        <button type="button" className="button" disabled={busy} onClick={save}>
          {busy ? t('mcp.saving') : t('mcp.save')}
        </button>
      </section>

      <section className="panel" aria-labelledby="mcp-list-title">
        <h2 id="mcp-list-title" className="panel__title">
          {t('mcp.listTitle')}
        </h2>
        {configs.length === 0 ? (
          <EmptyState className="empty-state" message={t('mcp.empty')} />
        ) : (
          <ul className="data-table">
            {configs.map((config) => (
              <li key={config.alias} className="data-table__row">
                <button
                  type="button"
                  className="button button--secondary"
                  onClick={() => edit(config)}
                >
                  {config.alias}
                </button>{' '}
                <span className="text-muted">{config.client.display_name}</span>{' '}
                <span className="status-badge">
                  {config.status.needs_update ? t('mcp.stale') : t('mcp.upToDate')}
                </span>
              </li>
            ))}
          </ul>
        )}
        {selected === null ? <p className="text-muted">{t('mcp.selectHint')}</p> : null}
      </section>

      {selected === null ? null : (
        <section className="panel" aria-labelledby="mcp-template-title">
          <div className="section-header">
            <div>
              <h2 id="mcp-template-title" className="panel__title">
                {t('mcp.template')}
              </h2>
              <p className="text-muted">{t('mcp.secretNotice')}</p>
            </div>
            <button type="button" className="button" onClick={() => copyTemplate(selected.snippet)}>
              {copyState === 'copied'
                ? t('common.copied')
                : copyState === 'failed'
                  ? t('common.copyFailed')
                  : t('common.copy')}
            </button>
          </div>
          <p className="text-muted">
            {t('mcp.status')}: {selected.status.needs_update ? t('mcp.stale') : t('mcp.upToDate')} ·{' '}
            {t('mcp.installed')} {selected.status.installed_version} · {t('mcp.currentVersion')}{' '}
            {selected.status.current_version}
          </p>
          {selected.status.needs_update ? <p className="text-muted">{t('mcp.staleHint')}</p> : null}
          <pre className="code-block" aria-label={t('mcp.template')}>
            {selected.snippet}
          </pre>
          <p className="text-muted">{selected.secret_ref}</p>
          <p className="text-muted">{selected.warnings.join(' ')}</p>
          <button type="button" className="button button--danger" disabled={busy} onClick={remove}>
            {t('mcp.remove')}
          </button>
        </section>
      )}
    </Page>
  )
}
