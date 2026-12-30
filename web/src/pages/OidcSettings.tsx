import { useCallback, useRef, useState, type FormEvent } from 'react'

import { useApiClient } from '../api/context'
import { newIdempotencyKey } from '../api/idempotency'
import type {
  OidcProvider,
  OidcProviderInput,
  OidcProviderList,
  OidcProviderTestResult,
} from '../api/schema.gen.js'
import { toApiError, useApiQuery } from '../api/useApiQuery'
import { ErrorMessage, useTranslation } from '../i18n'

const path = '/oidc-providers'

function providerPath(provider: OidcProvider) {
  return path + '/' + encodeURIComponent(provider.id)
}

export function OidcSettings() {
  const t = useTranslation()
  const [open, setOpen] = useState(false)

  return (
    <section className="panel" aria-labelledby="oidc-settings">
      <div className="section-header">
        <h2 id="oidc-settings" className="panel__title">
          {t('pages.settings.oidc.title')}
        </h2>
        <button className="button button--secondary" onClick={() => setOpen(!open)}>
          {open ? t('common.close') : t('pages.settings.oidc.open')}
        </button>
      </div>
      {open ? <ProviderList /> : null}
    </section>
  )
}

function ProviderList() {
  const t = useTranslation()
  const client = useApiClient()
  const load = useCallback(
    (signal: AbortSignal) => client.get<OidcProviderList>(path, { signal }),
    [client],
  )
  const { state, reload } = useApiQuery(load)
  const [editor, setEditor] = useState<OidcProvider | 'new' | null>(null)
  const [removing, setRemoving] = useState<string | null>(null)
  const [tested, setTested] = useState<{ id: string; ok: boolean } | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ReturnType<typeof toApiError> | null>(null)

  async function run(action: () => Promise<void>, reloadOnFailure = false) {
    if (busy) return
    setBusy(true)
    setError(null)
    setTested(null)
    try {
      await action()
    } catch (caught) {
      const failure = toApiError(caught)
      setError(failure)
      if (reloadOnFailure && failure.status !== 401 && failure.status !== 403) refresh()
    } finally {
      setBusy(false)
    }
  }

  function refresh() {
    setEditor(null)
    setRemoving(null)
    reload()
  }

  function test(provider: OidcProvider) {
    void run(async () => {
      const url = providerPath(provider) + '/test'
      const result = await client.post<OidcProviderTestResult>(url, undefined)
      setTested({ id: provider.id, ok: result.ok === true })
    })
  }

  function remove(provider: OidcProvider) {
    void run(async () => {
      await client.delete(providerPath(provider))
      refresh()
    }, true)
  }

  if (state.status === 'loading') return <p role="status">{t('common.loading')}</p>
  if (state.status === 'error') {
    return <ErrorMessage code={state.error.code} onRetry={reload} />
  }
  if (error?.status === 401 || error?.status === 403) {
    return <ErrorMessage code={error.code} />
  }

  const failure = error === null ? null : <ErrorMessage code={error.code} />
  if (editor !== null) {
    return (
      <>
        {failure}
        <ProviderForm
          provider={editor === 'new' ? null : editor}
          busy={busy}
          cancel={() => {
            if (error !== null) reload()
            setEditor(null)
            setError(null)
          }}
          save={(action) => {
            void run(async () => {
              await action()
              refresh()
            })
          }}
        />
      </>
    )
  }

  function edit(provider: OidcProvider | 'new') {
    setTested(null)
    setError(null)
    setRemoving(null)
    setEditor(provider)
  }

  return (
    <>
      {failure}
      {state.data.items.length === 0 ? <p>{t('pages.settings.oidc.empty')}</p> : null}
      {state.data.items.map((provider) => (
        <article className="panel panel--nested" key={provider.id}>
          <h3>{provider.display_name}</h3>
          <p className="oidc-issuer">{provider.issuer}</p>
          <p>{provider.enabled ? t('common.enabled') : t('common.disabled')}</p>
          {tested?.id === provider.id ? (
            <p role="status">
              {tested.ok ? t('pages.settings.oidc.passed') : t('pages.settings.oidc.failed')}
            </p>
          ) : null}
          <div className="oidc-actions">
            {removing === provider.id ? (
              <>
                <button className="button" disabled={busy} onClick={() => setRemoving(null)}>
                  {t('common.cancel')}
                </button>
                <button
                  className="button button--danger"
                  disabled={busy}
                  onClick={() => remove(provider)}
                >
                  {t('pages.settings.oidc.confirm')}
                </button>
              </>
            ) : (
              <>
                <button className="button" disabled={busy} onClick={() => edit(provider)}>
                  {t('pages.settings.oidc.edit')}
                </button>
                <button className="button" disabled={busy} onClick={() => test(provider)}>
                  {t('pages.settings.oidc.test')}
                </button>
                <button
                  className="button button--danger"
                  disabled={busy}
                  onClick={() => setRemoving(provider.id)}
                >
                  {t('pages.settings.oidc.remove')}
                </button>
              </>
            )}
          </div>
        </article>
      ))}
      <button className="button" disabled={busy} onClick={() => edit('new')}>
        {t('pages.settings.oidc.add')}
      </button>
    </>
  )
}

interface FormProps {
  provider: OidcProvider | null
  busy: boolean
  cancel: () => void
  save: (action: () => Promise<unknown>) => void
}

function ProviderForm({ provider, busy, cancel, save }: FormProps) {
  const t = useTranslation()
  const client = useApiClient()
  const intent = useRef<{ body: string; key: string } | null>(null)
  const fields = [
    ['display_name', t('pages.settings.oidc.name')],
    ['slug', t('pages.settings.oidc.slug')],
    ['issuer', t('pages.settings.oidc.issuer')],
    ['redirect_uri', t('pages.settings.oidc.redirect')],
    ['client_id', t('pages.settings.oidc.client')],
    ['client_secret_ref', t('pages.settings.oidc.file')],
  ] as const

  const options = [
    ['enabled', t('common.enabled')],
    ['trust_idp_mfa', t('pages.settings.oidc.trust')],
    ['auto_provision', t('pages.settings.oidc.auto')],
  ] as const

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    function value(name: string) {
      const entry = data.get(name)
      return typeof entry === 'string' ? entry.trim() : ''
    }
    const input: OidcProviderInput = {
      display_name: value('display_name'),
      slug: provider?.slug ?? value('slug'),
      issuer: provider?.issuer ?? value('issuer'),
      redirect_uri: value('redirect_uri'),
      client_id: value('client_id'),
      client_secret_ref: value('client_secret_ref'),
      scopes: value('scopes').match(/\S+/g) ?? [],
      enabled: provider !== null && data.has('enabled'),
      trust_idp_mfa: data.has('trust_idp_mfa'),
      auto_provision: data.has('auto_provision'),
      allowlist: value('allowlist')
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean),
    }
    if (provider !== null) {
      save(() => client.patch(providerPath(provider), input))
      return
    }
    const body = JSON.stringify(input)
    if (intent.current?.body !== body) {
      intent.current = { body, key: newIdempotencyKey() }
    }
    const idempotencyKey = intent.current.key
    save(() => client.post(path, input, { idempotencyKey }))
  }

  return (
    <form autoComplete="off" onSubmit={submit}>
      <fieldset className="fieldset" disabled={busy}>
        <legend>
          {provider === null ? t('pages.settings.oidc.add') : t('pages.settings.oidc.edit')}
        </legend>
        <div className="form-grid">
          {fields.map(([name, label]) => (
            <label key={name} className="field">
              {label}
              <input
                className="field__control"
                name={name}
                defaultValue={provider?.[name]}
                type={name === 'issuer' || name === 'redirect_uri' ? 'url' : 'text'}
                readOnly={provider !== null && (name === 'issuer' || name === 'slug')}
                pattern={name === 'client_secret_ref' ? '/.+' : undefined}
                required
              />
            </label>
          ))}
        </div>
        <label className="field">
          {t('pages.settings.oidc.scopes')}
          <input
            className="field__control"
            name="scopes"
            defaultValue={provider?.scopes?.join(' ') ?? 'openid profile email'}
          />
        </label>
        <label className="field">
          {t('pages.settings.oidc.allow')}
          <textarea
            className="field__control"
            name="allowlist"
            defaultValue={provider?.allowlist?.join('\n')}
          />
        </label>
        {options.map(([name, label]) => (
          <label key={name} className="oidc-choice">
            <input
              type="checkbox"
              name={name}
              disabled={name === 'enabled' && provider === null}
              defaultChecked={provider?.[name] ?? false}
            />
            {label}
          </label>
        ))}
        <div className="oidc-actions">
          <button className="button" type="submit">
            {t('pages.settings.oidc.save')}
          </button>
          <button className="button button--secondary" type="button" onClick={cancel}>
            {t('common.cancel')}
          </button>
        </div>
      </fieldset>
    </form>
  )
}
