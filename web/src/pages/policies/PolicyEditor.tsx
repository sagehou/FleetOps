/**
 * The collection-policy editor.
 *
 * One editor serves the global policy and a node override. It renders the complete revision
 * content (categories, three sampling tiers, three upload tiers and the anomaly detector), so
 * a save never silently resets a field the operator did not see. Only validated values reach
 * the caller; the Control Plane still re-validates the revision.
 */

import { useId, useState } from 'react'

import type { ApiError } from '../../api/client'
import { ErrorMessage, useTranslation } from '../../i18n'
import { METRIC_CATEGORY_KEYS } from '../../components/status'
import {
  ALL_CATEGORIES,
  POLICY_ERROR_KEYS,
  isPolicyFormValid,
  toggleCategory,
  validatePolicyForm,
  type PolicyField,
  type PolicyFormError,
  type PolicyFormValues,
} from './policyForm'

/** Props for {@link PolicyEditor}. */
export interface PolicyEditorProps {
  readonly submitLabel: string
  readonly initial: PolicyFormValues
  readonly busy: boolean
  readonly error?: ApiError | undefined
  readonly onSubmit: (values: PolicyFormValues) => void
  readonly onCancel: () => void
}

interface NumberFieldProps {
  readonly label: string
  readonly value: string
  readonly minimum: number
  readonly maximum: number
  readonly step: number
  readonly error: PolicyFormError | undefined
  readonly onChange: (value: string) => void
}

function NumberField({ label, value, minimum, maximum, step, error, onChange }: NumberFieldProps) {
  const t = useTranslation()
  const id = useId()
  const errorId = `${id}-error`

  return (
    <div className="field">
      <label className="field__label" htmlFor={id}>
        {label}
      </label>
      <input
        id={id}
        className="field__control"
        type="number"
        inputMode="decimal"
        min={minimum}
        max={maximum}
        step={step}
        value={value}
        aria-invalid={error !== undefined}
        aria-describedby={error === undefined ? undefined : errorId}
        onChange={(event) => {
          onChange(event.target.value)
        }}
      />
      {error === undefined ? null : (
        <p id={errorId} className="field__error">
          {t(POLICY_ERROR_KEYS[error])}
        </p>
      )}
    </div>
  )
}

interface CheckboxProps {
  readonly label: string
  readonly checked: boolean
  readonly disabled?: boolean
  readonly onChange: (checked: boolean) => void
}

function Checkbox({ label, checked, disabled = false, onChange }: CheckboxProps) {
  return (
    <label className="checkbox">
      <input
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(event) => {
          onChange(event.target.checked)
        }}
      />
      <span>{label}</span>
    </label>
  )
}

/** Renders the policy form. */
export function PolicyEditor({
  submitLabel,
  initial,
  busy,
  error,
  onSubmit,
  onCancel,
}: PolicyEditorProps) {
  const t = useTranslation()
  const [values, setValues] = useState<PolicyFormValues>(initial)
  const [errors, setErrors] = useState(() => validatePolicyForm(initial))
  const formId = useId()

  const update = (patch: Partial<PolicyFormValues>): void => {
    setValues((current) => ({ ...current, ...patch }))
    setErrors({})
  }

  const updateSampling = (key: 'normal' | 'anomaly' | 'severe', value: string): void => {
    setValues((current) => ({ ...current, sampling: { ...current.sampling, [key]: value } }))
    setErrors({})
  }

  const updateUpload = (key: 'normal' | 'anomaly' | 'severe', value: string): void => {
    setValues((current) => ({ ...current, upload: { ...current.upload, [key]: value } }))
    setErrors({})
  }

  const updateAnomaly = (
    key: 'window' | 'warning' | 'critical' | 'confirmation' | 'recovery',
    value: string,
  ): void => {
    setValues((current) => ({ ...current, anomaly: { ...current.anomaly, [key]: value } }))
    setErrors({})
  }

  const handleSubmit = (): void => {
    const nextErrors = validatePolicyForm(values)
    setErrors(nextErrors)
    if (isPolicyFormValid(nextErrors)) onSubmit(values)
  }

  const fieldError = (field: PolicyField): PolicyFormError | undefined => errors[field]

  return (
    <form
      className="policy-form"
      noValidate
      aria-busy={busy}
      onSubmit={(event) => {
        event.preventDefault()
        handleSubmit()
      }}
    >
      <h2 className="visually-hidden">{t('policy.form.legend')}</h2>

      {error === undefined ? null : <ErrorMessage code={error.code} requestId={error.requestId} />}

      <div className="field">
        <label className="field__label" htmlFor={`${formId}-name`}>
          {t('policy.fields.name')}
        </label>
        <input
          id={`${formId}-name`}
          className="field__control"
          type="text"
          maxLength={128}
          value={values.name}
          aria-invalid={errors.name !== undefined}
          aria-describedby={errors.name === undefined ? undefined : `${formId}-name-error`}
          onChange={(event) => {
            update({ name: event.target.value })
          }}
        />
        {errors.name === undefined ? null : (
          <p id={`${formId}-name-error`} className="field__error">
            {t(POLICY_ERROR_KEYS[errors.name])}
          </p>
        )}
      </div>

      <fieldset className="fieldset">
        <legend className="fieldset__legend">{t('policy.fields.categories')}</legend>
        <p className="field__hint">{t('policy.form.categoriesHint')}</p>
        <div className="checkbox-grid">
          {ALL_CATEGORIES.map((category) => (
            <Checkbox
              key={category}
              label={t(METRIC_CATEGORY_KEYS[category])}
              checked={values.categories.includes(category)}
              disabled={category === 'basic'}
              onChange={() => {
                update({ categories: toggleCategory(values.categories, category) })
              }}
            />
          ))}
        </div>
      </fieldset>

      <fieldset className="fieldset">
        <legend className="fieldset__legend">{t('policy.fields.sampling')}</legend>
        <p className="field__hint">{t('policy.form.secondsHint')}</p>
        <div className="form-grid">
          <NumberField
            label={t('policy.fields.samplingNormal')}
            value={values.sampling.normal}
            minimum={10}
            maximum={3600}
            step={1}
            error={fieldError('samplingNormal')}
            onChange={(value) => {
              updateSampling('normal', value)
            }}
          />
          <NumberField
            label={t('policy.fields.samplingAnomaly')}
            value={values.sampling.anomaly}
            minimum={5}
            maximum={900}
            step={1}
            error={fieldError('samplingAnomaly')}
            onChange={(value) => {
              updateSampling('anomaly', value)
            }}
          />
          <NumberField
            label={t('policy.fields.samplingSevere')}
            value={values.sampling.severe}
            minimum={5}
            maximum={300}
            step={1}
            error={fieldError('samplingSevere')}
            onChange={(value) => {
              updateSampling('severe', value)
            }}
          />
        </div>
      </fieldset>

      <fieldset className="fieldset">
        <legend className="fieldset__legend">{t('policy.fields.upload')}</legend>
        <p className="field__hint">{t('policy.form.secondsHint')}</p>
        <div className="form-grid">
          <NumberField
            label={t('policy.fields.uploadNormal')}
            value={values.upload.normal}
            minimum={60}
            maximum={86400}
            step={1}
            error={fieldError('uploadNormal')}
            onChange={(value) => {
              updateUpload('normal', value)
            }}
          />
          <NumberField
            label={t('policy.fields.uploadAnomaly')}
            value={values.upload.anomaly}
            minimum={60}
            maximum={3600}
            step={1}
            error={fieldError('uploadAnomaly')}
            onChange={(value) => {
              updateUpload('anomaly', value)
            }}
          />
          <NumberField
            label={t('policy.fields.uploadSevere')}
            value={values.upload.severe}
            minimum={60}
            maximum={900}
            step={1}
            error={fieldError('uploadSevere')}
            onChange={(value) => {
              updateUpload('severe', value)
            }}
          />
        </div>
        <Checkbox
          label={t('policy.fields.criticalImmediate')}
          checked={values.criticalImmediate}
          onChange={(checked) => {
            update({ criticalImmediate: checked })
          }}
        />
      </fieldset>

      <fieldset className="fieldset">
        <legend className="fieldset__legend">{t('policy.fields.anomaly')}</legend>
        <Checkbox
          label={t('policy.fields.anomalyEnabled')}
          checked={values.anomaly.enabled}
          onChange={(checked) => {
            update({ anomaly: { ...values.anomaly, enabled: checked } })
          }}
        />
        {values.anomaly.enabled ? (
          <div className="form-grid">
            <NumberField
              label={t('policy.fields.anomalyWindow')}
              value={values.anomaly.window}
              minimum={30}
              maximum={100000}
              step={1}
              error={fieldError('anomalyWindow')}
              onChange={(value) => {
                updateAnomaly('window', value)
              }}
            />
            <NumberField
              label={t('policy.fields.anomalyWarning')}
              value={values.anomaly.warning}
              minimum={0.5}
              maximum={20}
              step={0.1}
              error={fieldError('anomalyWarning')}
              onChange={(value) => {
                updateAnomaly('warning', value)
              }}
            />
            <NumberField
              label={t('policy.fields.anomalyCritical')}
              value={values.anomaly.critical}
              minimum={0.5}
              maximum={50}
              step={0.1}
              error={fieldError('anomalyCritical')}
              onChange={(value) => {
                updateAnomaly('critical', value)
              }}
            />
            <NumberField
              label={t('policy.fields.anomalyConfirmation')}
              value={values.anomaly.confirmation}
              minimum={1}
              maximum={60}
              step={1}
              error={fieldError('anomalyConfirmation')}
              onChange={(value) => {
                updateAnomaly('confirmation', value)
              }}
            />
            <NumberField
              label={t('policy.fields.anomalyRecovery')}
              value={values.anomaly.recovery}
              minimum={0}
              maximum={1}
              step={0.05}
              error={fieldError('anomalyRecovery')}
              onChange={(value) => {
                updateAnomaly('recovery', value)
              }}
            />
            <Checkbox
              label={t('policy.fields.anomalyPauseLearning')}
              checked={values.anomaly.pauseLearning}
              onChange={(checked) => {
                update({ anomaly: { ...values.anomaly, pauseLearning: checked } })
              }}
            />
          </div>
        ) : null}
      </fieldset>

      <div className="dialog__actions">
        <button type="button" className="button button--secondary" onClick={onCancel}>
          {t('common.cancel')}
        </button>
        <button type="submit" className="button" disabled={busy}>
          {busy ? t('common.saving') : submitLabel}
        </button>
      </div>
    </form>
  )
}
