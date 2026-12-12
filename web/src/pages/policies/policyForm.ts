/**
 * Collection-policy form state, validation and mapping to the frozen contract.
 *
 * The form is the only place where numbers are strings (HTML inputs). Mapping to
 * `CollectionPolicyCreate` happens in one function so the create and revise paths cannot
 * disagree, and validation mirrors the OpenAPI bounds: the server still rejects an invalid
 * revision, but a typo never needs a round trip to be explained.
 */

import type { AppMessageKey } from '../../i18n'
import type {
  CollectionPolicy,
  CollectionPolicyCreate,
  CollectionPolicyScope,
  EffectiveCollectionPolicy,
  MetricCategory,
} from '../../api/schema.gen.js'

/** Editable policy content. */
export interface PolicyFormValues {
  readonly name: string
  readonly categories: readonly MetricCategory[]
  readonly sampling: {
    readonly normal: string
    readonly anomaly: string
    readonly severe: string
  }
  readonly upload: {
    readonly normal: string
    readonly anomaly: string
    readonly severe: string
  }
  readonly criticalImmediate: boolean
  readonly anomaly: {
    readonly enabled: boolean
    readonly window: string
    readonly warning: string
    readonly critical: string
    readonly confirmation: string
    readonly recovery: string
    readonly pauseLearning: boolean
  }
}

/** A policy field that can carry a validation problem. */
export type PolicyField =
  | 'name'
  | 'samplingNormal'
  | 'samplingAnomaly'
  | 'samplingSevere'
  | 'uploadNormal'
  | 'uploadAnomaly'
  | 'uploadSevere'
  | 'anomalyWindow'
  | 'anomalyWarning'
  | 'anomalyCritical'
  | 'anomalyConfirmation'
  | 'anomalyRecovery'

/** A validation problem category, rendered through the catalog. */
export type PolicyFormError = 'required' | 'integer' | 'range' | 'nameTooLong'

/** The first problem per policy field. */
export type PolicyFormErrors = Partial<Record<PolicyField, PolicyFormError>>

/** Translation keys for policy validation. */
export const POLICY_ERROR_KEYS = {
  required: 'policy.errors.required',
  integer: 'policy.errors.integer',
  range: 'policy.errors.range',
  nameTooLong: 'policy.errors.nameTooLong',
} as const satisfies Record<PolicyFormError, AppMessageKey>

/** Every category, in the order the editor lists them. */
export const ALL_CATEGORIES: readonly MetricCategory[] = [
  'basic',
  'cpu',
  'memory',
  'disk',
  'network',
  'process',
  'docker',
  'systemd',
  'temperature',
  'power',
]

/** A fresh form with the documented normal-mode defaults. */
export function defaultPolicyForm(name: string): PolicyFormValues {
  return {
    name,
    categories: ['basic', 'cpu', 'memory', 'disk', 'network'],
    sampling: { normal: '60', anomaly: '15', severe: '5' },
    upload: { normal: '900', anomaly: '300', severe: '60' },
    criticalImmediate: true,
    anomaly: {
      enabled: true,
      window: '1440',
      warning: '3',
      critical: '6',
      confirmation: '3',
      recovery: '0.6',
      pauseLearning: true,
    },
  }
}

/** Builds form values from an existing policy or effective preview. */
export function policyFormFrom(
  policy: CollectionPolicy | EffectiveCollectionPolicy,
  name: string,
): PolicyFormValues {
  const anomaly = policy.anomaly_detection
  return {
    name,
    categories: policy.categories,
    sampling: {
      normal: String(policy.sampling.normal_seconds),
      anomaly: String(policy.sampling.anomaly_seconds),
      severe: String(policy.sampling.severe_anomaly_seconds),
    },
    upload: {
      normal: String(policy.upload.normal_seconds),
      anomaly: String(policy.upload.anomaly_seconds),
      severe: String(policy.upload.severe_anomaly_initial_seconds),
    },
    criticalImmediate: policy.upload.critical_events_immediate ?? true,
    anomaly: {
      enabled: anomaly?.enabled ?? true,
      window: String(anomaly?.window_samples ?? 1440),
      warning: String(anomaly?.mad_multiplier_warning ?? 3),
      critical: String(anomaly?.mad_multiplier_critical ?? 6),
      confirmation: String(anomaly?.consecutive_confirmation_samples ?? 3),
      recovery: String(anomaly?.recovery_threshold_ratio ?? 0.6),
      pauseLearning: anomaly?.learning_paused_during_anomaly ?? true,
    },
  }
}

/** Ensures `basic` is present exactly once and drops duplicates. */
export function normalizeCategories(categories: readonly MetricCategory[]): MetricCategory[] {
  const unique = new Set<MetricCategory>(['basic'])
  for (const category of categories) unique.add(category)
  return [...unique]
}

interface NumberRule {
  readonly field: PolicyField
  readonly value: string
  readonly minimum: number
  readonly maximum: number
  readonly integer: boolean
}

function checkNumber(
  errors: { -readonly [K in PolicyField]?: PolicyFormError },
  rule: NumberRule,
): void {
  if (rule.value.trim() === '') {
    errors[rule.field] = 'required'
    return
  }

  const parsed = Number(rule.value)
  if (!Number.isFinite(parsed)) {
    errors[rule.field] = 'integer'
    return
  }
  if (rule.integer && !Number.isInteger(parsed)) {
    errors[rule.field] = 'integer'
    return
  }
  if (parsed < rule.minimum || parsed > rule.maximum) errors[rule.field] = 'range'
}

/** Validates every editable field against the contract constraints. */
export function validatePolicyForm(values: PolicyFormValues): PolicyFormErrors {
  const errors: { -readonly [K in PolicyField]?: PolicyFormError } = {}

  const name = values.name.trim()
  if (name === '') errors.name = 'required'
  else if (name.length > 128) errors.name = 'nameTooLong'

  checkNumber(errors, {
    field: 'samplingNormal',
    value: values.sampling.normal,
    minimum: 10,
    maximum: 3600,
    integer: true,
  })
  checkNumber(errors, {
    field: 'samplingAnomaly',
    value: values.sampling.anomaly,
    minimum: 5,
    maximum: 900,
    integer: true,
  })
  checkNumber(errors, {
    field: 'samplingSevere',
    value: values.sampling.severe,
    minimum: 5,
    maximum: 300,
    integer: true,
  })
  checkNumber(errors, {
    field: 'uploadNormal',
    value: values.upload.normal,
    minimum: 60,
    maximum: 86400,
    integer: true,
  })
  checkNumber(errors, {
    field: 'uploadAnomaly',
    value: values.upload.anomaly,
    minimum: 60,
    maximum: 3600,
    integer: true,
  })
  checkNumber(errors, {
    field: 'uploadSevere',
    value: values.upload.severe,
    minimum: 60,
    maximum: 900,
    integer: true,
  })

  if (values.anomaly.enabled) {
    checkNumber(errors, {
      field: 'anomalyWindow',
      value: values.anomaly.window,
      minimum: 30,
      maximum: 100000,
      integer: true,
    })
    checkNumber(errors, {
      field: 'anomalyWarning',
      value: values.anomaly.warning,
      minimum: 0.5,
      maximum: 20,
      integer: false,
    })
    checkNumber(errors, {
      field: 'anomalyCritical',
      value: values.anomaly.critical,
      minimum: 0.5,
      maximum: 50,
      integer: false,
    })
    checkNumber(errors, {
      field: 'anomalyConfirmation',
      value: values.anomaly.confirmation,
      minimum: 1,
      maximum: 60,
      integer: true,
    })
    checkNumber(errors, {
      field: 'anomalyRecovery',
      value: values.anomaly.recovery,
      minimum: 0,
      maximum: 1,
      integer: false,
    })
  }

  return errors
}

/** Reports whether a validation result is clean. */
export function isPolicyFormValid(errors: PolicyFormErrors): boolean {
  return Object.keys(errors).length === 0
}

/** Maps a validated form to the create/revise payload. */
export function toPolicyCreate(
  values: PolicyFormValues,
  scope: CollectionPolicyScope,
  scopeId: string | undefined,
): CollectionPolicyCreate {
  const input: CollectionPolicyCreate = {
    name: values.name.trim(),
    scope,
    categories: normalizeCategories(values.categories),
    sampling: {
      normal_seconds: Number(values.sampling.normal),
      anomaly_seconds: Number(values.sampling.anomaly),
      severe_anomaly_seconds: Number(values.sampling.severe),
    },
    upload: {
      normal_seconds: Number(values.upload.normal),
      anomaly_seconds: Number(values.upload.anomaly),
      severe_anomaly_initial_seconds: Number(values.upload.severe),
      critical_events_immediate: values.criticalImmediate,
    },
  }

  if (scope !== 'global' && scopeId !== undefined && scopeId !== '') {
    input.scope_id = scopeId
  }

  if (values.anomaly.enabled) {
    input.anomaly_detection = {
      enabled: true,
      window_samples: Number(values.anomaly.window),
      learning_paused_during_anomaly: values.anomaly.pauseLearning,
      mad_multiplier_warning: Number(values.anomaly.warning),
      mad_multiplier_critical: Number(values.anomaly.critical),
      consecutive_confirmation_samples: Number(values.anomaly.confirmation),
      recovery_threshold_ratio: Number(values.anomaly.recovery),
    }
  } else {
    input.anomaly_detection = { enabled: false }
  }

  return input
}

/** Replaces or toggles one category. `basic` is always enabled. */
export function toggleCategory(
  categories: readonly MetricCategory[],
  category: MetricCategory,
): MetricCategory[] {
  if (category === 'basic') return normalizeCategories(categories)
  const next = new Set(categories)
  if (next.has(category)) next.delete(category)
  else next.add(category)
  return normalizeCategories([...next])
}
