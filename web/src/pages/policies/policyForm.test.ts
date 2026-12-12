import { describe, expect, it } from 'vitest'

import { makeEffective, makePolicy } from '../../test/fixtures'
import {
  defaultPolicyForm,
  isPolicyFormValid,
  normalizeCategories,
  policyFormFrom,
  toPolicyCreate,
  toggleCategory,
  validatePolicyForm,
  type PolicyFormValues,
} from './policyForm'

function valuesWith(overrides: Partial<PolicyFormValues> = {}): PolicyFormValues {
  return { ...defaultPolicyForm('Policy'), ...overrides }
}

describe('defaultPolicyForm', () => {
  it('uses the documented normal-mode defaults', () => {
    const values = defaultPolicyForm('Default')
    expect(values).toMatchObject({
      name: 'Default',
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
    })
  })
})

describe('policyFormFrom', () => {
  it('copies every value from a policy revision', () => {
    const policy = makePolicy({
      categories: ['basic', 'disk'],
      sampling: { normal_seconds: 30, anomaly_seconds: 10, severe_anomaly_seconds: 5 },
      upload: {
        normal_seconds: 600,
        anomaly_seconds: 120,
        severe_anomaly_initial_seconds: 60,
        critical_events_immediate: false,
      },
      anomaly_detection: {
        enabled: false,
        window_samples: 120,
        mad_multiplier_warning: 2,
        mad_multiplier_critical: 4,
        consecutive_confirmation_samples: 2,
        recovery_threshold_ratio: 0.5,
        learning_paused_during_anomaly: false,
      },
    })
    expect(policyFormFrom(policy, 'Custom')).toMatchObject({
      name: 'Custom',
      categories: ['basic', 'disk'],
      sampling: { normal: '30', anomaly: '10', severe: '5' },
      upload: { normal: '600', anomaly: '120', severe: '60' },
      criticalImmediate: false,
      anomaly: {
        enabled: false,
        window: '120',
        warning: '2',
        critical: '4',
        confirmation: '2',
        recovery: '0.5',
        pauseLearning: false,
      },
    })
  })

  it('applies defaults when an existing revision has no anomaly block', () => {
    const effective = makeEffective({ anomaly_detection: undefined })
    expect(policyFormFrom(effective, 'Effective').anomaly).toMatchObject({
      enabled: true,
      window: '1440',
      warning: '3',
      critical: '6',
      confirmation: '3',
      recovery: '0.6',
      pauseLearning: true,
    })
  })
})

describe('normalizeCategories', () => {
  it('always keeps basic once and drops duplicates', () => {
    expect(normalizeCategories(['cpu', 'cpu', 'disk'])).toEqual(['basic', 'cpu', 'disk'])
    expect(normalizeCategories(['basic', 'cpu'])).toEqual(['basic', 'cpu'])
  })
})

describe('toggleCategory', () => {
  it('adds, removes and never disables basic', () => {
    expect(toggleCategory(['basic'], 'cpu')).toEqual(['basic', 'cpu'])
    expect(toggleCategory(['basic', 'cpu'], 'cpu')).toEqual(['basic'])
    expect(toggleCategory(['cpu'], 'basic')).toEqual(['basic', 'cpu'])
  })
})

describe('validatePolicyForm', () => {
  it('accepts the defaults', () => {
    expect(isPolicyFormValid(validatePolicyForm(defaultPolicyForm('Policy')))).toBe(true)
  })

  it('validates the name', () => {
    expect(validatePolicyForm(valuesWith({ name: '   ' })).name).toBe('required')
    expect(validatePolicyForm(valuesWith({ name: 'x'.repeat(129) })).name).toBe('nameTooLong')
  })

  it('validates integer sampling and upload intervals', () => {
    expect(
      validatePolicyForm(valuesWith({ sampling: { normal: '', anomaly: '10.5', severe: '4' } })),
    ).toMatchObject({
      samplingNormal: 'required',
      samplingAnomaly: 'integer',
      samplingSevere: 'range',
    })

    expect(
      validatePolicyForm(valuesWith({ upload: { normal: '59', anomaly: '59', severe: '901' } })),
    ).toMatchObject({
      uploadNormal: 'range',
      uploadAnomaly: 'range',
      uploadSevere: 'range',
    })
  })

  it('rejects a non-finite value', () => {
    expect(
      validatePolicyForm(valuesWith({ sampling: { normal: 'NaN', anomaly: '15', severe: '5' } })),
    ).toMatchObject({ samplingNormal: 'integer' })
  })

  it('validates anomaly fields only while detection is enabled', () => {
    const invalid = valuesWith({
      anomaly: {
        enabled: true,
        window: '1',
        warning: '0',
        critical: '99',
        confirmation: '0',
        recovery: '2',
        pauseLearning: true,
      },
    })
    expect(validatePolicyForm(invalid)).toMatchObject({
      anomalyWindow: 'range',
      anomalyWarning: 'range',
      anomalyCritical: 'range',
      anomalyConfirmation: 'range',
      anomalyRecovery: 'range',
    })

    const disabled = valuesWith({
      anomaly: {
        enabled: false,
        window: '',
        warning: '',
        critical: '',
        confirmation: '',
        recovery: '',
        pauseLearning: true,
      },
    })
    expect(isPolicyFormValid(validatePolicyForm(disabled))).toBe(true)
  })
})

describe('toPolicyCreate', () => {
  it('maps a global form and always includes basic', () => {
    const input = toPolicyCreate(
      valuesWith({ name: ' Global ', categories: ['cpu', 'cpu'], criticalImmediate: false }),
      'global',
      'ignored',
    )

    expect(input).toEqual({
      name: 'Global',
      scope: 'global',
      categories: ['basic', 'cpu'],
      sampling: { normal_seconds: 60, anomaly_seconds: 15, severe_anomaly_seconds: 5 },
      upload: {
        normal_seconds: 900,
        anomaly_seconds: 300,
        severe_anomaly_initial_seconds: 60,
        critical_events_immediate: false,
      },
      anomaly_detection: {
        enabled: true,
        window_samples: 1440,
        learning_paused_during_anomaly: true,
        mad_multiplier_warning: 3,
        mad_multiplier_critical: 6,
        consecutive_confirmation_samples: 3,
        recovery_threshold_ratio: 0.6,
      },
    })
    expect(input.scope_id).toBeUndefined()
  })

  it('maps a node scope and an explicitly disabled detector', () => {
    const values = valuesWith({
      anomaly: {
        enabled: false,
        window: '',
        warning: '',
        critical: '',
        confirmation: '',
        recovery: '',
        pauseLearning: true,
      },
    })
    expect(toPolicyCreate(values, 'node', 'node-1')).toMatchObject({
      scope: 'node',
      scope_id: 'node-1',
      anomaly_detection: { enabled: false },
    })
    expect(toPolicyCreate(values, 'node', '').scope_id).toBeUndefined()
  })
})
