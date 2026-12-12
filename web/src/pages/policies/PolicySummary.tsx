/**
 * Read-only rendering of one policy revision.
 *
 * The same component shows a concrete policy on the policy page and the server-resolved
 * effective policy on a node. Values go through `Intl` formatters, so "900 seconds",
 * "3× MAD" and "60%" follow the reader's language without any translated unit strings.
 */

import type { CollectionPolicy, EffectiveCollectionPolicy } from '../../api/schema.gen.js'
import { useFormat, useTranslation } from '../../i18n'
import { METRIC_CATEGORY_KEYS } from '../../components/status'
import { POLICY_SCOPE_KEYS } from './policyTiers'

/** Props for {@link PolicySummary}. */
export interface PolicySummaryProps {
  readonly policy: CollectionPolicy | EffectiveCollectionPolicy
}

/** Renders the effective values of one policy revision. */
export function PolicySummary({ policy }: PolicySummaryProps) {
  const t = useTranslation()
  const format = useFormat()

  const seconds = (value: number): string =>
    format.number(value, { style: 'unit', unit: 'second', unitDisplay: 'short' })

  const anomaly = policy.anomaly_detection
  const scope = 'resolved_from' in policy ? policy.resolved_from : policy.scope
  const source = 'resolved_from' in policy ? policy.resolved_from : undefined

  return (
    <dl className="details">
      {'name' in policy ? (
        <div className="details__row">
          <dt>{t('policy.fields.name')}</dt>
          <dd>{policy.name}</dd>
        </div>
      ) : null}
      <div className="details__row">
        <dt>{t('policy.fields.revision')}</dt>
        <dd>{t('policy.fields.revisionValue', { revision: policy.revision })}</dd>
      </div>
      <div className="details__row">
        <dt>{t('policy.fields.source')}</dt>
        <dd>{t(POLICY_SCOPE_KEYS[scope])}</dd>
      </div>
      {source === undefined ? null : (
        <div className="details__row">
          <dt>{t('policy.fields.resolvedFrom')}</dt>
          <dd>{t('policy.effectiveFrom', { scope: t(POLICY_SCOPE_KEYS[source]) })}</dd>
        </div>
      )}
      <div className="details__row">
        <dt>{t('policy.fields.categories')}</dt>
        <dd>
          {format.list(policy.categories.map((category) => t(METRIC_CATEGORY_KEYS[category])))}
        </dd>
      </div>
      <div className="details__row">
        <dt>{t('policy.fields.sampling')}</dt>
        <dd>
          {format.list([
            t('policy.fields.samplingNormalValue', {
              value: seconds(policy.sampling.normal_seconds),
            }),
            t('policy.fields.samplingAnomalyValue', {
              value: seconds(policy.sampling.anomaly_seconds),
            }),
            t('policy.fields.samplingSevereValue', {
              value: seconds(policy.sampling.severe_anomaly_seconds),
            }),
          ])}
        </dd>
      </div>
      <div className="details__row">
        <dt>{t('policy.fields.upload')}</dt>
        <dd>
          {format.list([
            t('policy.fields.uploadNormalValue', {
              value: seconds(policy.upload.normal_seconds),
            }),
            t('policy.fields.uploadAnomalyValue', {
              value: seconds(policy.upload.anomaly_seconds),
            }),
            t('policy.fields.uploadSevereValue', {
              value: seconds(policy.upload.severe_anomaly_initial_seconds),
            }),
          ])}
        </dd>
      </div>
      <div className="details__row">
        <dt>{t('policy.fields.criticalImmediate')}</dt>
        <dd>
          {(policy.upload.critical_events_immediate ?? true) ? t('common.yes') : t('common.no')}
        </dd>
      </div>
      <div className="details__row">
        <dt>{t('policy.fields.anomaly')}</dt>
        <dd>{(anomaly?.enabled ?? true) ? t('common.enabled') : t('common.disabled')}</dd>
      </div>
      {anomaly?.enabled === false ? null : (
        <>
          <div className="details__row">
            <dt>{t('policy.fields.anomalyWindow')}</dt>
            <dd>
              {t('policy.fields.samplesValue', {
                count: anomaly?.window_samples ?? 1440,
              })}
            </dd>
          </div>
          <div className="details__row">
            <dt>{t('policy.fields.anomalyWarning')}</dt>
            <dd>{format.number(anomaly?.mad_multiplier_warning ?? 3)}</dd>
          </div>
          <div className="details__row">
            <dt>{t('policy.fields.anomalyCritical')}</dt>
            <dd>{format.number(anomaly?.mad_multiplier_critical ?? 6)}</dd>
          </div>
          <div className="details__row">
            <dt>{t('policy.fields.anomalyConfirmation')}</dt>
            <dd>
              {t('policy.fields.samplesValue', {
                count: anomaly?.consecutive_confirmation_samples ?? 3,
              })}
            </dd>
          </div>
          <div className="details__row">
            <dt>{t('policy.fields.anomalyRecovery')}</dt>
            <dd>{format.percent(anomaly?.recovery_threshold_ratio ?? 0.6)}</dd>
          </div>
          <div className="details__row">
            <dt>{t('policy.fields.anomalyPauseLearning')}</dt>
            <dd>
              {(anomaly?.learning_paused_during_anomaly ?? true) ? t('common.yes') : t('common.no')}
            </dd>
          </div>
        </>
      )}
    </dl>
  )
}
