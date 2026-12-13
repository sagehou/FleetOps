package telemetry

import (
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Adaptive sampling and upload state machine.
//
// The machine has three tiers and one explicit backoff counter:
//
//	normal  --warning confirmed-->  anomaly  --critical-->  severe_anomaly
//	   ^                              |                         |
//	   +---------- recovery ----------+<-------- recovery ------+
//
// Sampling follows the tier: normal 60s, anomaly 15s, severe 5s. Uploading starts at the
// policy's normal cadence, drops to the anomaly cadence on an ordinary anomaly, and on a
// severe anomaly drops to the severe initial cadence. While the severe anomaly persists,
// each upload cycle advances the backoff counter: initial -> anomaly cadence (5m) -> normal
// cadence (15m). The counter is capped, so a long incident settles at the normal cadence
// instead of retrying every minute forever.
//
// A new severe anomaly re-arms the initial cadence. "New" is deliberately defined as a
// series that was not already severe: a repeating critical sample from the same series must
// not reset the backoff every five seconds and turn an incident into a permanent upload
// storm. A recovery removes the series from the severe set, so the next critical sample from
// it is new again.
const (
	// reasonNormal is the stable log reason for returning to the normal tier.
	reasonNormal = "normal"
	// reasonAnomalyConfirmed is the stable log reason for an ordinary anomaly.
	reasonAnomalyConfirmed = "anomaly_confirmed"
	// reasonSevereDetected is the stable log reason for entering the severe tier.
	reasonSevereDetected = "severe_anomaly_detected"
	// reasonNewSevere is the stable log reason for re-arming after a new severe series.
	reasonNewSevere = "new_severe_anomaly"
	// reasonRecovered is the stable log reason for leaving an anomaly tier.
	reasonRecovered = "recovered"
	// reasonSevereBackoff is the stable log reason for an upload backoff step.
	reasonSevereBackoff = "severe_backoff"

	// severeBackoffSteps is the number of severe upload steps after the initial one.
	severeBackoffSteps = 2
	// severeSeriesTimeout drops a severe series that stopped being observed. Without it a
	// series that disappears would keep the host severe forever.
	severeSeriesTimeout = 15 * time.Minute
)

// anomalyLevel is the detector's verdict for one series.
type anomalyLevel int

const (
	levelNormal anomalyLevel = iota
	levelWarning
	levelCritical
)

// String renders a stable machine identifier for logs and event payloads.
func (l anomalyLevel) String() string {
	switch l {
	case levelWarning:
		return "warning"
	case levelCritical:
		return "critical"
	default:
		return "normal"
	}
}

// Verdict is one detector result. Changed is true only when the series crossed a level
// boundary, which is what keeps event publication from repeating every sample.
type Verdict struct {
	Key       string
	SeriesKey string
	Level     anomalyLevel
	Previous  anomalyLevel
	Score     float64
	Threshold float64
	ColdStart bool
	Changed   bool
	Recovered bool
}

// AdaptiveState is the observable state of the machine. It is returned by Manager.Adaptive
// and logged on every transition, so "why did sampling speed up" is answerable from one
// record.
type AdaptiveState struct {
	SamplingTier     contract.SamplingTier
	UploadTier       contract.UploadTier
	SamplingInterval time.Duration
	UploadInterval   time.Duration
	BackoffStep      int
	Reason           string
	ChangedAt        time.Time
}

// adaptiveStateMachine owns the tier and upload backoff.
type adaptiveStateMachine struct {
	mu  sync.Mutex
	now func() time.Time

	normalSampling  time.Duration
	anomalySampling time.Duration
	severeSampling  time.Duration
	normalUpload    time.Duration
	anomalyUpload   time.Duration
	severeUpload    time.Duration

	jointWarningSeries int
	tier               contract.SamplingTier
	uploadStep         int
	reason             string
	changedAt          time.Time
	// severeSeries maps a series key to the last cycle it was severe. The timestamp is used
	// to forget a series that stopped being reported.
	severeSeries map[string]time.Time
}

// newAdaptiveStateMachine starts in the normal tier with the documented defaults.
func newAdaptiveStateMachine(revision config.Revision, jointWarningSeries int, now func() time.Time) *adaptiveStateMachine {
	if now == nil {
		now = time.Now
	}
	machine := &adaptiveStateMachine{
		now:                now,
		jointWarningSeries: jointWarningSeries,
		tier:               contract.SamplingTierNormal,
		reason:             reasonNormal,
		changedAt:          now().UTC(),
		severeSeries:       make(map[string]time.Time),
	}
	machine.applyRevision(revision)
	return machine
}

// setJointWarningSeries installs the policy-derived joint warning threshold.
func (m *adaptiveStateMachine) setJointWarningSeries(threshold int) {
	if threshold < 2 {
		threshold = 2
	}
	m.mu.Lock()
	m.jointWarningSeries = threshold
	m.mu.Unlock()
}

// applyRevision installs the cadences from an accepted revision.
//
// The current tier and backoff are runtime state, not configuration: a policy edit changes
// the cadence of each tier, never the tier the Agent already detected.
func (m *adaptiveStateMachine) applyRevision(revision config.Revision) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.normalSampling = revision.CollectionInterval
	m.anomalySampling = revision.SamplingAnomaly
	m.severeSampling = revision.SamplingSevere
	m.normalUpload = revision.UploadInterval
	m.anomalyUpload = revision.UploadAnomaly
	m.severeUpload = revision.UploadSevereInitial
}

// samplingTier returns the tier in force.
func (m *adaptiveStateMachine) samplingTier() contract.SamplingTier {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tier
}

// samplingInterval returns the cadence for the current tier.
func (m *adaptiveStateMachine) samplingInterval() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.tier {
	case contract.SamplingTierAnomaly:
		return m.anomalySampling
	case contract.SamplingTierSevereAnomaly:
		return m.severeSampling
	default:
		return m.normalSampling
	}
}

// uploadInterval returns the upload cadence for the current tier and backoff step.
func (m *adaptiveStateMachine) uploadInterval() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.tier {
	case contract.SamplingTierAnomaly:
		return m.anomalyUpload
	case contract.SamplingTierSevereAnomaly:
		switch m.uploadStep {
		case 0:
			return m.severeUpload
		case 1:
			return m.anomalyUpload
		default:
			return m.normalUpload
		}
	default:
		return m.normalUpload
	}
}

// state returns a consistent snapshot for observability.
func (m *adaptiveStateMachine) state() AdaptiveState {
	m.mu.Lock()
	defer m.mu.Unlock()
	state := AdaptiveState{
		SamplingTier: m.tier,
		UploadTier:   uploadTierFor(m.tier),
		BackoffStep:  m.uploadStep,
		Reason:       m.reason,
		ChangedAt:    m.changedAt,
	}
	switch m.tier {
	case contract.SamplingTierAnomaly:
		state.SamplingInterval = m.anomalySampling
		state.UploadInterval = m.anomalyUpload
	case contract.SamplingTierSevereAnomaly:
		state.SamplingInterval = m.severeSampling
		switch m.uploadStep {
		case 0:
			state.UploadInterval = m.severeUpload
		case 1:
			state.UploadInterval = m.anomalyUpload
		default:
			state.UploadInterval = m.normalUpload
		}
	default:
		state.SamplingInterval = m.normalSampling
		state.UploadInterval = m.normalUpload
	}
	return state
}

// observe folds one collection's verdicts into the state machine.
//
// It reports whether either the sampling cadence or the upload cadence changed. A caller
// wakes the scheduler only on a real change; waking on every sample would reset long waits.
func (m *adaptiveStateMachine) observe(verdicts []Verdict, at time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	beforeSampling := m.samplingIntervalLocked()
	beforeUpload := m.uploadIntervalLocked()

	critical := make(map[string]struct{})
	warnings := 0
	for _, verdict := range verdicts {
		switch verdict.Level {
		case levelCritical:
			critical[verdict.Key] = struct{}{}
		case levelWarning:
			warnings++
		case levelNormal:
			delete(m.severeSeries, verdict.Key)
		}
	}
	for key, seen := range m.severeSeries {
		if at.Sub(seen) > severeSeriesTimeout {
			delete(m.severeSeries, key)
		}
	}

	target := contract.SamplingTierNormal
	switch {
	case len(critical) > 0:
		target = contract.SamplingTierSevereAnomaly
	case len(m.severeSeries) > 0:
		// A severe series can remain severe while its recovery is confirmed, even when a
		// cycle carries no new critical verdict.
		target = contract.SamplingTierSevereAnomaly
	case warnings > 0:
		target = contract.SamplingTierAnomaly
	}
	if target != contract.SamplingTierSevereAnomaly && warnings >= m.jointWarningSeries {
		// Multiple independent warning series in one cycle are a stronger signal than any
		// one of them alone. This is the host-level joint judgment the local Agent can make
		// without waiting for a Control Plane round trip.
		target = contract.SamplingTierSevereAnomaly
	}

	changed := false
	switch target {
	case contract.SamplingTierSevereAnomaly:
		fresh := false
		for key := range critical {
			if _, known := m.severeSeries[key]; !known {
				fresh = true
			}
		}
		if m.tier != contract.SamplingTierSevereAnomaly {
			m.tier = contract.SamplingTierSevereAnomaly
			m.uploadStep = 0
			m.reason = reasonSevereDetected
			m.changedAt = at
			changed = true
		} else if fresh {
			// A new severe series re-arms the initial cadence. Repeating critical samples
			// from a series already counted here do not, which keeps the backoff meaningful.
			m.uploadStep = 0
			m.reason = reasonNewSevere
			m.changedAt = at
			changed = true
		}
		for key := range critical {
			m.severeSeries[key] = at
		}
	case contract.SamplingTierAnomaly:
		if m.tier != contract.SamplingTierAnomaly {
			m.tier = contract.SamplingTierAnomaly
			m.uploadStep = 0
			m.reason = reasonAnomalyConfirmed
			m.changedAt = at
			changed = true
		}
	case contract.SamplingTierNormal:
		if m.tier != contract.SamplingTierNormal {
			m.tier = contract.SamplingTierNormal
			m.uploadStep = 0
			m.reason = reasonRecovered
			m.changedAt = at
			changed = true
		}
	}

	if m.samplingIntervalLocked() != beforeSampling || m.uploadIntervalLocked() != beforeUpload {
		changed = true
	}
	return changed
}

// advanceUpload moves the severe backoff to the next step.
//
// It is called once per upload cycle, not per sample. The returned value reports whether the
// cadence changed, so the runtime can wake the upload loop only when the wait really moved.
func (m *adaptiveStateMachine) advanceUpload() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tier != contract.SamplingTierSevereAnomaly || m.uploadStep >= severeBackoffSteps {
		return false
	}
	m.uploadStep++
	m.reason = reasonSevereBackoff
	m.changedAt = m.now().UTC()
	return true
}

// samplingIntervalLocked is the helper for callers that already hold the lock.
func (m *adaptiveStateMachine) samplingIntervalLocked() time.Duration {
	switch m.tier {
	case contract.SamplingTierAnomaly:
		return m.anomalySampling
	case contract.SamplingTierSevereAnomaly:
		return m.severeSampling
	default:
		return m.normalSampling
	}
}

// uploadIntervalLocked is the helper for callers that already hold the lock.
func (m *adaptiveStateMachine) uploadIntervalLocked() time.Duration {
	switch m.tier {
	case contract.SamplingTierAnomaly:
		return m.anomalyUpload
	case contract.SamplingTierSevereAnomaly:
		switch m.uploadStep {
		case 0:
			return m.severeUpload
		case 1:
			return m.anomalyUpload
		default:
			return m.normalUpload
		}
	default:
		return m.normalUpload
	}
}

// uploadTierFor maps a sampling tier onto the wire upload tier.
func uploadTierFor(tier contract.SamplingTier) contract.UploadTier {
	switch tier {
	case contract.SamplingTierAnomaly:
		return contract.UploadTierAnomaly
	case contract.SamplingTierSevereAnomaly:
		return contract.UploadTierSevereAnomaly
	default:
		return contract.UploadTierNormal
	}
}
