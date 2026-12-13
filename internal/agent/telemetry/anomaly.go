package telemetry

import (
	"math"
	"sort"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Rolling median + MAD anomaly detector.
//
// The detector is intentionally local to the Agent. A metric is sampled every minute, and
// sending every sample to the Control Plane to decide whether it is unusual would both defeat
// the low-density upload design and make detection depend on network availability. The
// Control Plane remains authoritative for the policy: window size, multipliers, confirmation
// count and recovery ratio all arrive in the accepted revision.
//
// The rules follow the Issue #32 acceptance criteria:
//
//   - Cold start: fewer than ColdStartSamples observations means the detector learns and
//     never declares an anomaly. Calling a new Agent's first sample an anomaly would produce
//     a false alert on every fresh enrollment.
//   - Ordinary anomalies need ConsecutiveConfirmationSamples warning samples. Severe anomalies
//     are single-sample events, because a critical threshold is already the high-confidence
//     signal.
//   - Recovery uses an independent, lower threshold: RecoveryThresholdRatio times the warning
//     multiplier, confirmed over the same number of samples. A value that merely stops
//     getting worse is not recovered.
//   - Learning pauses during a confirmed anomaly. The samples that triggered the anomaly are
//     therefore not folded into the baseline that must detect the next one.
//   - A baseline that has not been observed for BaselineMaxAge is expired and relearned.
//     The rolling window also lets a gradual shift be learned; the explicit reset is the
//     operator escape hatch for a sudden but legitimate environment change.
const (
	// DefaultBaselineMaxAge expires a baseline that has not seen a sample for this long.
	DefaultBaselineMaxAge = 7 * 24 * time.Hour
	// DefaultColdStartSamples is the number of observations required before judging.
	DefaultColdStartSamples = 30
	// madConsistencyFactor converts a median absolute deviation into a standard-deviation
	// estimate under a normal distribution.
	madConsistencyFactor = 0.6744897501960817
	// madEpsilon keeps a zero-MAD constant series from dividing by zero. The floor is a
	// relative epsilon, so a metric reported in bytes and a ratio are both treated sanely.
	madEpsilon = 1e-9
)

// seriesBaseline is the learned state of one dimensioned series.
type seriesBaseline struct {
	values   []float64
	lastSeen time.Time

	severity       anomalyLevel
	warningStreak  int
	recoveryStreak int
	// pending holds warning candidates that have not been confirmed. They are committed to
	// the window only if the warning resolves; a confirmed anomaly discards them so the
	// baseline is not poisoned by the event it is supposed to detect.
	pending []float64

	hasCounter bool
	previous   float64
}

// detectorConfig are the local bounds that are not carried by the contract policy.
type detectorConfig struct {
	maxAge    time.Duration
	coldStart int
}

// Detector learns one baseline per dimensioned series and emits verdicts.
type Detector struct {
	mu sync.Mutex

	policy domain.AnomalyPolicy
	config detectorConfig
	series map[string]*seriesBaseline
}

// newDetector builds a detector with the accepted policy.
func newDetector(policy domain.AnomalyPolicy, config detectorConfig) *Detector {
	if config.maxAge <= 0 {
		config.maxAge = DefaultBaselineMaxAge
	}
	if config.coldStart <= 0 {
		config.coldStart = DefaultColdStartSamples
	}
	return &Detector{
		policy: policy,
		config: config,
		series: make(map[string]*seriesBaseline),
	}
}

// setMaxAge updates the baseline freshness bound derived from the accepted policy.
func (d *Detector) setMaxAge(maxAge time.Duration) {
	if maxAge <= 0 {
		maxAge = DefaultBaselineMaxAge
	}
	d.mu.Lock()
	d.config.maxAge = maxAge
	d.mu.Unlock()
}

// setPolicy installs a new accepted policy without discarding learned baselines.
func (d *Detector) setPolicy(policy domain.AnomalyPolicy) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.policy = policy
	if policy.WindowSamples > 0 {
		for _, baseline := range d.series {
			if len(baseline.values) > policy.WindowSamples {
				baseline.values = append([]float64(nil), baseline.values[len(baseline.values)-policy.WindowSamples:]...)
			}
			if len(baseline.pending) > policy.WindowSamples {
				baseline.pending = append([]float64(nil), baseline.pending[len(baseline.pending)-policy.WindowSamples:]...)
			}
		}
	}
}

// resetAll forgets every learned baseline. It is the local half of the administrator reset:
// the next samples are treated as a cold start again.
func (d *Detector) resetAll() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.series = make(map[string]*seriesBaseline)
}

// observe evaluates one collection and returns one verdict per numeric series.
//
// The call is synchronous with the collection loop, so a slow window (at most 1440 values)
// cannot race another evaluation. Sorting a 1440-element window once per minute is small
// compared with the procfs collection that produced it.
func (d *Detector) observe(samples []generated.MetricSample, at time.Time) []Verdict {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.policy.Enabled || len(samples) == 0 {
		return nil
	}

	verdicts := make([]Verdict, 0, len(samples))
	for _, sample := range samples {
		if sample.Kind == generated.MetricKindState {
			// A state transition is expected behaviour, not a numeric outlier. The state's
			// history is preserved by the state aggregation and the transition count.
			continue
		}
		key := seriesDimensionKey(sample)
		baseline := d.series[key]
		if baseline == nil {
			baseline = &seriesBaseline{lastSeen: at}
			d.series[key] = baseline
		}
		if !baseline.lastSeen.IsZero() && at.Sub(baseline.lastSeen) > d.config.maxAge {
			*baseline = seriesBaseline{lastSeen: at}
		}
		baseline.lastSeen = at

		value, ok := d.observationLocked(baseline, sample)
		if !ok {
			verdicts = append(verdicts, Verdict{
				Key:       key,
				SeriesKey: sample.SeriesKey,
				Level:     levelNormal,
				ColdStart: true,
			})
			continue
		}
		verdicts = append(verdicts, d.evaluateLocked(key, sample.SeriesKey, baseline, value))
	}
	return verdicts
}

// observationLocked converts a sample into the value the baseline watches.
//
// A counter's absolute value grows forever, so comparing it with a rolling median is
// meaningless. The detector watches the per-sample increment instead. A detected reset
// contributes the post-reset value, which is the amount observed since the reset.
func (d *Detector) observationLocked(baseline *seriesBaseline, sample generated.MetricSample) (float64, bool) {
	if sample.Kind != generated.MetricKindCounter {
		return sample.Value, true
	}
	if !baseline.hasCounter {
		baseline.hasCounter = true
		baseline.previous = sample.Value
		return 0, false
	}
	value := sample.Value - baseline.previous
	if sample.Value < baseline.previous {
		value = sample.Value
	}
	baseline.previous = sample.Value
	return value, true
}

// evaluateLocked applies cold start, confirmation and recovery to one observation.
func (d *Detector) evaluateLocked(key, seriesKey string, baseline *seriesBaseline, value float64) Verdict {
	verdict := Verdict{Key: key, SeriesKey: seriesKey, Level: baseline.severity}
	if len(baseline.values) < d.config.coldStart {
		baseline.values = appendWindow(baseline.values, value, d.policy.WindowSamples)
		verdict.ColdStart = true
		return verdict
	}

	median, mad := medianAndMAD(baseline.values)
	scale := mad
	if scale <= 0 {
		// A zero MAD is common for a quantised or low-dispersion series: one repeated
		// median value can make half the deviations zero. Dividing by the raw MAD would
		// then turn ordinary 0.5-unit jitter into a critical score. The mean absolute
		// deviation is a stable fallback while still keeping a genuinely constant series
		// at the relative-epsilon floor.
		scale = meanAbsoluteDeviation(baseline.values, median)
	}
	score := robustScore(value, median, scale)
	verdict.Score = score
	verdict.Threshold = d.policy.MADMultiplierWarning

	raw := levelNormal
	switch {
	case score >= d.policy.MADMultiplierCritical:
		raw = levelCritical
		verdict.Threshold = d.policy.MADMultiplierCritical
	case score >= d.policy.MADMultiplierWarning:
		raw = levelWarning
	}

	previous := baseline.severity
	switch previous {
	case levelNormal:
		switch raw {
		case levelCritical:
			baseline.severity = levelCritical
			baseline.warningStreak = 0
			baseline.recoveryStreak = 0
			baseline.pending = nil
			d.learnLocked(baseline, value)
		case levelWarning:
			baseline.warningStreak++
			baseline.pending = appendWindow(baseline.pending, value, d.policy.WindowSamples)
			if baseline.warningStreak >= d.policy.ConsecutiveConfirmationSamples {
				baseline.severity = levelWarning
				baseline.pending = nil
				baseline.recoveryStreak = 0
				d.learnLocked(baseline, value)
			}
		default:
			baseline.warningStreak = 0
			d.commitPending(baseline)
			d.learnLocked(baseline, value)
		}
	case levelWarning, levelCritical:
		recoveryThreshold := d.policy.MADMultiplierWarning * d.policy.RecoveryThresholdRatio
		if raw == levelNormal && score <= recoveryThreshold {
			baseline.recoveryStreak++
			if baseline.recoveryStreak >= d.policy.ConsecutiveConfirmationSamples {
				baseline.severity = levelNormal
				baseline.recoveryStreak = 0
				baseline.warningStreak = 0
				verdict.Recovered = true
				d.learnLocked(baseline, value)
			}
		} else {
			baseline.recoveryStreak = 0
			if raw == levelCritical {
				baseline.severity = levelCritical
			}
			d.learnLocked(baseline, value)
		}
	}

	verdict.Level = baseline.severity
	verdict.Previous = previous
	verdict.Changed = verdict.Level != previous
	return verdict
}

// commitPending folds unconfirmed warning candidates into the window when the warning
// resolves. The current observation is appended separately by learnLocked.
func (d *Detector) commitPending(baseline *seriesBaseline) {
	for _, value := range baseline.pending {
		baseline.values = appendWindow(baseline.values, value, d.policy.WindowSamples)
	}
	baseline.pending = nil
}

// learnLocked appends one value to the baseline unless learning is paused.
func (d *Detector) learnLocked(baseline *seriesBaseline, value float64) {
	if d.policy.LearningPausedDuringAnomaly && baseline.severity != levelNormal {
		return
	}
	baseline.values = appendWindow(baseline.values, value, d.policy.WindowSamples)
}

// appendWindow appends value and keeps at most limit elements, dropping the oldest.
func appendWindow(values []float64, value float64, limit int) []float64 {
	if limit <= 0 {
		limit = 1440
	}
	values = append(values, value)
	if len(values) > limit {
		values = append([]float64(nil), values[len(values)-limit:]...)
	}
	return values
}

// medianAndMAD returns the rolling median and median absolute deviation.
func medianAndMAD(values []float64) (float64, float64) {
	if len(values) == 0 {
		return 0, 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	median := medianOfSorted(sorted)
	deviations := make([]float64, len(values))
	for index, value := range values {
		deviations[index] = math.Abs(value - median)
	}
	sort.Float64s(deviations)
	return median, medianOfSorted(deviations)
}

// medianOfSorted returns the median of an already sorted slice.
func medianOfSorted(sorted []float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	middle := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[middle]
	}
	return (sorted[middle-1] + sorted[middle]) / 2
}

// meanAbsoluteDeviation returns the mean absolute deviation from the median.
func meanAbsoluteDeviation(values []float64, median float64) float64 {
	if len(values) == 0 {
		return 0
	}
	total := 0.0
	for _, value := range values {
		total += math.Abs(value - median)
	}
	return total / float64(len(values))
}

// robustScore returns the MAD-based z-score. A zero scale is real for a constant series; the
// relative floor keeps that series from treating floating-point noise as an anomaly while
// still noticing a meaningful change.
func robustScore(value, median, scale float64) float64 {
	if scale <= 0 {
		scale = math.Max(math.Abs(median)*1e-3, madEpsilon)
	}
	return madConsistencyFactor * math.Abs(value-median) / scale
}

// seriesDimensionKey builds a stable identity including labels. The raw byte separator cannot
// appear in a label key or value under the contract, so two different dimension sets cannot
// collide.
func seriesDimensionKey(sample generated.MetricSample) string {
	key := sample.SeriesKey
	if len(sample.Labels) == 0 {
		return key
	}
	dimensions := make([]string, 0, len(sample.Labels))
	for name, value := range sample.Labels {
		dimensions = append(dimensions, name+"="+value)
	}
	sort.Strings(dimensions)
	for _, dimension := range dimensions {
		key += "\x00" + dimension
	}
	return key
}

// BaselineSamples reports how many observations a series has learned. Tests use it to prove
// that learning pauses during an anomaly and resumes after recovery.
func (d *Detector) BaselineSamples(key string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	baseline := d.series[key]
	if baseline == nil {
		return 0
	}
	return len(baseline.values)
}
