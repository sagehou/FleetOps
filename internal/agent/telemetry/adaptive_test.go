package telemetry

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// adaptiveTestRevision is the documented baseline used by the state-machine tests.
func adaptiveTestRevision() config.Revision {
	revision := config.DefaultRevision(testTime())
	revision.CollectionInterval = 60 * time.Second
	revision.SamplingAnomaly = 15 * time.Second
	revision.SamplingSevere = 5 * time.Second
	revision.UploadInterval = 15 * time.Minute
	revision.UploadAnomaly = 5 * time.Minute
	revision.UploadSevereInitial = time.Minute
	revision.Anomaly = domain.DefaultAnomalyPolicy()
	return revision
}

func testTime() time.Time {
	return time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

func gaugeSample(series string, value float64, at time.Time) generated.MetricSample {
	return generated.MetricSample{
		SampleID:  "sample-" + series,
		SeriesKey: series,
		Kind:      generated.MetricKindGauge,
		Unit:      generated.MetricUnitPercent,
		Value:     value,
		SampledAt: at,
	}
}

// TestAdaptiveSamplingTiersUsePolicyCadence proves each tier uses the accepted policy's
// cadence and the upload backoff steps through the documented sequence.
func TestAdaptiveSamplingTiersUsePolicyCadence(t *testing.T) {
	t.Parallel()

	now := testTime()
	machine := newAdaptiveStateMachine(adaptiveTestRevision(), 3, func() time.Time { return now })
	if got := machine.samplingInterval(); got != 60*time.Second {
		t.Fatalf("normal sampling = %s, want 60s", got)
	}

	if !machine.observe([]Verdict{{Key: "cpu", Level: levelWarning}}, now) {
		t.Fatal("ordinary anomaly did not change the cadence")
	}
	state := machine.state()
	if state.SamplingTier != contract.SamplingTierAnomaly ||
		state.SamplingInterval != 15*time.Second ||
		state.UploadInterval != 5*time.Minute {
		t.Fatalf("anomaly state = %+v, want 15s sampling and 5m upload", state)
	}

	if !machine.observe([]Verdict{{Key: "cpu", Level: levelCritical}}, now) {
		t.Fatal("severe anomaly did not change the cadence")
	}
	state = machine.state()
	if state.SamplingTier != contract.SamplingTierSevereAnomaly ||
		state.SamplingInterval != 5*time.Second ||
		state.UploadInterval != time.Minute {
		t.Fatalf("severe state = %+v, want 5s sampling and 1m upload", state)
	}
}

// TestUploadBackoffRaisesAndRecovers proves the severe upload cadence backs off to the
// anomaly cadence and then to normal, and that recovery restores normal immediately.
func TestUploadBackoffRaisesAndRecovers(t *testing.T) {
	t.Parallel()

	now := testTime()
	machine := newAdaptiveStateMachine(adaptiveTestRevision(), 3, func() time.Time { return now })
	machine.observe([]Verdict{{Key: "cpu", Level: levelCritical}}, now)
	if got := machine.uploadInterval(); got != time.Minute {
		t.Fatalf("severe initial upload = %s, want 1m", got)
	}
	if !machine.advanceUpload() {
		t.Fatal("first backoff step did not change the cadence")
	}
	if got := machine.uploadInterval(); got != 5*time.Minute {
		t.Fatalf("severe upload after one step = %s, want 5m", got)
	}
	if !machine.advanceUpload() {
		t.Fatal("second backoff step did not change the cadence")
	}
	if got := machine.uploadInterval(); got != 15*time.Minute {
		t.Fatalf("severe upload after two steps = %s, want 15m", got)
	}
	if machine.advanceUpload() {
		t.Fatal("backoff advanced beyond the documented maximum")
	}

	// Recovery is a normal verdict for the only severe series.
	machine.observe([]Verdict{{Key: "cpu", Level: levelNormal}}, now)
	state := machine.state()
	if state.SamplingTier != contract.SamplingTierNormal ||
		state.SamplingInterval != 60*time.Second ||
		state.UploadInterval != 15*time.Minute ||
		state.Reason != reasonRecovered {
		t.Fatalf("recovered state = %+v, want normal cadence and reason %q", state, reasonRecovered)
	}
}

// TestSevereAnomalyRearmsUploadBackoff proves a new severe series re-arms the initial cadence
// while a repeated critical sample from the same series does not.
func TestSevereAnomalyRearmsUploadBackoff(t *testing.T) {
	t.Parallel()

	now := testTime()
	machine := newAdaptiveStateMachine(adaptiveTestRevision(), 3, func() time.Time { return now })
	machine.observe([]Verdict{{Key: "cpu", Level: levelCritical}}, now)
	machine.advanceUpload()
	machine.advanceUpload()
	if got := machine.uploadInterval(); got != 15*time.Minute {
		t.Fatalf("backoff did not reach 15m: %s", got)
	}

	// The same series repeating critical must not reset the backoff.
	machine.observe([]Verdict{{Key: "cpu", Level: levelCritical}}, now)
	if got := machine.uploadInterval(); got != 15*time.Minute {
		t.Fatalf("repeated critical sample reset the backoff to %s", got)
	}

	// A new severe series is a new incident signal and does reset it.
	machine.observe([]Verdict{
		{Key: "cpu", Level: levelCritical},
		{Key: "memory", Level: levelCritical},
	}, now)
	if got := machine.uploadInterval(); got != time.Minute {
		t.Fatalf("new severe series did not re-arm the initial cadence: %s", got)
	}
	if state := machine.state(); state.Reason != reasonNewSevere {
		t.Fatalf("reason = %q, want %q", state.Reason, reasonNewSevere)
	}

	// Recovery removes the series; the next critical sample is new again.
	machine.observe([]Verdict{
		{Key: "cpu", Level: levelNormal},
		{Key: "memory", Level: levelNormal},
	}, now)
	machine.observe([]Verdict{{Key: "cpu", Level: levelCritical}}, now)
	if got := machine.uploadInterval(); got != time.Minute {
		t.Fatalf("recurring severe anomaly did not re-arm the initial cadence: %s", got)
	}
}

// TestMultiMetricJointWarningEscalates proves several independent warning series in one cycle
// are treated as a severe host condition.
func TestMultiMetricJointWarningEscalates(t *testing.T) {
	t.Parallel()

	now := testTime()
	machine := newAdaptiveStateMachine(adaptiveTestRevision(), 3, func() time.Time { return now })
	machine.observe([]Verdict{
		{Key: "cpu", Level: levelWarning},
		{Key: "memory", Level: levelWarning},
		{Key: "disk", Level: levelWarning},
	}, now)
	state := machine.state()
	if state.SamplingTier != contract.SamplingTierSevereAnomaly ||
		state.SamplingInterval != 5*time.Second {
		t.Fatalf("joint warning state = %+v, want severe sampling", state)
	}
}

// TestMADDetectorColdStartAndConfirmation proves cold start never judges, an ordinary
// anomaly needs consecutive confirmation, and a severe anomaly needs only one sample.
func TestMADDetectorColdStartAndConfirmation(t *testing.T) {
	t.Parallel()

	detector := newDetector(domain.DefaultAnomalyPolicy(), detectorConfig{})
	now := testTime()
	series := "system.cpu.usage_percent"
	for index := 0; index < 40; index++ {
		value := 99.5
		if index%2 == 0 {
			value = 100.5
		}
		_ = detector.observe([]generated.MetricSample{gaugeSample(series, value, now)}, now)
	}
	if got := detector.BaselineSamples(series); got != 40 {
		t.Fatalf("baseline samples = %d, want 40 after cold start", got)
	}

	var verdict Verdict
	for index := 0; index < 3; index++ {
		verdicts := detector.observe([]generated.MetricSample{gaugeSample(series, 103, now)}, now)
		if len(verdicts) != 1 {
			t.Fatalf("verdicts = %d, want 1", len(verdicts))
		}
		verdict = verdicts[0]
	}
	if verdict.Level != levelWarning || !verdict.Changed {
		t.Fatalf("verdict = %+v, want a confirmed warning", verdict)
	}
	if got := detector.BaselineSamples(series); got != 40 {
		t.Fatalf("baseline grew to %d while the anomaly was active", got)
	}

	verdicts := detector.observe([]generated.MetricSample{gaugeSample(series, 110, now)}, now)
	if len(verdicts) != 1 || verdicts[0].Level != levelCritical || !verdicts[0].Changed {
		t.Fatalf("critical verdict = %+v, want an immediate severe warning", verdicts)
	}
}

// TestMADDetectorRecoveryThresholdAndLearningPause proves recovery needs the independent
// ratio-confirmed threshold and that learning resumes only after recovery.
func TestMADDetectorRecoveryThresholdAndLearningPause(t *testing.T) {
	t.Parallel()

	detector := newDetector(domain.DefaultAnomalyPolicy(), detectorConfig{})
	now := testTime()
	series := "system.memory.used_bytes"
	for index := 0; index < 40; index++ {
		value := 99.5
		if index%2 == 0 {
			value = 100.5
		}
		_ = detector.observe([]generated.MetricSample{gaugeSample(series, value, now)}, now)
	}
	for index := 0; index < 3; index++ {
		_ = detector.observe([]generated.MetricSample{gaugeSample(series, 103, now)}, now)
	}
	before := detector.BaselineSamples(series)
	for index := 0; index < 20; index++ {
		_ = detector.observe([]generated.MetricSample{gaugeSample(series, 103, now)}, now)
	}
	if got := detector.BaselineSamples(series); got != before {
		t.Fatalf("baseline grew from %d to %d while the anomaly persisted", before, got)
	}

	var recovered Verdict
	for index := 0; index < 3; index++ {
		verdicts := detector.observe([]generated.MetricSample{gaugeSample(series, 100, now)}, now)
		if len(verdicts) == 0 {
			t.Fatal("no verdict during recovery")
		}
		recovered = verdicts[0]
	}
	if !recovered.Recovered || recovered.Level != levelNormal {
		t.Fatalf("recovery verdict = %+v, want normal with Recovered", recovered)
	}
	if got := detector.BaselineSamples(series); got != before+1 {
		t.Fatalf("baseline after recovery = %d, want %d", got, before+1)
	}
}

// TestMADDetectorExpiresAndRelearns proves a stale baseline is discarded and rebuilt.
func TestMADDetectorExpiresAndRelearns(t *testing.T) {
	t.Parallel()

	detector := newDetector(domain.DefaultAnomalyPolicy(), detectorConfig{
		maxAge:    time.Hour,
		coldStart: 30,
	})
	now := testTime()
	series := "system.load.1"
	for index := 0; index < 30; index++ {
		_ = detector.observe([]generated.MetricSample{gaugeSample(series, 1, now)}, now)
	}
	if got := detector.BaselineSamples(series); got != 30 {
		t.Fatalf("baseline samples = %d, want 30", got)
	}

	verdicts := detector.observe([]generated.MetricSample{
		gaugeSample(series, 100, now.Add(2*time.Hour)),
	}, now.Add(2*time.Hour))
	if len(verdicts) != 1 || !verdicts[0].ColdStart {
		t.Fatalf("expired baseline verdict = %+v, want a cold start", verdicts)
	}
	if got := detector.BaselineSamples(series); got != 1 {
		t.Fatalf("expired baseline kept %d samples, want 1", got)
	}
}

// TestAggregateGaugeCounterAndStateWindows proves the three contract aggregation shapes.
func TestAggregateGaugeCounterAndStateWindows(t *testing.T) {
	t.Parallel()

	now := testTime()
	gauge := []generated.MetricSample{
		gaugeSample("system.cpu.usage_percent", 10, now),
		gaugeSample("system.cpu.usage_percent", 30, now.Add(60*time.Second)),
		gaugeSample("system.cpu.usage_percent", 20, now.Add(120*time.Second)),
	}
	acc := newMetricAccumulator(gauge[0])
	acc.add(gauge[1])
	acc.add(gauge[2])
	item := acc.item()
	if item.SampleCount != 3 || item.Min == nil || *item.Min != 10 ||
		item.Max == nil || *item.Max != 30 || item.Avg == nil || *item.Avg != 20 ||
		item.Last == nil || *item.Last != 20 {
		t.Fatalf("gauge item = %+v, want min=10 max=30 avg=20 last=20", item)
	}

	counterSamples := []generated.MetricSample{
		counterSample("system.network.received_bytes", 100, now),
		counterSample("system.network.received_bytes", 150, now.Add(60*time.Second)),
		counterSample("system.network.received_bytes", 120, now.Add(120*time.Second)),
	}
	counter := newMetricAccumulator(counterSamples[0])
	counter.add(counterSamples[1])
	counter.add(counterSamples[2])
	counterItem := counter.item()
	if counterItem.Delta == nil || *counterItem.Delta != 170 {
		t.Fatalf("counter delta = %v, want 170 after the 50 increment and reset to 120", counterItem.Delta)
	}
	if counterItem.RatePerSecond == nil || *counterItem.RatePerSecond <= 1.4 || *counterItem.RatePerSecond >= 1.5 {
		t.Fatalf("counter rate = %v, want about 170/120", counterItem.RatePerSecond)
	}

	stateSamples := []generated.MetricSample{
		stateSample("systemd.unit.active_state", "active", now),
		stateSample("systemd.unit.active_state", "active", now.Add(60*time.Second)),
		stateSample("systemd.unit.active_state", "failed", now.Add(120*time.Second)),
	}
	stateMetric := newMetricAccumulator(stateSamples[0])
	stateMetric.add(stateSamples[1])
	stateMetric.add(stateSamples[2])
	stateItem := stateMetric.item()
	if stateItem.StateValue == nil || *stateItem.StateValue != "failed" {
		t.Fatalf("state value = %v, want failed", stateItem.StateValue)
	}
	if stateItem.Transitions == nil || *stateItem.Transitions != 1 {
		t.Fatalf("state transitions = %v, want 1", stateItem.Transitions)
	}
	if stateItem.Labels != nil {
		t.Fatalf("unlabelled state item carries labels %v, want nil", stateItem.Labels)
	}
}

// TestAggregateLabelledCounterAndStateByDimension proves the aggregation key is
// (series_key, labels): the same label set merges, different sets bucket separately, and the
// emitted rollup carries its labels. A labelled gauge remains raw, preserving Gauge behaviour.
func TestAggregateLabelledCounterAndStateByDimension(t *testing.T) {
	t.Parallel()

	now := testTime()
	manager := &Manager{
		config: Config{
			MaxBufferedSamples: 100,
			MaxBufferedBytes:   1 << 20,
			MaxAggregateSeries: 100,
		},
		logger:     testLogger(),
		aggregates: make(map[string]*metricAccumulator),
		adaptive:   newAdaptiveStateMachine(adaptiveTestRevision(), 3, func() time.Time { return now }),
	}
	labelledCounter := func(interfaceName string, value float64, at time.Time) generated.MetricSample {
		sample := counterSample("system.network.received_bytes", value, at)
		sample.SampleID = "counter-" + interfaceName + "-" + at.Format("150405")
		sample.Labels = map[string]string{"interface": interfaceName}
		return sample
	}
	labelledState := func(unit, state string, at time.Time) generated.MetricSample {
		sample := stateSample("systemd.unit.active_state", state, at)
		sample.SampleID = "state-" + unit + "-" + at.Format("150405")
		sample.Labels = map[string]string{"unit": unit}
		return sample
	}
	labelledGauge := gaugeSample("system.disk.used_bytes", 10, now)
	labelledGauge.SampleID = "gauge-mount"
	labelledGauge.Labels = map[string]string{"mount": "/"}
	mountCounter := func(value float64, at time.Time) generated.MetricSample {
		sample := counterSample("system.disk.read_bytes", value, at)
		sample.SampleID = "mount-counter-" + at.Format("150405")
		sample.Labels = map[string]string{"mount": "/"}
		return sample
	}

	manager.ingestSamples([]generated.MetricSample{
		labelledCounter("eth0", 100, now),
		labelledCounter("eth0", 150, now.Add(60*time.Second)),
		labelledCounter("eth1", 10, now),
		labelledCounter("eth1", 30, now.Add(60*time.Second)),
		labelledState("nginx.service", "active", now),
		labelledState("nginx.service", "failed", now.Add(60*time.Second)),
		labelledState("certbot.timer", "active", now),
		labelledState("certbot.timer", "active", now.Add(60*time.Second)),
		mountCounter(1000, now),
		mountCounter(1005, now.Add(60*time.Second)),
		labelledGauge,
	})

	if len(manager.aggregates) != 5 {
		t.Fatalf("open dimension windows = %d, want 5 (two interfaces, one mount and two units)", len(manager.aggregates))
	}
	if len(manager.pending) != 1 {
		t.Fatalf("raw pending = %d, want the labelled gauge only", len(manager.pending))
	}
	if manager.pending[0].Sample.Labels["mount"] != "/" {
		t.Fatalf("raw gauge lost its labels: %+v", manager.pending[0].Sample.Labels)
	}

	eth0 := manager.aggregates[domain.MetricDimensionKey("system.network.received_bytes", map[string]string{"interface": "eth0"})]
	if eth0 == nil {
		t.Fatal("eth0 counter window is missing")
	}
	eth0Item := eth0.item()
	if eth0Item.Labels["interface"] != "eth0" || eth0Item.SampleCount != 2 ||
		eth0Item.Delta == nil || *eth0Item.Delta != 50 {
		t.Fatalf("eth0 counter item = %+v, want labels interface=eth0 count=2 delta=50", eth0Item)
	}
	eth1 := manager.aggregates[domain.MetricDimensionKey("system.network.received_bytes", map[string]string{"interface": "eth1"})]
	if eth1 == nil {
		t.Fatal("eth1 counter window is missing")
	}
	eth1Item := eth1.item()
	if eth1Item.Labels["interface"] != "eth1" || eth1Item.Delta == nil || *eth1Item.Delta != 20 {
		t.Fatalf("eth1 counter item = %+v, want labels interface=eth1 delta=20", eth1Item)
	}

	nginx := manager.aggregates[domain.MetricDimensionKey("systemd.unit.active_state", map[string]string{"unit": "nginx.service"})]
	if nginx == nil {
		t.Fatal("nginx state window is missing")
	}
	nginxItem := nginx.item()
	if nginxItem.Labels["unit"] != "nginx.service" ||
		nginxItem.StateValue == nil || *nginxItem.StateValue != "failed" ||
		nginxItem.Transitions == nil || *nginxItem.Transitions != 1 ||
		nginxItem.SampleCount != 2 {
		t.Fatalf("nginx state item = %+v, want labels unit=nginx.service state=failed transitions=1", nginxItem)
	}
	certbot := manager.aggregates[domain.MetricDimensionKey("systemd.unit.active_state", map[string]string{"unit": "certbot.timer"})]
	if certbot == nil {
		t.Fatal("certbot state window is missing")
	}
	certbotItem := certbot.item()
	if certbotItem.Labels["unit"] != "certbot.timer" ||
		certbotItem.StateValue == nil || *certbotItem.StateValue != "active" ||
		certbotItem.Transitions == nil || *certbotItem.Transitions != 0 {
		t.Fatalf("certbot state item = %+v, want labels unit=certbot.timer state=active transitions=0", certbotItem)
	}
	mount := manager.aggregates[domain.MetricDimensionKey("system.disk.read_bytes", map[string]string{"mount": "/"})]
	if mount == nil {
		t.Fatal("mount-labelled counter window is missing")
	}
	mountItem := mount.item()
	if mountItem.Labels["mount"] != "/" || mountItem.Delta == nil || *mountItem.Delta != 5 ||
		mountItem.SampleCount != 2 {
		t.Fatalf("mount counter item = %+v, want labels mount=/ count=2 delta=5", mountItem)
	}
}

// TestAggregateCardinalityBoundDropsOldestDimension proves the open-window bound applies to
// dimension combinations: the 2001st (series_key, labels) combination drops the oldest window
// and records the drop, so high-cardinality input cannot grow memory without bound.
func TestAggregateCardinalityBoundDropsOldestDimension(t *testing.T) {
	t.Parallel()

	now := testTime()
	var logs bytes.Buffer
	manager := &Manager{
		config: Config{
			MaxBufferedSamples: 5000,
			MaxBufferedBytes:   8 << 20,
			MaxAggregateSeries: defaultMaxAggregateSeries,
		},
		logger:     slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		aggregates: make(map[string]*metricAccumulator),
		adaptive:   newAdaptiveStateMachine(adaptiveTestRevision(), 3, func() time.Time { return now }),
	}
	samples := make([]generated.MetricSample, 0, defaultMaxAggregateSeries+1)
	for index := 0; index <= defaultMaxAggregateSeries; index++ {
		sample := counterSample("system.network.received_bytes", float64(index), now.Add(time.Duration(index)*time.Second))
		sample.SampleID = "dimension-" + string(rune('0'+index%10)) + "-" + time.Duration(index).String()
		sample.Labels = map[string]string{"interface": "eth" + time.Duration(index).String()}
		samples = append(samples, sample)
	}
	manager.ingestSamples(samples)

	if len(manager.aggregates) != defaultMaxAggregateSeries {
		t.Fatalf("open dimension windows = %d, want the bound %d", len(manager.aggregates), defaultMaxAggregateSeries)
	}
	firstKey := domain.MetricDimensionKey("system.network.received_bytes", map[string]string{"interface": "eth0s"})
	if _, ok := manager.aggregates[firstKey]; ok {
		t.Fatal("the oldest dimension window survived past the cardinality bound")
	}
	lastKey := domain.MetricDimensionKey("system.network.received_bytes",
		map[string]string{"interface": "eth" + time.Duration(defaultMaxAggregateSeries).String()})
	if _, ok := manager.aggregates[lastKey]; !ok {
		t.Fatal("the newest dimension window was not retained at the cardinality bound")
	}
	if len(manager.pending) != 0 {
		t.Fatalf("raw pending = %d, want 0 when the bound trims windows instead of bypassing aggregation", len(manager.pending))
	}
	if !strings.Contains(logs.String(), "dropped the oldest window") {
		t.Fatalf("cardinality bound did not log the dropped window: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "eth0s") {
		t.Fatalf("cardinality log does not identify the dropped dimension: %s", logs.String())
	}
}

// TestIngestionAggregatesNormalAndUploadsAnomalyRaw proves the routing decision: normal
// label-free series open one window, anomaly samples stay raw, and a labelled gauge stays raw
// because Gauge aggregation keeps its original behaviour. Labelled Counter and State series
// open dimensional windows (covered by TestAggregateLabelledCounterAndStateByDimension).
func TestIngestionAggregatesNormalAndUploadsAnomalyRaw(t *testing.T) {
	t.Parallel()

	now := testTime()
	revision := adaptiveTestRevision()
	manager := &Manager{
		config: Config{
			MaxBufferedSamples: 100,
			MaxBufferedBytes:   1 << 20,
			MaxAggregateSeries: 10,
		},
		logger:     testLogger(),
		aggregates: make(map[string]*metricAccumulator),
		adaptive:   newAdaptiveStateMachine(revision, 3, func() time.Time { return now }),
	}

	manager.ingestSamples([]generated.MetricSample{
		gaugeSample("system.cpu.usage_percent", 12, now),
		{
			SampleID:  "labelled",
			SeriesKey: "system.disk.used_bytes",
			Kind:      generated.MetricKindGauge,
			Unit:      generated.MetricUnitBytes,
			Value:     10,
			Labels:    map[string]string{"mount": "/"},
			SampledAt: now,
		},
	})
	if len(manager.aggregates) != 1 {
		t.Fatalf("open aggregation windows = %d, want 1", len(manager.aggregates))
	}
	if len(manager.pending) != 1 {
		t.Fatalf("raw pending = %d, want the labelled sample only", len(manager.pending))
	}

	manager.adaptive.observe([]Verdict{{Key: "cpu", Level: levelCritical}}, now)
	manager.ingestSamples([]generated.MetricSample{
		gaugeSample("system.cpu.usage_percent", 90, now.Add(5*time.Second)),
	})
	if len(manager.pending) != 2 {
		t.Fatalf("raw pending after severe = %d, want the new raw anomaly sample", len(manager.pending))
	}
	if manager.pending[1].Tier != generated.UploadTierSevereAnomaly {
		t.Fatalf("anomaly sample tier = %q, want severe_anomaly", manager.pending[1].Tier)
	}
	if got := manager.SamplingInterval(); got != 5*time.Second {
		t.Fatalf("sampling interval = %s, want 5s", got)
	}
}

// counterSample builds a cumulative counter sample.
func counterSample(series string, value float64, at time.Time) generated.MetricSample {
	sample := gaugeSample(series, value, at)
	sample.Kind = generated.MetricKindCounter
	sample.Unit = generated.MetricUnitBytes
	return sample
}

// stateSample builds a state sample.
func stateSample(series, state string, at time.Time) generated.MetricSample {
	sample := gaugeSample(series, 0, at)
	sample.Kind = generated.MetricKindState
	sample.Unit = generated.MetricUnitCount
	value := state
	sample.StateValue = &value
	return sample
}

// TestBaselineResetTokenClearsAndRelearns proves the administrator entry's observable effect:
// a delivered token clears the learned window, and the next samples build a new baseline.
func TestBaselineResetTokenClearsAndRelearns(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := testTime()
	db, err := state.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := config.NewStore(ctx, state.NewRevisionStore(db), now)
	if err != nil {
		t.Fatalf("build config store: %v", err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	manager := &Manager{
		config: Config{
			Store:              store,
			Now:                func() time.Time { return now },
			MaxBufferedSamples: 100,
			MaxBufferedBytes:   1 << 20,
			MaxAggregateSeries: 10,
		},
		logger:       logger,
		aggregates:   make(map[string]*metricAccumulator),
		adaptive:     newAdaptiveStateMachine(store.Active(), 3, func() time.Time { return now }),
		detector:     newDetector(store.Active().Anomaly, detectorConfig{coldStart: 30}),
		lastRevision: store.Active().Revision,
	}
	series := "system.cpu.usage_percent"
	for index := 0; index < 40; index++ {
		_ = manager.detector.observe([]generated.MetricSample{gaugeSample(series, 100, now)}, now)
	}
	if got := manager.detector.BaselineSamples(series); got != 40 {
		t.Fatalf("baseline before reset = %d, want 40", got)
	}
	const resetToken = "reset-token-log-test"
	if !store.SetBaselineResetToken(resetToken) {
		t.Fatal("reset token was reported unchanged")
	}
	manager.refreshPolicy()
	if got := manager.detector.BaselineSamples(series); got != 0 {
		t.Fatalf("baseline after reset = %d, want 0", got)
	}
	if strings.Contains(logs.String(), resetToken) {
		t.Fatalf("reset token leaked into the log: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "reset_token_fingerprint") {
		t.Fatalf("reset log has no non-reversible fingerprint: %s", logs.String())
	}
	for index := 0; index < 30; index++ {
		_ = manager.detector.observe([]generated.MetricSample{gaugeSample(series, 100, now)}, now)
	}
	if got := manager.detector.BaselineSamples(series); got != 30 {
		t.Fatalf("relearned baseline = %d, want 30", got)
	}
}

// TestJointWarningThresholdIsPolicyDriven proves the multi-metric threshold comes from the
// accepted policy's confirmation count, not a hard-coded host constant.
func TestJointWarningThresholdIsPolicyDriven(t *testing.T) {
	t.Parallel()

	now := testTime()
	machine := newAdaptiveStateMachine(adaptiveTestRevision(), 3, func() time.Time { return now })
	machine.setJointWarningSeries(4)

	machine.observe([]Verdict{
		{Key: "cpu", Level: levelWarning},
		{Key: "memory", Level: levelWarning},
		{Key: "disk", Level: levelWarning},
	}, now)
	if snapshot := machine.state(); snapshot.SamplingTier != contract.SamplingTierAnomaly {
		t.Fatalf("three warnings with a four-series policy = %+v, want the anomaly tier", snapshot)
	}
	machine.observe([]Verdict{
		{Key: "cpu", Level: levelWarning},
		{Key: "memory", Level: levelWarning},
		{Key: "disk", Level: levelWarning},
		{Key: "network", Level: levelWarning},
	}, now)
	if snapshot := machine.state(); snapshot.SamplingTier != contract.SamplingTierSevereAnomaly {
		t.Fatalf("four warnings with a four-series policy = %+v, want the severe tier", snapshot)
	}
}

// TestBaselineExpiryIsDerivedFromPolicy proves the freshness bound follows the accepted
// window and sampling cadence, so expiry is managed by the same #11 sync as the thresholds.
func TestBaselineExpiryIsDerivedFromPolicy(t *testing.T) {
	t.Parallel()

	revision := adaptiveTestRevision()
	revision.Anomaly.WindowSamples = 60
	revision.CollectionInterval = 30 * time.Second
	if got := baselineMaxAgeFor(revision, time.Hour); got != 30*time.Minute {
		t.Fatalf("derived max age = %s, want 30m", got)
	}
	if got := jointWarningSeriesFor(domain.AnomalyPolicy{ConsecutiveConfirmationSamples: 4}, 3); got != 4 {
		t.Fatalf("joint threshold = %d, want the policy confirmation count 4", got)
	}
	if got := jointWarningSeriesFor(domain.AnomalyPolicy{ConsecutiveConfirmationSamples: 1}, 3); got != 2 {
		t.Fatalf("joint threshold for one confirmation = %d, want the documented floor 2", got)
	}
	if got := jointWarningSeriesFor(domain.AnomalyPolicy{}, 3); got != 3 {
		t.Fatalf("joint threshold before a policy = %d, want the local fallback 3", got)
	}
}

// TestPolicyRevisionUpdatesBaselinePolicy proves a synced revision changes the Agent's
// expiry and joint threshold, not only its cadence fields.
func TestPolicyRevisionUpdatesBaselinePolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := testTime()
	db, err := state.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := config.NewStore(ctx, state.NewRevisionStore(db), now)
	if err != nil {
		t.Fatalf("build config store: %v", err)
	}
	manager := &Manager{
		config: Config{
			Store:              store,
			Now:                func() time.Time { return now },
			MaxBufferedSamples: 100,
			MaxBufferedBytes:   1 << 20,
			MaxAggregateSeries: 10,
		},
		logger:       testLogger(),
		aggregates:   make(map[string]*metricAccumulator),
		adaptive:     newAdaptiveStateMachine(store.Active(), 3, func() time.Time { return now }),
		detector:     newDetector(store.Active().Anomaly, detectorConfig{coldStart: 30}),
		lastRevision: store.Active().Revision,
	}
	revision := config.DefaultRevision(now)
	revision.Revision = 1
	revision.CollectionInterval = 30 * time.Second
	revision.Anomaly.WindowSamples = 60
	revision.Anomaly.ConsecutiveConfirmationSamples = 4
	if err := store.Apply(ctx, revision, now); err != nil {
		t.Fatalf("apply revision: %v", err)
	}
	manager.refreshPolicy()
	if got := manager.detector.config.maxAge; got != 30*time.Minute {
		t.Fatalf("detector max age = %s, want 30m from 60 samples at 30s", got)
	}
	if got := manager.adaptive.jointWarningSeries; got != 4 {
		t.Fatalf("joint threshold = %d, want 4 from the policy confirmation count", got)
	}
}

// TestBaselineResetLogOmitsTheToken is the negative log case: a reset token must never appear
// verbatim in operational logs, only its short non-reversible fingerprint.
func TestBaselineResetLogOmitsTheToken(t *testing.T) {
	t.Parallel()

	const token = "reset-token-log-negative-test"
	var logs bytes.Buffer
	manager := &Manager{logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))}
	manager.logBaselineReset(token)
	if strings.Contains(logs.String(), token) {
		t.Fatalf("reset token leaked into the log: %s", logs.String())
	}
	if !strings.Contains(logs.String(), resetTokenFingerprint(token)) {
		t.Fatalf("log lacks the token fingerprint: %s", logs.String())
	}
}
