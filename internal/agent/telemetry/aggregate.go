package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
)

// Metric aggregation for normal-density uploads.
//
// The contract's MetricBatchItem describes one rollup per series and one upload window:
// gauges keep min/max/avg/last, counters keep delta/rate and state metrics keep the last state
// and the number of transitions. The Agent performs this rollup locally because the normal
// cadence is one sample per minute and uploading every raw sample would be fifteen times more
// data than the Control Plane needs while nothing is wrong.
//
// Two limits are deliberate:
//
//   - Only series without labels are aggregated. MetricBatchItem has no labels field, so two
//     disk mounts or network interfaces sharing a series key would become one ambiguous
//     rollup. Label-bearing series are uploaded as raw samples instead; a contract change can
//     remove this limitation, but inventing a label-encoded series key would make the wire
//     identity different from the raw identity and silently break comparisons.
//   - Every aggregate batch also carries the last raw sample of each aggregated series. The
//     contract requires at least one sample in a batch, and the last observation preserves
//     exactly the value an operator expects to see at the end of the window.
const (
	// maxAggregatesPerBatch is the contract's MetricBatch.aggregates maximum.
	maxAggregatesPerBatch = 2000
	// defaultMaxAggregateSeries bounds the number of open aggregation windows.
	defaultMaxAggregateSeries = 2000
)

// pendingSample is one raw sample waiting for an anomaly or severe upload.
type pendingSample struct {
	Sample   generated.MetricSample
	Tier     generated.UploadTier
	Priority int
}

// metricAccumulator is one series' open aggregation window.
type metricAccumulator struct {
	SeriesKey string
	Kind      generated.MetricKind
	Unit      generated.MetricUnit

	WindowStart time.Time
	WindowEnd   time.Time
	SampleCount int64

	HasValue bool
	Min      float64
	Max      float64
	Sum      float64
	Last     float64

	HasCounter bool
	Previous   float64
	Delta      float64

	StateValue  string
	Transitions int64

	lastSample generated.MetricSample
}

// newMetricAccumulator starts a window with its first sample.
func newMetricAccumulator(sample generated.MetricSample) *metricAccumulator {
	acc := &metricAccumulator{
		SeriesKey:   sample.SeriesKey,
		Kind:        sample.Kind,
		Unit:        sample.Unit,
		WindowStart: sample.SampledAt,
		WindowEnd:   sample.SampledAt,
		lastSample:  sample,
	}
	acc.add(sample)
	return acc
}

// add folds one sample into the window.
func (a *metricAccumulator) add(sample generated.MetricSample) {
	if sample.SampledAt.Before(a.WindowStart) {
		a.WindowStart = sample.SampledAt
	}
	if sample.SampledAt.After(a.WindowEnd) {
		a.WindowEnd = sample.SampledAt
	}
	a.SampleCount++
	a.lastSample = sample

	if !a.HasValue {
		a.HasValue = true
		a.Min = sample.Value
		a.Max = sample.Value
		a.Sum = sample.Value
		a.Last = sample.Value
	} else {
		if sample.Value < a.Min {
			a.Min = sample.Value
		}
		if sample.Value > a.Max {
			a.Max = sample.Value
		}
		a.Sum += sample.Value
		a.Last = sample.Value
	}

	switch sample.Kind {
	case generated.MetricKindGauge:
		// The min/max/avg/last fields above are the whole gauge rollup.
	case generated.MetricKindCounter:
		if a.HasCounter {
			if sample.Value < a.Previous {
				// A counter reset is not a negative rate. The value after the reset is the
				// amount observed since the reset, which is the only defensible delta.
				a.Delta += sample.Value
			} else {
				a.Delta += sample.Value - a.Previous
			}
		}
		a.HasCounter = true
		a.Previous = sample.Value
	case generated.MetricKindState:
		value := ""
		if sample.StateValue != nil {
			value = *sample.StateValue
		}
		if a.StateValue == "" {
			a.StateValue = value
		} else if a.StateValue != value {
			a.StateValue = value
			a.Transitions++
		}
	}
}

// item renders the contract rollup for the window.
func (a *metricAccumulator) item() generated.MetricBatchItem {
	item := generated.MetricBatchItem{
		SeriesKey:   a.SeriesKey,
		Kind:        a.Kind,
		Unit:        a.Unit,
		WindowStart: a.WindowStart,
		WindowEnd:   a.WindowEnd,
		SampleCount: a.SampleCount,
	}
	switch a.Kind {
	case generated.MetricKindGauge:
		item.Min = floatPointer(a.Min)
		item.Max = floatPointer(a.Max)
		item.Avg = floatPointer(a.Sum / float64(a.SampleCount))
		item.Last = floatPointer(a.Last)
	case generated.MetricKindCounter:
		item.Delta = floatPointer(a.Delta)
		seconds := a.WindowEnd.Sub(a.WindowStart).Seconds()
		rate := 0.0
		if seconds > 0 {
			rate = a.Delta / seconds
		}
		item.RatePerSecond = floatPointer(rate)
	case generated.MetricKindState:
		stateValue := a.StateValue
		transitions := a.Transitions
		item.StateValue = &stateValue
		item.Transitions = &transitions
	}
	return item
}

// ingestSamples routes one collection into the aggregator or the raw buffer.
func (m *Manager) ingestSamples(samples []generated.MetricSample) {
	if len(samples) == 0 {
		return
	}
	tier := m.adaptive.samplingTier()
	normal := tier == contract.SamplingTierNormal

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sample := range samples {
		if normal && len(sample.Labels) == 0 {
			if acc, ok := m.aggregates[sample.SeriesKey]; ok {
				acc.add(sample)
				continue
			}
			if len(m.aggregates) >= m.maxAggregateSeries() {
				m.logger.Warn("aggregation window limit reached; uploading the sample raw",
					slog.String("series_key", sample.SeriesKey),
					slog.Int("open_windows", len(m.aggregates)))
				m.pending = append(m.pending, newPendingSample(sample, tier))
				continue
			}
			m.aggregates[sample.SeriesKey] = newMetricAccumulator(sample)
			continue
		}
		m.pending = append(m.pending, newPendingSample(sample, tier))
	}
	m.enforceBufferBoundsLocked()
}

// newPendingSample classifies one raw sample for the outbox.
func newPendingSample(sample generated.MetricSample, tier contract.SamplingTier) pendingSample {
	uploadTier := generated.UploadTier(tier)
	priority := state.PriorityMetricBatch
	if tier == contract.SamplingTierAnomaly || tier == contract.SamplingTierSevereAnomaly {
		// Anomaly raw data is preserved ahead of ordinary batches in the bounded offline
		// buffer. The tier is the only classification the buffer needs.
		priority = state.PriorityAnomalyRaw
	}
	return pendingSample{Sample: sample, Tier: uploadTier, Priority: priority}
}

// enforceBufferBoundsLocked applies both raw and aggregate bounds.
//
// Aggregation replaces samples rather than appending them, so the bound is enforced over
// open windows plus raw samples. When the bound is exceeded, the oldest raw sample goes
// first, then the aggregation window with the earliest start. A metric that was just
// reported is more useful than one from an hour ago.
func (m *Manager) enforceBufferBoundsLocked() {
	droppedRaw := 0
	for len(m.pending) > 0 &&
		(len(m.pending) > m.config.MaxBufferedSamples || m.pendingBytes > m.config.MaxBufferedBytes) {
		m.pending = m.pending[1:]
		droppedRaw++
	}
	for len(m.aggregates) > 0 && len(m.aggregates)+len(m.pending) > m.config.MaxBufferedSamples {
		m.dropOldestAggregateLocked()
	}
	for len(m.aggregates) > m.maxAggregateSeries() {
		m.dropOldestAggregateLocked()
	}
	m.pendingBytes = m.estimatePendingBytesLocked()
	if droppedRaw > 0 {
		m.logger.Warn("metric buffer is full; dropped oldest raw samples",
			slog.Int("dropped", droppedRaw),
			slog.Int("buffered", len(m.pending)),
			slog.Int("open_windows", len(m.aggregates)))
	}
}

// dropOldestAggregateLocked removes the window with the earliest start.
func (m *Manager) dropOldestAggregateLocked() {
	oldestKey := ""
	var oldest time.Time
	for key, acc := range m.aggregates {
		if oldestKey == "" || acc.WindowStart.Before(oldest) {
			oldestKey = key
			oldest = acc.WindowStart
		}
	}
	if oldestKey == "" {
		return
	}
	delete(m.aggregates, oldestKey)
	m.logger.Warn("metric aggregation buffer is full; dropped the oldest window",
		slog.String("series_key", oldestKey))
}

// estimatePendingBytesLocked approximates the memory a flush would encode.
func (m *Manager) estimatePendingBytesLocked() int {
	total := 0
	for _, pending := range m.pending {
		total += estimateSampleBytes(pending.Sample)
	}
	for _, acc := range m.aggregates {
		total += estimateSampleBytes(acc.lastSample) + 256
	}
	return total
}

// maxAggregateSeries returns the configured open-window bound.
func (m *Manager) maxAggregateSeries() int {
	if m.config.MaxAggregateSeries > 0 {
		return m.config.MaxAggregateSeries
	}
	return defaultMaxAggregateSeries
}

// drainAggregates turns every open window into one normal-tier metric batch.
//
// The lock is held through the outbox write. Collection therefore cannot add a sample to a
// window after it was serialized but before it was removed; that race would either duplicate
// the sample in the next window or lose it.
func (m *Manager) drainAggregates(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.aggregates) == 0 {
		return nil
	}
	batch, payload := m.buildAggregateBatchLocked()
	if batch == nil {
		// The encoded batch exceeded the payload bound. The window contents were returned to
		// the raw buffer by buildAggregateBatchLocked, so the next loop iteration sends them
		// through the ordinary size-splitting path.
		return nil
	}
	now := m.config.Now().UTC()
	err := m.config.Outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindMetricBatch,
		ItemID:    string(batch.BatchID),
		Payload:   payload,
		Priority:  state.PriorityMetricBatch,
		CreatedAt: now,
	})
	switch {
	case err == nil, isDuplicateDelivery(err):
		m.aggregates = make(map[string]*metricAccumulator)
		m.pendingBytes = m.estimatePendingBytesLocked()
		return nil
	default:
		return fmt.Errorf("queue aggregate metric batch: %w", err)
	}
}

// buildAggregateBatchLocked renders the open windows. It returns nil after moving the
// representative samples to the raw buffer when the payload bound cannot be met.
func (m *Manager) buildAggregateBatchLocked() (*generated.MetricBatch, []byte) {
	keys := make([]string, 0, len(m.aggregates))
	for key := range m.aggregates {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	samples := make([]generated.MetricSample, 0, len(keys))
	aggregates := make([]generated.MetricBatchItem, 0, len(keys))
	for _, key := range keys {
		acc := m.aggregates[key]
		samples = append(samples, acc.lastSample)
		aggregates = append(aggregates, acc.item())
	}
	if len(aggregates) > maxAggregatesPerBatch {
		aggregates = aggregates[:maxAggregatesPerBatch]
	}
	batchID, err := idgen.UUID()
	if err != nil {
		m.logger.Error("generate aggregate batch id", slog.String("error", err.Error()))
		return nil, nil
	}
	revision := m.config.Store.Active().Revision
	batch := &generated.MetricBatch{
		BatchID:        generated.BatchID(batchID),
		NodeID:         generated.NodeID(m.config.NodeID),
		AgentID:        generated.AgentIdentityID(m.config.AgentID),
		Tier:           generated.UploadTierNormal,
		ConfigRevision: &revision,
		Samples:        samples,
		Aggregates:     aggregates,
	}
	payload, err := json.Marshal(batch)
	if err != nil {
		m.logger.Error("encode aggregate metric batch", slog.String("error", err.Error()))
		return nil, nil
	}
	if len(payload) <= m.config.MaxPayloadBytes {
		return batch, payload
	}
	m.logger.Warn("aggregate metric batch exceeds the payload limit; sending raw samples instead",
		slog.Int("bytes", len(payload)),
		slog.Int("limit", m.config.MaxPayloadBytes),
		slog.Int("aggregates", len(aggregates)))
	for _, sample := range samples {
		m.pending = append(m.pending, pendingSample{
			Sample:   sample,
			Tier:     generated.UploadTierNormal,
			Priority: state.PriorityMetricBatch,
		})
	}
	m.aggregates = make(map[string]*metricAccumulator)
	m.pendingBytes = m.estimatePendingBytesLocked()
	return nil, nil
}

// floatPointer returns a pointer to a copy of value, because the generated contract uses
// optional numeric fields to distinguish "absent" from a real zero.
func floatPointer(value float64) *float64 {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		value = 0
	}
	return &value
}

// isDuplicateDelivery reports the outbox's duplicate sentinel without importing errors in
// every caller.
func isDuplicateDelivery(err error) bool {
	return errors.Is(err, state.ErrDuplicateDelivery)
}
