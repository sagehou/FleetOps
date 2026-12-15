package telemetry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"sort"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/collector"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/discovery"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/drift"
	"github.com/sagehou/FleetOps/internal/idgen"
)

// Manager bounds and defaults.
const (
	// DefaultMaxSamplesPerBatch keeps one report well inside the contract's 5000-sample
	// maximum. A smaller batch also bounds one failed delivery to one retry unit.
	DefaultMaxSamplesPerBatch = 1000
	// DefaultMaxPayloadBytes bounds one encoded report before it reaches the wire.
	DefaultMaxPayloadBytes = 1 << 20
	// DefaultMaxBufferedSamples bounds the in-memory metric buffer.
	DefaultMaxBufferedSamples = 5000
	// DefaultMaxBufferedBytes bounds the same buffer by size.
	DefaultMaxBufferedBytes = 4 << 20
	// DefaultMaxDeliveriesPerRun bounds one upload loop iteration.
	DefaultMaxDeliveriesPerRun = 10
	// DefaultRetryBase is the first retry delay.
	DefaultRetryBase = 5 * time.Second
	// DefaultRetryMax caps the exponential retry delay.
	DefaultRetryMax = 5 * time.Minute
	// DefaultMaxAggregateSeries bounds the number of open aggregation dimension windows.
	DefaultMaxAggregateSeries = defaultMaxAggregateSeries
	// DefaultJointWarningSeries is how many independent warning series escalate a host.
	DefaultJointWarningSeries = 3
)

// ErrInventoryUnavailable reports that no OS adapter can produce an inventory snapshot.
var ErrInventoryUnavailable = errors.New("inventory collection is not available")

// errUnsupportedDelivery reports an outbox row this Issue does not own.
var errUnsupportedDelivery = errors.New("unsupported delivery kind")

// Config configures an Agent telemetry manager.
type Config struct {
	// AgentID and NodeID identify this Agent. They are required; a report that cannot name
	// its sender could never be authorized.
	AgentID domain.AgentIdentityID
	NodeID  domain.NodeID
	// AgentVersion is reported in every heartbeat.
	AgentVersion string
	// Store supplies the accepted revision and its cadence.
	Store *config.Store
	// Outbox is the durable at-least-once buffer.
	Outbox *state.Outbox
	// Uploader delivers encoded contract reports.
	Uploader Uploader
	// Metrics samples host resources. A nil source disables metric collection.
	Metrics adapters.MetricsSource
	// OS reads static platform identity for inventory. A nil source disables inventory.
	OS adapters.OSHost
	// Docker supplies Docker and Compose discovery (#17). A nil source means this Agent does
	// not do discovery, which is different from a host where Docker is absent: an absent
	// Engine reports a state, a nil source reports nothing at all.
	Docker DockerDiscovery
	// Systemd collects the registered systemd unit scope. A nil collector disables systemd
	// inventory; the capability accounting then reports it as absent.
	Systemd *collector.SystemdCollector
	// Packages collects available package upgrades. A nil collector disables package detection
	// and omits the capability instead of reporting an empty update list.
	Packages *collector.PackageCollector
	// Watchtower observes an existing Watchtower instance read-only (#23). A nil value omits
	// the collector entry; a configured observer that finds no Watchtower reports
	// `not_installed`, which is different from "no updates".
	Watchtower *WatchtowerSettings
	// Projects is the discovery lifecycle decision per Compose project, as the Control Plane
	// last decided it. A nil cache treats every project as `discovered`; it can never make a
	// project managed on its own.
	Projects discovery.ProjectStates
	// ProjectDecisions persists the decisions delivered in an inventory acknowledgement, so a
	// human confirmation survives a restart and is reported on the next snapshot. A nil store
	// keeps the decisions only for the lifetime of a Projects cache.
	ProjectDecisions ProjectDecisionStore
	// Drift enables configuration fingerprints and drift detection (#22). A nil value disables
	// the drift loop; the fingerprint kinds that have no source are simply not observed.
	Drift *DriftSettings
	// Now is the clock. A nil function uses the system clock.
	Now func() time.Time
	// Rand returns a value in [0,1) for retry jitter. A nil function uses the
	// process-wide math/rand/v2 source; tests inject a fixed value.
	Rand func() float64
	// Logger receives operational warnings. A nil logger discards them.
	Logger *slog.Logger

	MaxSamplesPerBatch  int
	MaxPayloadBytes     int
	MaxBufferedSamples  int
	MaxBufferedBytes    int
	MaxDeliveriesPerRun int
	MaxAggregateSeries  int
	BaselineMaxAge      time.Duration
	ColdStartSamples    int
	JointWarningSeries  int
	RetryBase           time.Duration
	RetryMax            time.Duration
}

// Manager collects metrics, batches them, and delivers reports through the durable outbox.
//
// The split between collection and upload is real: collection only appends to a bounded
// in-memory buffer, and upload only moves complete batches into the outbox and drains
// acknowledged rows. A slow or failing network therefore cannot block sampling, which is the
// property that keeps the last values before an incident available.
type Manager struct {
	config Config
	logger *slog.Logger

	mu           sync.Mutex
	pending      []pendingSample
	pendingBytes int
	// aggregates holds one open rollup per (series_key, labels) dimension in normal mode.
	aggregates map[string]*metricAccumulator
	// adaptive owns the tier and upload backoff. detector owns the learned baselines.
	adaptive *adaptiveStateMachine
	detector *Detector
	// lastRevision detects a newly accepted collection policy. The policy is re-read on
	// every collection and upload so a config sync takes effect without a restart.
	lastRevision int64
	// lastBaselineReset is the token whose reset has already been applied. A token is runtime
	// state, not a policy revision, so it is compared separately from lastRevision.
	lastBaselineReset string
	// cadenceNotifier wakes the scheduler when a tier or backoff changes the cadence.
	cadenceNotifier func()
	// systemd is the most recent availability report. It is kept here rather than in a
	// collector so health, inventory and the metric path all read the same observation.
	systemd *SystemdState
	// systemdLogged deduplicates the availability log so a permanently restricted
	// container logs once instead of every cycle.
	systemdLogged string
	// drift is the configuration fingerprint engine. It is nil when drift is not configured.
	drift *drift.Engine
	// packageInventory is the most recent detection, shared by health, inventory and the
	// package loop so one collection answer is used everywhere.
	packageInventory *collector.PackageInventory
	// packageState is the health/inventory view of the last detection.
	packageState *PackageState
	// packageLogged deduplicates the availability log.
	packageLogged string
	// watchtower is the last read-only Watchtower observation, shared by health and inventory.
	watchtower *WatchtowerState
	// watchtowerLogged deduplicates the availability log.
	watchtowerLogged string
}

// NewManager validates the configuration and returns a manager.
func NewManager(config Config) (*Manager, error) {
	if config.AgentID == "" || config.NodeID == "" {
		return nil, errors.New("agent id and node id are required")
	}
	if config.Store == nil {
		return nil, errors.New("agent configuration store is required")
	}
	if config.Outbox == nil {
		return nil, errors.New("agent outbox is required")
	}
	if config.Uploader == nil {
		return nil, errors.New("telemetry uploader is required")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Rand == nil {
		config.Rand = rand.Float64
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	}
	if config.MaxSamplesPerBatch <= 0 || config.MaxSamplesPerBatch > 5000 {
		config.MaxSamplesPerBatch = DefaultMaxSamplesPerBatch
	}
	if config.MaxPayloadBytes <= 0 {
		config.MaxPayloadBytes = DefaultMaxPayloadBytes
	}
	if config.MaxBufferedSamples <= 0 {
		config.MaxBufferedSamples = DefaultMaxBufferedSamples
	}
	if config.MaxBufferedBytes <= 0 {
		config.MaxBufferedBytes = DefaultMaxBufferedBytes
	}
	if config.MaxDeliveriesPerRun <= 0 {
		config.MaxDeliveriesPerRun = DefaultMaxDeliveriesPerRun
	}
	if config.RetryBase <= 0 {
		config.RetryBase = DefaultRetryBase
	}
	if config.RetryMax <= 0 {
		config.RetryMax = DefaultRetryMax
	}
	if config.RetryBase > config.RetryMax {
		return nil, errors.New("retry base must not exceed retry maximum")
	}
	if config.MaxAggregateSeries <= 0 || config.MaxAggregateSeries > maxAggregatesPerBatch {
		config.MaxAggregateSeries = DefaultMaxAggregateSeries
	}
	if config.BaselineMaxAge <= 0 {
		config.BaselineMaxAge = DefaultBaselineMaxAge
	}
	if config.ColdStartSamples <= 0 {
		config.ColdStartSamples = DefaultColdStartSamples
	}
	if config.JointWarningSeries <= 0 {
		config.JointWarningSeries = DefaultJointWarningSeries
	}

	active := config.Store.Active()
	manager := &Manager{
		config:            config,
		logger:            config.Logger,
		aggregates:        make(map[string]*metricAccumulator),
		lastRevision:      active.Revision,
		lastBaselineReset: config.Store.BaselineResetToken(),
		adaptive:          newAdaptiveStateMachine(active, jointWarningSeriesFor(active.Anomaly, config.JointWarningSeries), config.Now),
		detector: newDetector(active.Anomaly, detectorConfig{
			maxAge:    baselineMaxAgeFor(active, config.BaselineMaxAge),
			coldStart: config.ColdStartSamples,
		}),
	}
	if config.Drift != nil {
		if config.Drift.Store == nil {
			return nil, errors.New("drift settings require a store")
		}
		engine, err := drift.New(drift.Config{
			NodeID:       config.NodeID,
			Store:        config.Drift.Store,
			Window:       config.Drift.Window,
			Threshold:    config.Drift.Threshold,
			MaxDiffLines: config.Drift.MaxDiffLines,
			MaxDiffBytes: config.Drift.MaxDiffBytes,
			Now:          config.Now,
		})
		if err != nil {
			return nil, err
		}
		manager.drift = engine
	}
	return manager, nil
}

// SetCadenceNotifier installs the scheduler wake-up called when the adaptive tier changes a
// cadence. It is optional so a Manager can be tested without a scheduler.
func (m *Manager) SetCadenceNotifier(notify func()) {
	m.mu.Lock()
	m.cadenceNotifier = notify
	m.mu.Unlock()
}

// SamplingInterval reports the cadence the collection loop must use next.
func (m *Manager) SamplingInterval() time.Duration {
	return m.adaptive.samplingInterval()
}

// UploadInterval reports the cadence the upload loop must use next.
func (m *Manager) UploadInterval() time.Duration {
	return m.adaptive.uploadInterval()
}

// Adaptive returns the observable sampling and upload state.
func (m *Manager) Adaptive() AdaptiveState {
	return m.adaptive.state()
}

// BaselineSamples reports how many observations one series has learned. It is the observable
// result of a reset and relearn, used by operators and the end-to-end reset test.
func (m *Manager) BaselineSamples(seriesKey string) int {
	return m.detector.BaselineSamples(seriesKey)
}

// ResetBaselines forgets every learned baseline. The next observations are treated as a cold
// start, which is the local half of the administrator reset required by the policy.
func (m *Manager) ResetBaselines() {
	m.detector.resetAll()
	m.logger.Info("metric anomaly baselines were reset")
}

// refreshPolicy installs a newly accepted revision's cadences and detector policy.
//
// The accepted revision is the single source for both. A policy edit must take effect on the
// next cycle without a restart, and the Agent must keep the last accepted policy while
// offline; both properties come from reading Store.Active() here rather than caching the
// values at construction.
func (m *Manager) refreshPolicy() {
	active := m.config.Store.Active()
	resetToken := m.config.Store.BaselineResetToken()
	m.mu.Lock()
	changed := active.Revision != m.lastRevision
	resetRequested := resetToken != "" && resetToken != m.lastBaselineReset
	if changed {
		m.lastRevision = active.Revision
	}
	if resetRequested {
		m.lastBaselineReset = resetToken
	}
	m.mu.Unlock()

	if resetRequested {
		// The administrator entry does not need a new policy revision to be meaningful: the
		// token is an explicit reset signal. Clearing here and relearning from the next
		// samples is the observable effect of the request.
		m.detector.resetAll()
		m.logBaselineReset(resetToken)
	}
	if !changed {
		return
	}
	m.adaptive.applyRevision(active)
	m.adaptive.setJointWarningSeries(jointWarningSeriesFor(active.Anomaly, m.config.JointWarningSeries))
	m.detector.setPolicy(active.Anomaly)
	m.detector.setMaxAge(baselineMaxAgeFor(active, m.config.BaselineMaxAge))
	m.notifyCadence()
}

// logBaselineReset records that a reset happened without retaining the token value.
func (m *Manager) logBaselineReset(token string) {
	m.logger.Info("metric anomaly baselines were reset by the Control Plane",
		slog.String("reset_token_fingerprint", resetTokenFingerprint(token)))
}

// resetTokenFingerprint returns a short, non-reversible identifier for logs.
//
// The reset token is a control value, not a credential, but the security invariant still says
// tokens never enter logs. A truncated SHA-256 lets an operator correlate two log lines
// without retaining the value that the Agent compares.
func resetTokenFingerprint(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])[:8]
}

// baselineMaxAgeFor derives the baseline freshness bound from the accepted policy.
//
// The contract's AnomalyPolicy has no separate expiry field, so expiry is the time spanned by
// the configured window at the normal sampling cadence. Changing window_samples or the normal
// sampling interval therefore changes expiry through the same #11 configuration sync path as
// the thresholds; a local fallback applies before the first revision.
func baselineMaxAgeFor(revision config.Revision, fallback time.Duration) time.Duration {
	if revision.Anomaly.WindowSamples > 0 && revision.CollectionInterval > 0 {
		span := time.Duration(revision.Anomaly.WindowSamples) * revision.CollectionInterval
		if span > 0 {
			return span
		}
	}
	return fallback
}

// jointWarningSeriesFor derives the multi-metric joint threshold from the accepted policy.
//
// The contract has no separate joint-series field, so the confirmation count is the policy
// input: a host escalates when the number of independently confirmed warning series reaches
// the same confirmation strength. At least two series are required, otherwise one ordinary
// anomaly would skip the confirmation tier.
func jointWarningSeriesFor(policy domain.AnomalyPolicy, fallback int) int {
	threshold := policy.ConsecutiveConfirmationSamples
	if threshold <= 0 {
		// A zero is the pre-policy/default placeholder, not a policy decision. Use the local
		// fallback for that case only; an explicit policy value of 1 is honoured as 2 by the
		// floor below, matching the documented max(2, consecutive_confirmation_samples).
		threshold = fallback
	}
	if threshold < 2 {
		threshold = 2
	}
	return threshold
}

// notifyCadence wakes the scheduler after a cadence change.
func (m *Manager) notifyCadence() {
	m.mu.Lock()
	notify := m.cadenceNotifier
	m.mu.Unlock()
	if notify != nil {
		notify()
	}
}

// Collect samples the host and appends the samples to the bounded metric buffer.
//
// A missing metrics adapter is a normal host condition (a minimal container), not a loop
// failure: it returns nil and leaves the health report to the capability accounting.
func (m *Manager) Collect(ctx context.Context) error {
	m.refreshPolicy()
	if m.config.Metrics == nil {
		return nil
	}
	sample, err := m.config.Metrics.Sample(ctx)
	if err != nil {
		return fmt.Errorf("sample host metrics: %w", err)
	}
	samples, err := m.metricSamples(sample)
	if err != nil {
		return err
	}
	now := m.config.Now().UTC()
	m.evaluateAnomalies(ctx, samples, now)
	m.ingestSamples(samples)
	return nil
}

// Upload moves buffered samples into the outbox and drains ready deliveries.
//
// One upload run also advances the severe-anomaly backoff. The counter is advanced after the
// flush, even if a delivery failed: backoff describes how long the incident has lasted, not
// whether this particular attempt reached the server.
func (m *Manager) Upload(ctx context.Context) error {
	defer func() {
		if m.adaptive.advanceUpload() {
			m.logAdaptive()
			m.notifyCadence()
		}
	}()
	return m.Flush(ctx)
}

// evaluateAnomalies runs the local detector and applies its tier decisions.
//
// The detector sees the same samples the collection produced, after the category gate, so a
// disabled category cannot influence a baseline or an alert. A failed event publication does
// not fail collection: the samples are still valid evidence, and a local disk problem that
// prevents the event from being queued is reported through the loop health by the returned
// error. A network failure on immediate critical delivery is logged, because the event is
// already durable in the outbox.
func (m *Manager) evaluateAnomalies(ctx context.Context, samples []generated.MetricSample, now time.Time) {
	verdicts := m.detector.observe(samples, now)
	if len(verdicts) == 0 {
		return
	}
	changed := m.adaptive.observe(verdicts, now)
	for _, verdict := range verdicts {
		if !verdict.Changed && !verdict.Recovered {
			continue
		}
		m.logVerdict(verdict)
		if err := m.publishAnomalyEvent(ctx, verdict, now); err != nil {
			m.logger.Warn("anomaly event could not be queued",
				slog.String("series_key", verdict.SeriesKey),
				slog.String("error", err.Error()))
		}
	}
	if changed {
		m.logAdaptive()
		m.notifyCadence()
	}
}

// publishAnomalyEvent records a detected or recovered anomaly as a durable event.
func (m *Manager) publishAnomalyEvent(ctx context.Context, verdict Verdict, at time.Time) error {
	id, err := idgen.UUID()
	if err != nil {
		return fmt.Errorf("generate anomaly event id: %w", err)
	}
	eventType := contract.EventTypeMetricAnomalyDetected
	severity := contract.SeverityWarning
	level := verdict.Level.String()
	if verdict.Recovered {
		eventType = contract.EventTypeMetricAnomalyRecovered
		severity = contract.SeverityInfo
		level = levelNormal.String()
	} else if verdict.Level == levelCritical {
		severity = contract.SeverityCritical
	}
	payload := map[string]any{
		"series_key":    verdict.SeriesKey,
		"level":         level,
		"score":         verdict.Score,
		"threshold":     verdict.Threshold,
		"sampling_tier": string(m.adaptive.samplingTier()),
	}
	event := domain.Event{
		ID:         id,
		Type:       eventType,
		Severity:   severity,
		OccurredAt: at,
		Source:     "agent.telemetry",
		Payload:    payload,
	}
	return m.PublishEvent(ctx, event)
}

// logVerdict records one level transition with stable, machine-readable fields.
func (m *Manager) logVerdict(verdict Verdict) {
	attributes := []any{
		slog.String("series_key", verdict.SeriesKey),
		slog.String("level", verdict.Level.String()),
		slog.String("previous_level", verdict.Previous.String()),
		slog.Float64("mad_score", verdict.Score),
		slog.Float64("mad_threshold", verdict.Threshold),
		slog.Bool("recovered", verdict.Recovered),
		slog.Bool("cold_start", verdict.ColdStart),
	}
	if verdict.Recovered {
		m.logger.Info("metric anomaly recovered", attributes...)
		return
	}
	m.logger.Warn("metric anomaly detected", attributes...)
}

// logAdaptive records why the tier or upload cadence changed.
func (m *Manager) logAdaptive() {
	state := m.adaptive.state()
	m.logger.Info("adaptive telemetry cadence changed",
		slog.String("sampling_tier", string(state.SamplingTier)),
		slog.String("upload_tier", string(state.UploadTier)),
		slog.Duration("sampling_interval", state.SamplingInterval),
		slog.Duration("upload_interval", state.UploadInterval),
		slog.Int("backoff_step", state.BackoffStep),
		slog.String("reason", state.Reason),
		slog.Time("changed_at", state.ChangedAt))
}

// Flush drains the metric buffer and every ready delivery.
//
// Drain happens first so a shutdown persists sampled metrics as durable outbox rows even
// when the network is down. Delivery then tries the whole ready set; a failure leaves the
// row buffered for the next run.
func (m *Manager) Flush(ctx context.Context) error {
	m.refreshPolicy()
	if err := m.drainPending(ctx); err != nil {
		return err
	}
	return m.FlushOutbox(ctx)
}

// FlushOutbox attempts every ready delivery once.
func (m *Manager) FlushOutbox(ctx context.Context) error {
	now := m.config.Now().UTC()
	deliveries, err := m.config.Outbox.NextReady(ctx, now, m.config.MaxDeliveriesPerRun)
	if err != nil {
		return fmt.Errorf("read ready deliveries: %w", err)
	}

	var firstErr error
	for _, delivery := range deliveries {
		deliveryErr := m.deliver(ctx, delivery)
		switch {
		case deliveryErr == nil:
			if err := m.config.Outbox.DeleteAcknowledged(ctx, delivery.Kind, delivery.ItemID, now); err != nil {
				return fmt.Errorf("record acknowledgement: %w", err)
			}
		case errors.Is(deliveryErr, ErrRetryable):
			if err := m.config.Outbox.RecordAttempt(ctx, delivery.Kind, delivery.ItemID,
				now.Add(m.retryDelay(delivery.Attempts))); err != nil {
				return fmt.Errorf("record delivery attempt: %w", err)
			}
			if firstErr == nil {
				firstErr = deliveryErr
			}
		case errors.Is(deliveryErr, ErrPermanent), errors.Is(deliveryErr, ErrPayloadTooLarge):
			// A permanently rejected report will never succeed. It is not deleted and no
			// acknowledgement is recorded: the server never accepted it, so disappearing
			// silently would lose the only evidence of the rejection. MarkRejected takes
			// it out of the ready queue while it stays inside the bounded buffer; the
			// count is visible as OutboxStats.Rejected and ages out with retention.
			m.logger.Warn("telemetry report rejected permanently",
				slog.String("kind", delivery.Kind),
				slog.String("item_id", delivery.ItemID),
				slog.String("error", deliveryErr.Error()))
			if err := m.config.Outbox.MarkRejected(ctx, delivery.Kind, delivery.ItemID, now, deliveryErr.Error()); err != nil {
				return fmt.Errorf("record rejected delivery: %w", err)
			}
		default:
			// An unknown delivery kind is a programming error, not data to discard. It is
			// reported and left in place so it cannot be silently lost.
			m.logger.Error("telemetry delivery failed unexpectedly",
				slog.String("kind", delivery.Kind),
				slog.String("error", deliveryErr.Error()))
			if firstErr == nil {
				firstErr = deliveryErr
			}
		}
	}
	return firstErr
}

// Heartbeat reports liveness and returns the Control Plane's scheduling hints.
func (m *Manager) Heartbeat(ctx context.Context) (generated.HeartbeatResponse, error) {
	active := m.config.Store.Active()
	return m.config.Uploader.SubmitHeartbeat(ctx, generated.HeartbeatRequest{
		AgentID:        generated.AgentIdentityID(m.config.AgentID),
		SentAt:         m.config.Now().UTC(),
		AgentVersion:   m.config.AgentVersion,
		ConfigRevision: active.Revision,
	})
}

// CollectInventory builds and durably queues one full inventory snapshot.
//
// It is queued rather than sent inline so a restart between collection and delivery still
// has the snapshot. The upload loop performs the actual delivery.
func (m *Manager) CollectInventory(ctx context.Context) error {
	if m.config.OS == nil {
		return ErrInventoryUnavailable
	}
	info, err := m.config.OS.Info(ctx)
	if err != nil {
		return fmt.Errorf("read host identity: %w", err)
	}
	batchID, err := idgen.UUID()
	if err != nil {
		return fmt.Errorf("generate inventory batch id: %w", err)
	}
	now := m.config.Now().UTC()
	displayName := info.Name
	if info.Version != "" {
		displayName += " " + info.Version
	}
	if displayName == "" {
		displayName = "node " + m.config.NodeID
	}
	nodeID := generated.NodeID(m.config.NodeID)
	// The contract uses the literal "none" for a host without a hypervisor. Normalise here
	// so an OS adapter that does not report the field still produces a complete platform
	// record instead of an omitted value.
	virtualization := info.Virtualization
	if virtualization == "" {
		virtualization = "none"
	}
	resources := []generated.Resource{{
		ID:          generated.ResourceID(m.config.NodeID),
		Kind:        generated.ResourceKindNode,
		NodeID:      &nodeID,
		DisplayName: displayName,
		Visibility:  generated.ResourceVisibility(contract.ResourceVisibilityActive),
		Provenance: &generated.ResourceProvenance{
			Source:     generated.RelationshipSource(contract.RelationshipSourceAgentDiscovery),
			ObservedAt: now,
		},
	}}

	// Docker and Compose discovery (#17) join the same snapshot instead of a second report.
	// One batch per collection is what makes ingestion idempotent: a retry re-sends the same
	// batch id, so the Control Plane deduplicates the whole snapshot rather than half of it.
	//
	// A discovery failure never fails the snapshot. The node resource is still real, so the
	// report is sent with `incomplete` set, which tells the Control Plane "these resources
	// were read" rather than "these resources are gone".
	discovered, discoveryErr := m.collectDiscovery(ctx, now)
	if discoveryErr != nil {
		m.logger.Warn("docker discovery failed",
			slog.String("reason", discoveryReason(discoveryErr)))
	}
	resources = append(resources, discovered.Resources...)
	relationships := append([]domain.RelationshipObservation(nil), discovered.Relationships...)

	report := generated.InventoryReport{
		BatchID:         generated.BatchID(batchID),
		NodeID:          nodeID,
		AgentIdentityID: generated.AgentIdentityID(m.config.AgentID),
		CollectedAt:     now,
		Platform: &generated.PlatformInfo{
			OS:             stringPointer(info.Name),
			OSVersion:      stringPointer(info.Version),
			Kernel:         stringPointer(info.Kernel),
			Architecture:   stringPointer(info.Arch),
			Virtualization: stringPointer(virtualization),
		},
		Resources:     resources,
		Relationships: generatedRelationships(relationships),
		Collectors:    discovered.Collectors,
		Incomplete:    boolPointer(discovered.Incomplete),
	}

	// The systemd units are collected after the node identity so an unavailable collector
	// yields an incomplete snapshot rather than no snapshot: losing the platform record
	// because a container cannot read the host's service manager would be a worse outcome
	// than reporting the host without its units.
	units, unitRelationships, systemdCollectors, incomplete := m.systemdResources(ctx, now)
	report.Collectors = append(report.Collectors, systemdCollectors...)
	if incomplete {
		// Either collector being unreadable makes the snapshot partial. This must not clear a
		// flag Docker already set: the two collectors are independent, and overwriting the
		// value would turn "could not read Docker" into "complete" as soon as systemd succeeded.
		report.Incomplete = boolPointer(true)
	} else if len(units) > 0 {
		report.Resources = append(report.Resources, generatedResources(units)...)
		report.Relationships = append(report.Relationships,
			generatedRelationships(unitRelationships)...)
	}

	// The contract bounds one snapshot at 20000 relationships. Truncation is safe only if the
	// Control Plane knows the snapshot is partial: otherwise the omitted edges would be aged as
	// missing. Sorting first makes the retained subset deterministic across collection order.
	sort.Slice(report.Relationships, func(i, j int) bool {
		left, right := report.Relationships[i], report.Relationships[j]
		if left.FromResourceID != right.FromResourceID {
			return left.FromResourceID < right.FromResourceID
		}
		if left.RelationshipType != right.RelationshipType {
			return left.RelationshipType < right.RelationshipType
		}
		return left.ToResourceID < right.ToResourceID
	})
	if len(report.Relationships) > domain.MaxInventoryRelationships {
		report.Relationships = report.Relationships[:domain.MaxInventoryRelationships]
		report.Incomplete = boolPointer(true)
	}

	// Package updates join the same snapshot so a plan's package targets resolve against the
	// inventory. A non-available detection marks the snapshot incomplete and contributes no
	// package resource, which keeps "could not ask" distinct from "no updates".
	packageResources, packageStatus, packageIncomplete := m.packageResources(ctx, now)
	if packageIncomplete {
		report.Incomplete = boolPointer(true)
	}
	if packageStatus != nil {
		report.Collectors = append(report.Collectors, *packageStatus)
	}
	if len(packageResources) > 0 {
		report.Resources = append(report.Resources, generatedResources(packageResources)...)
	}

	// Watchtower observation is a collector entry, not a resource kind. Its failure never makes
	// the resource snapshot partial: the Docker collector still owns every container and the
	// Watchtower correlation never deletes one.
	if status := m.watchtowerCollectorStatus(); status != nil {
		report.Collectors = append(report.Collectors, *status)
	}

	payload, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("encode inventory report: %w", err)
	}
	delivery := state.Delivery{
		Kind:      state.KindInventorySnapshot,
		ItemID:    batchID,
		Payload:   payload,
		Priority:  state.PriorityMetricBatch,
		CreatedAt: now,
	}
	if err := m.config.Outbox.Enqueue(ctx, delivery); err != nil {
		if errors.Is(err, state.ErrDuplicateDelivery) {
			return nil
		}
		return fmt.Errorf("queue inventory report: %w", err)
	}
	return nil
}

// PublishEvent durably queues one event and, for a critical event, attempts immediate
// delivery.
//
// Durability comes first: a failed immediate attempt leaves the report in the outbox, so a
// partition delays a critical event but never loses it. The returned error describes the
// delivery attempt, not whether the event was accepted locally.
func (m *Manager) PublishEvent(ctx context.Context, event domain.Event) error {
	if err := event.Validate(); err != nil {
		return fmt.Errorf("invalid event: %w", err)
	}
	if _, err := contract.ParseEventType(string(event.Type)); err != nil {
		return fmt.Errorf("invalid event type: %w", err)
	}
	if _, err := contract.ParseSeverity(string(event.Severity)); err != nil {
		return fmt.Errorf("invalid event severity: %w", err)
	}
	batchID, err := idgen.UUID()
	if err != nil {
		return fmt.Errorf("generate event batch id: %w", err)
	}
	report := generated.EventReport{
		BatchID: generated.BatchID(batchID),
		NodeID:  generated.NodeID(m.config.NodeID),
		AgentID: generated.AgentIdentityID(m.config.AgentID),
		Events:  []generated.Event{generatedEvent(event)},
	}
	payload, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("encode event report: %w", err)
	}
	now := m.config.Now().UTC()
	priority := state.PriorityImportantEvent
	if event.IsCritical() {
		// Critical events share the highest class with task results. Losing one loses the
		// only evidence of the incident, and a metric flood must never displace it.
		priority = state.PriorityCriticalEvent
	}
	if err := m.config.Outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindEventReport,
		ItemID:    batchID,
		Payload:   payload,
		Priority:  priority,
		CreatedAt: now,
	}); err != nil {
		return fmt.Errorf("queue event report: %w", err)
	}
	if event.IsCritical() && m.config.Store.Active().CriticalEventsImmediate {
		return m.FlushOutbox(ctx)
	}
	return nil
}

// Pending reports the buffered metric samples and their estimated size.
//
// An open aggregation window counts as one pending sample: its representative raw sample is
// what a flush actually sends alongside the rollup. This keeps the health number meaningful
// without pretending a 15-minute window is fifteen samples.
func (m *Manager) Pending() (samples int, bytes int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pending) + len(m.aggregates), m.pendingBytes
}

// deliver attempts one outbox row exactly once.
func (m *Manager) deliver(ctx context.Context, delivery state.Delivery) error {
	switch delivery.Kind {
	case state.KindMetricBatch:
		var batch generated.MetricBatch
		if err := json.Unmarshal(delivery.Payload, &batch); err != nil {
			return fmt.Errorf("%w: decode metric batch: %w", ErrPermanent, err)
		}
		ack, err := m.config.Uploader.SubmitMetricBatch(ctx, batch)
		if err != nil {
			return err
		}
		if ack.BatchID != batch.BatchID || !ack.Accepted {
			return fmt.Errorf("%w: batch %s was not acknowledged", ErrPermanent, batch.BatchID)
		}
		return nil
	case state.KindEventReport:
		var report generated.EventReport
		if err := json.Unmarshal(delivery.Payload, &report); err != nil {
			return fmt.Errorf("%w: decode event report: %w", ErrPermanent, err)
		}
		ack, err := m.config.Uploader.SubmitEvents(ctx, report)
		if err != nil {
			return err
		}
		if ack.BatchID != report.BatchID {
			return fmt.Errorf("%w: event batch %s was not acknowledged", ErrPermanent, report.BatchID)
		}
		return nil
	case state.KindInventorySnapshot:
		var report generated.InventoryReport
		if err := json.Unmarshal(delivery.Payload, &report); err != nil {
			return fmt.Errorf("%w: decode inventory report: %w", ErrPermanent, err)
		}
		ack, err := m.config.Uploader.SubmitInventory(ctx, report)
		if err != nil {
			return err
		}
		if ack.BatchID != report.BatchID || !ack.Accepted {
			return fmt.Errorf("%w: inventory batch %s was not acknowledged", ErrPermanent, report.BatchID)
		}
		// The acknowledgement is the only channel that tells the node what a human decided
		// about a discovered project. Persisting it here is what makes a confirmation actually
		// observable: the next snapshot reports `managed` instead of `discovered`.
		m.recordProjectDecisions(ctx, report.NodeID, ack.DiscoveryProjects)
		return nil
	default:
		return fmt.Errorf("%w: %q", errUnsupportedDelivery, delivery.Kind)
	}
}

// drainPending turns buffered samples into durable outbox rows.
//
// Aggregate windows are drained first: they describe a complete normal window and are the
// low-density half of the contract. Raw anomaly samples follow in tier order, so a severe
// window that just ended is not delayed behind ordinary data.
func (m *Manager) drainPending(ctx context.Context) error {
	if err := m.drainAggregates(ctx); err != nil {
		return err
	}
	for {
		batch, count, payload, priority, err := m.buildRawBatch()
		if err != nil {
			return err
		}
		if batch == nil {
			m.mu.Lock()
			empty := len(m.pending) == 0
			m.mu.Unlock()
			if empty {
				return nil
			}
			continue
		}
		now := m.config.Now().UTC()
		enqueueErr := m.config.Outbox.Enqueue(ctx, state.Delivery{
			Kind:      state.KindMetricBatch,
			ItemID:    string(batch.BatchID),
			Payload:   payload,
			Priority:  priority,
			CreatedAt: now,
		})
		switch {
		case enqueueErr == nil, errors.Is(enqueueErr, state.ErrDuplicateDelivery):
			m.mu.Lock()
			m.dropHeadLocked(count)
			m.mu.Unlock()
		default:
			return fmt.Errorf("queue metric batch: %w", enqueueErr)
		}
	}
}

// buildRawBatch takes the largest same-tier prefix that fits both limits.
//
// It returns a nil batch when the head sample alone exceeds the payload bound; that sample is
// dropped (ordinary metrics are the class the offline policy allows discarding) and the loop
// continues with the rest. A tier boundary starts a new batch, so a severe window is never
// relabelled as normal by a later transition.
func (m *Manager) buildRawBatch() (*generated.MetricBatch, int, []byte, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.pending) == 0 {
		return nil, 0, nil, 0, nil
	}
	tier := m.pending[0].Tier
	priority := m.pending[0].Priority
	count := 0
	for count < len(m.pending) && count < m.config.MaxSamplesPerBatch && m.pending[count].Tier == tier {
		count++
	}
	for count >= 1 {
		batchID, err := idgen.UUID()
		if err != nil {
			return nil, 0, nil, 0, fmt.Errorf("generate metric batch id: %w", err)
		}
		revision := m.config.Store.Active().Revision
		samples := make([]generated.MetricSample, count)
		for index := 0; index < count; index++ {
			samples[index] = m.pending[index].Sample
		}
		batch := &generated.MetricBatch{
			BatchID:        generated.BatchID(batchID),
			NodeID:         generated.NodeID(m.config.NodeID),
			AgentID:        generated.AgentIdentityID(m.config.AgentID),
			Tier:           tier,
			ConfigRevision: &revision,
			Samples:        samples,
		}
		payload, err := json.Marshal(batch)
		if err != nil {
			return nil, 0, nil, 0, fmt.Errorf("encode metric batch: %w", err)
		}
		if len(payload) <= m.config.MaxPayloadBytes {
			return batch, count, payload, priority, nil
		}
		if count == 1 {
			m.logger.Warn("dropping a metric sample that exceeds the payload limit")
			m.dropHeadLocked(1)
			return nil, 0, nil, 0, nil
		}
		count /= 2
	}
	return nil, 0, nil, 0, nil
}

// dropHeadLocked removes count raw samples and repairs the byte estimate.
func (m *Manager) dropHeadLocked(count int) {
	if count <= 0 || len(m.pending) == 0 {
		return
	}
	if count > len(m.pending) {
		count = len(m.pending)
	}
	m.pending = append([]pendingSample(nil), m.pending[count:]...)
	m.pendingBytes = m.estimatePendingBytesLocked()
}

// retryDelay doubles from the base, caps at the configured maximum and applies the
// accepted revision's symmetric jitter.
//
// The jitter is the same setting the scheduler uses for loop cadences. Without it a fleet
// that lost the Control Plane at the same instant would retry in lockstep and hit the
// recovering server with one synchronized burst.
func (m *Manager) retryDelay(attempts int) time.Duration {
	delay := m.config.RetryBase
	for index := 0; index < attempts; index++ {
		if delay >= m.config.RetryMax {
			break
		}
		delay *= 2
	}
	if delay > m.config.RetryMax {
		delay = m.config.RetryMax
	}
	return jitterDelay(delay, m.config.Store.Active().JitterFraction, m.config.Rand)
}

// jitterDelay spreads d by ±fraction, clamped so the result stays positive.
func jitterDelay(d time.Duration, fraction float64, randFloat func() float64) time.Duration {
	if fraction <= 0 || randFloat == nil {
		return d
	}
	if fraction > config.MaxJitterFraction {
		fraction = config.MaxJitterFraction
	}
	offset := (randFloat()*2 - 1) * fraction
	jittered := time.Duration(float64(d) * (1 + offset))
	if jittered <= 0 {
		return time.Millisecond
	}
	return jittered
}

// metricSamples maps one host sample onto contract samples.
func (m *Manager) metricSamples(sample adapters.HostMetrics) ([]generated.MetricSample, error) {
	collectedAt := sample.Provenance.CollectedAt
	if collectedAt.IsZero() {
		collectedAt = m.config.Now().UTC()
	}
	samples := make([]generated.MetricSample, 0, 6+4*len(sample.Disks)+2*len(sample.Networks))
	enabled := m.enabledCategories()

	add := func(series string, kind contract.MetricKind, category contract.MetricCategory,
		unit contract.MetricUnit, value float64, labels map[string]string) error {
		if enabled != nil {
			if _, allowed := enabled[category]; !allowed {
				// The policy disabled this category. Skipping before UUID generation keeps a
				// disabled category from consuming buffer space or creating sample IDs that
				// will never be sent.
				return nil
			}
		}
		id, err := idgen.UUID()
		if err != nil {
			return fmt.Errorf("generate sample id: %w", err)
		}
		convertedCategory := generated.MetricCategory(category)
		samples = append(samples, generated.MetricSample{
			SampleID:  id,
			SeriesKey: series,
			Kind:      generated.MetricKind(kind),
			Category:  &convertedCategory,
			Unit:      generated.MetricUnit(unit),
			Value:     value,
			Labels:    labels,
			SampledAt: collectedAt,
		})
		return nil
	}

	basic := contract.MetricCategoryBasic
	if err := add("system.cpu.usage_percent", contract.MetricKindGauge, basic,
		contract.MetricUnitPercent, sample.CPUPercent, nil); err != nil {
		return nil, err
	}
	if err := add("system.memory.used_bytes", contract.MetricKindGauge, basic,
		contract.MetricUnitBytes, float64(sample.MemoryUsedBytes), nil); err != nil {
		return nil, err
	}
	if err := add("system.memory.total_bytes", contract.MetricKindGauge, basic,
		contract.MetricUnitBytes, float64(sample.MemoryTotalBytes), nil); err != nil {
		return nil, err
	}
	for index, load := range []float64{sample.Load1, sample.Load5, sample.Load15} {
		if err := add(fmt.Sprintf("system.load.%d", index+1), contract.MetricKindGauge, basic,
			contract.MetricUnitCount, load, nil); err != nil {
			return nil, err
		}
	}
	if err := add("system.uptime.seconds", contract.MetricKindGauge, basic,
		contract.MetricUnitSeconds, float64(sample.UptimeSeconds), nil); err != nil {
		return nil, err
	}

	for _, disk := range sample.Disks {
		labels := map[string]string{"mount": disk.MountPoint}
		if err := add("system.disk.used_bytes", contract.MetricKindGauge, contract.MetricCategoryDisk,
			contract.MetricUnitBytes, float64(disk.UsedBytes), labels); err != nil {
			return nil, err
		}
		if err := add("system.disk.total_bytes", contract.MetricKindGauge, contract.MetricCategoryDisk,
			contract.MetricUnitBytes, float64(disk.TotalBytes), labels); err != nil {
			return nil, err
		}
		if err := add("system.disk.inode_used", contract.MetricKindGauge, contract.MetricCategoryDisk,
			contract.MetricUnitCount, float64(disk.UsedInodes), labels); err != nil {
			return nil, err
		}
		if err := add("system.disk.inode_total", contract.MetricKindGauge, contract.MetricCategoryDisk,
			contract.MetricUnitCount, float64(disk.TotalInodes), labels); err != nil {
			return nil, err
		}
	}
	for _, network := range sample.Networks {
		labels := map[string]string{"interface": network.Interface}
		if err := add("system.network.received_bytes", contract.MetricKindCounter,
			contract.MetricCategoryNetwork, contract.MetricUnitBytes, float64(network.RxBytes), labels); err != nil {
			return nil, err
		}
		if err := add("system.network.transmitted_bytes", contract.MetricKindCounter,
			contract.MetricCategoryNetwork, contract.MetricUnitBytes, float64(network.TxBytes), labels); err != nil {
			return nil, err
		}
	}
	return samples, nil
}

// enabledCategories returns the category gate of the accepted revision.
//
// A nil map means "no local gating": a revision stored before the first policy arrived has no
// categories, and silently dropping all detailed metrics then would change pre-#11 behaviour
// without an operator action.
func (m *Manager) enabledCategories() map[contract.MetricCategory]struct{} {
	categories := m.config.Store.Active().EnabledCategories
	if len(categories) == 0 {
		return nil
	}
	enabled := make(map[contract.MetricCategory]struct{}, len(categories))
	for _, category := range categories {
		enabled[category] = struct{}{}
	}
	return enabled
}

// estimateSampleBytes approximates the encoded size for the in-memory bound.
//
// It over-counts rather than under-counts: a buffer that admits a little less than its byte
// budget is safer than one that exceeds it.
func estimateSampleBytes(sample generated.MetricSample) int {
	size := 192 + len(sample.SeriesKey) + len(sample.SampleID)
	for key, value := range sample.Labels {
		size += len(key) + len(value) + 8
	}
	if sample.StateValue != nil {
		size += len(*sample.StateValue)
	}
	return size
}

// generatedEvent converts a domain event into the contract wire shape.
func generatedEvent(event domain.Event) generated.Event {
	out := generated.Event{
		ID:         generated.EventID(event.ID),
		Type:       generated.EventType(event.Type),
		Severity:   generated.Severity(event.Severity),
		OccurredAt: event.OccurredAt,
		Source:     event.Source,
		Payload:    event.Payload,
	}
	if out.Payload == nil {
		out.Payload = map[string]any{}
	}
	if event.NodeID != nil {
		nodeID := generated.NodeID(*event.NodeID)
		out.NodeID = &nodeID
	}
	if event.ResourceID != nil {
		resourceID := generated.ResourceID(*event.ResourceID)
		out.ResourceID = &resourceID
	}
	if event.TaskID != nil {
		taskID := generated.TaskID(*event.TaskID)
		out.TaskID = &taskID
	}
	if event.CorrelationID != "" {
		out.CorrelationID = stringPointer(event.CorrelationID)
	}
	return out
}

// stringPointer returns a pointer to a copy of value.
func stringPointer(value string) *string {
	return &value
}

// boolPointer returns a pointer to a copy of value.
//
// The contract declares `incomplete` as an optional boolean, so an absent value and an
// explicit false are different wire documents. Sending `false` explicitly says "this
// snapshot is complete", which is what the Agent means when discovery succeeded.
func boolPointer(value bool) *bool {
	return &value
}
