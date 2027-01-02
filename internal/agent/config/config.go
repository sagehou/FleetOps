// Package config holds the Agent's configuration model and the store that keeps
// the accepted revision in force.
//
// Alignment with Issue #3 is structural, not conventional: a revision is built
// from the generated AgentConfigSnapshot DTO and its EffectiveCollectionPolicy,
// so the Agent never re-declares a capability enum, a sampling tier or a policy
// shape. Capability names stay generated.AgentCapabilityKind values.
//
// Three rules come from Issue #5 and are enforced here rather than by convention:
//
//  1. A revision is validated in full before it is accepted. A rejected revision
//     never partially replaces the accepted one.
//  2. Acceptance is durable before it is published. Persistence is delegated to a
//     Persister; the SQLite implementation in internal/agent/state writes the
//     revision inside a synchronous=FULL transaction, so an accepted revision
//     survives a crash and an interrupted accept leaves the previous one.
//  3. A failed load or validation keeps the last valid revision active, so the
//     Agent keeps working at the cadence it last accepted instead of falling back
//     to a zero interval.
//
// Durability has exactly one home: docs/ARCHITECTURE.md makes the Agent SQLite
// database the durable source for its accepted configuration. There is no second
// on-disk copy to drift from it.
package config

import (
	"errors"
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Local cadences: the fields the contract does not carry.
//
// AgentConfigSnapshot carries heartbeat and task-poll intervals plus the
// effective collection policy, which supplies the sampling and upload cadences.
// Inventory, event flush and local health evaluation have no contract field yet,
// because their policy is owned by #10/#11/#32. They therefore use documented
// local defaults rather than an invented wire field; when those Issues publish a
// cadence, this package reads it instead.
const (
	// DefaultHeartbeatInterval is the fallback heartbeat cadence.
	DefaultHeartbeatInterval = 5 * time.Minute
	// DefaultObservationInterval is the fallback read-only observation poll cadence.
	DefaultObservationInterval = 5 * time.Second
	// DefaultTaskPollInterval is the fallback long-poll cadence, used when the
	// optional task_poll_interval_seconds field is absent.
	DefaultTaskPollInterval = 30 * time.Second
	// DefaultCollectionInterval is the fallback normal sampling cadence.
	DefaultCollectionInterval = 60 * time.Second
	// DefaultUploadInterval is the fallback normal batch upload cadence.
	DefaultUploadInterval = 15 * time.Minute
	// DefaultInventoryInterval is the fallback full-inventory cadence.
	DefaultInventoryInterval = 24 * time.Hour
	// DefaultEventInterval is the fallback event flush cadence.
	DefaultEventInterval = 30 * time.Second
	// DefaultHealthInterval is the fallback local health evaluation cadence.
	DefaultHealthInterval = 60 * time.Second
	// DefaultSystemdInterval is the fallback systemd inventory cadence.
	//
	// The contract carries no per-collector cadence (#18 records this as a documented
	// deferral), so it is a local default of 15 minutes: often enough for a failed unit or a
	// missed timer to be visible while an operator is still looking, rarely enough that an
	// unchanged host produces almost no new evidence. The policy control for this collector
	// is the `systemd` category gate, not this constant.
	DefaultSystemdInterval = 15 * time.Minute
	// DefaultDriftInterval is the configuration-fingerprint cadence (#22).
	//
	// The contract carries no per-collector cadence, so this is a local default. It is shorter
	// than the inventory cadence because drift is a change question, and it is longer than the
	// metric cadence because a fingerprint reads every registered file. The debounce window is a
	// separate setting, so changing this cadence does not silently change how quickly an operator
	// is told about a sustained change.
	DefaultDriftInterval = 5 * time.Minute
	// DefaultWatchtowerInterval is the read-only Watchtower observation cadence (#23).
	//
	// Watchtower's own default interval is 24 hours, so a five-minute read is frequent enough to
	// correlate an update while the operator is looking, and it only reads a bounded log tail
	// and the container list. The contract has no per-collector cadence field, so this is a
	// documented local default rather than an invented wire value.
	DefaultWatchtowerInterval = 5 * time.Minute
	// DefaultPackagesInterval is the fallback package-update detection cadence.
	//
	// Distribution metadata usually changes a few times a day, and detection is a read-only
	// simulation against the local cache. Six hours keeps a security update visible within a
	// working day without running the package manager every minute; the contract has no
	// per-collector cadence field, so this is a documented local default.
	DefaultPackagesInterval = 6 * time.Hour
	// DefaultConfigSyncInterval is the fallback cadence of the configuration sync loop.
	// A heartbeat acknowledgement that reports config_changed triggers an immediate sync;
	// this timer is the safety net for a missed hint or a long reconnect.
	DefaultConfigSyncInterval = 15 * time.Minute
	// DefaultIdentityCheckInterval is how often the Agent checks whether its key is due for
	// rotation. The key lifetime is measured in months; this is only a wake-up cadence.
	DefaultIdentityCheckInterval = time.Hour
)

// Bounds the Agent enforces locally. A revision outside these bounds is rejected
// rather than clamped: silent clamping hides a policy bug and leaves the server
// and the Agent disagreeing about the cadence actually in force.
const (
	// MinHeartbeatInterval is the shortest accepted heartbeat cadence.
	MinHeartbeatInterval = 15 * time.Second
	// MaxHeartbeatInterval is the longest accepted heartbeat cadence.
	MaxHeartbeatInterval = time.Hour

	// MinTaskPollInterval is the shortest accepted task-poll cadence.
	MinTaskPollInterval = time.Second
	// MaxTaskPollInterval is the longest accepted task-poll cadence.
	MaxTaskPollInterval = 5 * time.Minute

	// MinCollectionInterval is the shortest accepted sampling cadence.
	MinCollectionInterval = 5 * time.Second
	// MaxCollectionInterval is the longest accepted sampling cadence.
	MaxCollectionInterval = time.Hour

	// MinUploadInterval is the shortest accepted batch upload cadence.
	MinUploadInterval = time.Minute
	// MaxUploadInterval is the longest accepted batch upload cadence.
	MaxUploadInterval = 24 * time.Hour

	// MinInventoryInterval is the shortest accepted full-inventory cadence.
	MinInventoryInterval = time.Minute
	// MaxInventoryInterval is the longest accepted full-inventory cadence.
	MaxInventoryInterval = 7 * 24 * time.Hour

	// MinEventInterval is the shortest accepted event flush cadence.
	MinEventInterval = 5 * time.Second
	// MaxEventInterval is the longest accepted event flush cadence.
	MaxEventInterval = 15 * time.Minute

	// MinHealthInterval is the shortest accepted local health cadence.
	MinHealthInterval = 10 * time.Second
	// MaxHealthInterval is the longest accepted local health cadence.
	MaxHealthInterval = 10 * time.Minute

	// MinSystemdInterval is the shortest accepted systemd inventory cadence.
	MinSystemdInterval = 30 * time.Second
	// MaxSystemdInterval is the longest accepted systemd inventory cadence.
	MaxSystemdInterval = 24 * time.Hour

	// MinAnomalySamplingInterval is the shortest accepted anomaly sampling cadence.
	MinAnomalySamplingInterval = 5 * time.Second
	// MaxAnomalySamplingInterval is the longest accepted anomaly sampling cadence.
	MaxAnomalySamplingInterval = 15 * time.Minute
	// MinSevereSamplingInterval is the shortest accepted severe sampling cadence.
	MinSevereSamplingInterval = 5 * time.Second
	// MaxSevereSamplingInterval is the longest accepted severe sampling cadence.
	MaxSevereSamplingInterval = 5 * time.Minute

	// MinAnomalyUploadInterval is the shortest accepted anomaly upload cadence.
	MinAnomalyUploadInterval = time.Minute
	// MaxAnomalyUploadInterval is the longest accepted anomaly upload cadence.
	MaxAnomalyUploadInterval = time.Hour
	// MinSevereUploadInterval is the shortest accepted severe upload cadence.
	MinSevereUploadInterval = time.Minute
	// MaxSevereUploadInterval is the longest accepted severe upload cadence.
	MaxSevereUploadInterval = 15 * time.Minute
)

// Adaptive defaults from the project baseline. They apply before the first accepted
// revision and whenever a stored revision predates Issue #32.
const (
	// DefaultAnomalySamplingInterval is the ordinary-anomaly sampling cadence.
	DefaultAnomalySamplingInterval = 15 * time.Second
	// DefaultSevereSamplingInterval is the severe-anomaly sampling cadence.
	DefaultSevereSamplingInterval = 5 * time.Second
	// DefaultAnomalyUploadInterval is the ordinary-anomaly upload cadence.
	DefaultAnomalyUploadInterval = 5 * time.Minute
	// DefaultSevereUploadInterval is the first severe-anomaly upload cadence.
	DefaultSevereUploadInterval = time.Minute
)

// Jitter bounds, expressed as a fraction of the base interval. Issue #10
// requires 10% jitter. The upper bound keeps a loop from being starved by its own
// jitter.
const (
	// MinJitterFraction is the smallest accepted jitter fraction.
	MinJitterFraction = 0.0
	// MaxJitterFraction is the largest accepted jitter fraction.
	MaxJitterFraction = 0.5
	// DefaultJitter is the fallback symmetric jitter fraction.
	DefaultJitter = 0.10
)

// Offline buffer defaults. The contract field is offline_buffer_retention_hours.
const (
	// DefaultOfflineBufferRetention is the fallback retention window.
	DefaultOfflineBufferRetention = 7 * 24 * time.Hour
	// MinOfflineBufferRetention is the shortest accepted retention window.
	MinOfflineBufferRetention = time.Hour
	// MaxOfflineBufferRetention is the longest accepted retention window.
	MaxOfflineBufferRetention = 30 * 24 * time.Hour

	// DefaultOfflineBufferBytes is the fallback offline buffer size cap.
	DefaultOfflineBufferBytes = 64 << 20
	// MinOfflineBufferBytes is the smallest accepted offline buffer cap.
	MinOfflineBufferBytes = 1 << 20
	// MaxOfflineBufferBytes is the largest accepted offline buffer cap.
	MaxOfflineBufferBytes = 10 << 30

	// DefaultMaxLogLines is the fallback per-request log line cap.
	DefaultMaxLogLines = 1000
)

// RuntimeLimits are the local caps the Agent enforces regardless of what a
// collector or an uploader would prefer.
type RuntimeLimits struct {
	OfflineBufferRetention time.Duration
	OfflineBufferMaxBytes  int64
	MaxLogLinesPerRequest  int
}

// DefaultLimits returns the conservative limits used before the first accepted
// revision arrives.
func DefaultLimits() RuntimeLimits {
	return RuntimeLimits{
		OfflineBufferRetention: DefaultOfflineBufferRetention,
		OfflineBufferMaxBytes:  DefaultOfflineBufferBytes,
		MaxLogLinesPerRequest:  DefaultMaxLogLines,
	}
}

// Revision is one accepted Agent configuration.
//
// Revision and ETag are the server's monotonic token and opaque validator. They
// let the Agent prove which revision it runs; they never order local writes on
// their own.
//
// Cadences are resolved here, once, so a scheduler loop never re-derives a
// duration from a tier or a policy object.
// GeneratedAt records when the Control Plane generated the accepted revision.
//
// It is provenance, not the acceptance instant: a snapshot generated an hour ago
// is still accepted now, and the two timestamps answer different questions.
type Revision struct {
	Revision           int64
	ETag               string
	GeneratedAt        time.Time
	AcceptedAt         time.Time
	HeartbeatInterval  time.Duration
	TaskPollInterval   time.Duration
	CollectionInterval time.Duration
	UploadInterval     time.Duration
	// SamplingAnomaly and SamplingSevere are the anomaly-tier cadences. The normal tier is
	// CollectionInterval, which keeps the pre-#32 field meaningful.
	SamplingAnomaly time.Duration
	SamplingSevere  time.Duration
	// UploadAnomaly and UploadSevereInitial are the anomaly-tier upload cadences. Severe
	// uploads back off from UploadSevereInitial to UploadAnomaly and then to UploadInterval.
	UploadAnomaly       time.Duration
	UploadSevereInitial time.Duration
	// CriticalEventsImmediate is the policy switch for immediate critical-event delivery.
	CriticalEventsImmediate bool
	// Anomaly is the rolling median + MAD detector policy.
	Anomaly             domain.AnomalyPolicy
	InventoryInterval   time.Duration
	SystemdInterval     time.Duration
	EventInterval       time.Duration
	HealthInterval      time.Duration
	JitterFraction      float64
	Limits              RuntimeLimits
	EnabledCapabilities []generated.AgentCapabilityKind
	// EnabledCategories gates detailed metric categories. It is empty for a revision stored
	// before Issue #11 or before the first server policy arrives; an empty list means "no
	// local gating", which preserves the pre-policy collection behaviour.
	EnabledCategories []contract.MetricCategory
}

// DefaultRevision is the revision in force before any server revision is
// accepted. It is valid, so the Agent can start offline and keep working.
//
// The cadences match the frozen policy in docs/PROJECT-BASELINE.md (5 minute
// heartbeat, 60 second normal sampling, 15 minute normal upload). They are
// fallbacks only: an accepted server revision always wins.
func DefaultRevision(now time.Time) Revision {
	return Revision{
		Revision:                0,
		ETag:                    "",
		AcceptedAt:              now.UTC(),
		HeartbeatInterval:       DefaultHeartbeatInterval,
		TaskPollInterval:        DefaultTaskPollInterval,
		CollectionInterval:      DefaultCollectionInterval,
		UploadInterval:          DefaultUploadInterval,
		SamplingAnomaly:         DefaultAnomalySamplingInterval,
		SamplingSevere:          DefaultSevereSamplingInterval,
		UploadAnomaly:           DefaultAnomalyUploadInterval,
		UploadSevereInitial:     DefaultSevereUploadInterval,
		CriticalEventsImmediate: true,
		Anomaly:                 domain.DefaultAnomalyPolicy(),
		InventoryInterval:       DefaultInventoryInterval,
		SystemdInterval:         DefaultSystemdInterval,
		EventInterval:           DefaultEventInterval,
		HealthInterval:          DefaultHealthInterval,
		JitterFraction:          DefaultJitter,
		Limits:                  DefaultLimits(),
	}
}

// ErrInvalidRevision reports a revision that failed validation.
var ErrInvalidRevision = errors.New("invalid agent configuration revision")

// ErrStaleRevision reports a revision older than the accepted one.
var ErrStaleRevision = errors.New("stale agent configuration revision")

// intervalBound binds a cadence to its accepted range for validation.
type intervalBound struct {
	name  string
	value time.Duration
	min   time.Duration
	max   time.Duration
}

// bounds lists every validated cadence of a revision.
func (r Revision) bounds() []intervalBound {
	return []intervalBound{
		{"heartbeat_interval", r.HeartbeatInterval, MinHeartbeatInterval, MaxHeartbeatInterval},
		{"task_poll_interval", r.TaskPollInterval, MinTaskPollInterval, MaxTaskPollInterval},
		{"collection_interval", r.CollectionInterval, MinCollectionInterval, MaxCollectionInterval},
		{"upload_interval", r.UploadInterval, MinUploadInterval, MaxUploadInterval},
		{"inventory_interval", r.InventoryInterval, MinInventoryInterval, MaxInventoryInterval},
		{"systemd_interval", r.SystemdInterval, MinSystemdInterval, MaxSystemdInterval},
		{"event_interval", r.EventInterval, MinEventInterval, MaxEventInterval},
		{"health_interval", r.HealthInterval, MinHealthInterval, MaxHealthInterval},
		{"sampling_anomaly", r.SamplingAnomaly, MinAnomalySamplingInterval, MaxAnomalySamplingInterval},
		{"sampling_severe", r.SamplingSevere, MinSevereSamplingInterval, MaxSevereSamplingInterval},
		{"upload_anomaly", r.UploadAnomaly, MinAnomalyUploadInterval, MaxAnomalyUploadInterval},
		{"upload_severe_initial", r.UploadSevereInitial, MinSevereUploadInterval, MaxSevereUploadInterval},
	}
}

// Validate checks the revision against the local bounds.
//
// It is total: every rejectable field is checked, and each failure wraps
// ErrInvalidRevision so a caller can test with errors.Is while still reporting
// which field was wrong.
func (r Revision) Validate() error {
	if r.Revision < 0 {
		return fmt.Errorf("%w: revision must not be negative", ErrInvalidRevision)
	}
	for _, bound := range r.bounds() {
		if bound.value < bound.min || bound.value > bound.max {
			return fmt.Errorf("%w: %s %s is outside [%s, %s]",
				ErrInvalidRevision, bound.name, bound.value, bound.min, bound.max)
		}
	}
	if r.JitterFraction < MinJitterFraction || r.JitterFraction > MaxJitterFraction {
		return fmt.Errorf("%w: jitter_fraction %.3f is outside [%.1f, %.1f]",
			ErrInvalidRevision, r.JitterFraction, MinJitterFraction, MaxJitterFraction)
	}
	if r.Limits.OfflineBufferRetention < MinOfflineBufferRetention ||
		r.Limits.OfflineBufferRetention > MaxOfflineBufferRetention {
		return fmt.Errorf("%w: offline_buffer_retention %s is outside [%s, %s]",
			ErrInvalidRevision, r.Limits.OfflineBufferRetention,
			MinOfflineBufferRetention, MaxOfflineBufferRetention)
	}
	if r.Limits.OfflineBufferMaxBytes < MinOfflineBufferBytes ||
		r.Limits.OfflineBufferMaxBytes > MaxOfflineBufferBytes {
		return fmt.Errorf("%w: offline_buffer_max_bytes %d is outside [%d, %d]",
			ErrInvalidRevision, r.Limits.OfflineBufferMaxBytes,
			MinOfflineBufferBytes, MaxOfflineBufferBytes)
	}
	if r.Limits.MaxLogLinesPerRequest < 1 {
		return fmt.Errorf("%w: max_log_lines_per_request %d must be positive",
			ErrInvalidRevision, r.Limits.MaxLogLinesPerRequest)
	}
	if err := validateCategories(r.EnabledCategories); err != nil {
		return err
	}
	if r.SamplingSevere > r.SamplingAnomaly || r.SamplingAnomaly > r.CollectionInterval {
		return fmt.Errorf("%w: adaptive sampling must satisfy severe <= anomaly <= normal", ErrInvalidRevision)
	}
	if r.UploadSevereInitial > r.UploadAnomaly || r.UploadAnomaly > r.UploadInterval {
		return fmt.Errorf("%w: adaptive upload must satisfy severe <= anomaly <= normal", ErrInvalidRevision)
	}
	if err := validateAnomalyPolicy(r.Anomaly); err != nil {
		return err
	}
	return nil
}

// validateAnomalyPolicy checks the detector policy against the contract ranges. A disabled
// zero policy is allowed: it is the stored form written before Issue #32 and WithDefaults
// replaces it with the documented baseline.
func validateAnomalyPolicy(policy domain.AnomalyPolicy) error {
	if !policy.Enabled && policy.WindowSamples == 0 &&
		policy.MADMultiplierWarning == 0 && policy.MADMultiplierCritical == 0 &&
		policy.ConsecutiveConfirmationSamples == 0 && policy.RecoveryThresholdRatio == 0 {
		return nil
	}
	if policy.WindowSamples < 30 || policy.WindowSamples > 100000 {
		return fmt.Errorf("%w: anomaly window_samples %d is outside [30, 100000]",
			ErrInvalidRevision, policy.WindowSamples)
	}
	if policy.MADMultiplierWarning < 0.5 || policy.MADMultiplierWarning > 20 {
		return fmt.Errorf("%w: anomaly mad_multiplier_warning %.3f is outside [0.5, 20]",
			ErrInvalidRevision, policy.MADMultiplierWarning)
	}
	if policy.MADMultiplierCritical < 0.5 || policy.MADMultiplierCritical > 50 {
		return fmt.Errorf("%w: anomaly mad_multiplier_critical %.3f is outside [0.5, 50]",
			ErrInvalidRevision, policy.MADMultiplierCritical)
	}
	if policy.MADMultiplierCritical <= policy.MADMultiplierWarning {
		return fmt.Errorf("%w: anomaly critical multiplier must exceed the warning multiplier",
			ErrInvalidRevision)
	}
	if policy.ConsecutiveConfirmationSamples < 1 || policy.ConsecutiveConfirmationSamples > 60 {
		return fmt.Errorf("%w: anomaly consecutive_confirmation_samples %d is outside [1, 60]",
			ErrInvalidRevision, policy.ConsecutiveConfirmationSamples)
	}
	if policy.RecoveryThresholdRatio < 0 || policy.RecoveryThresholdRatio > 1 {
		return fmt.Errorf("%w: anomaly recovery_threshold_ratio %.3f is outside [0, 1]",
			ErrInvalidRevision, policy.RecoveryThresholdRatio)
	}
	return nil
}

// validateCategories checks the local category gate.
//
// An empty list is deliberately accepted: it is the pre-policy state and must not turn an
// existing Agent database into a startup failure. A non-empty list must be a coherent contract
// policy, so a future server that drops `basic` is rejected instead of silently reducing
// observability.
func validateCategories(categories []contract.MetricCategory) error {
	if len(categories) == 0 {
		return nil
	}
	if len(categories) > 32 {
		return fmt.Errorf("%w: %d enabled categories exceed the limit of 32", ErrInvalidRevision, len(categories))
	}
	seen := make(map[contract.MetricCategory]struct{}, len(categories))
	for _, category := range categories {
		if !isKnownCategory(category) {
			return fmt.Errorf("%w: undeclared metric category %q", ErrInvalidRevision, category)
		}
		if _, duplicate := seen[category]; duplicate {
			return fmt.Errorf("%w: duplicate metric category %q", ErrInvalidRevision, category)
		}
		seen[category] = struct{}{}
	}
	if _, basic := seen[contract.MetricCategoryBasic]; !basic {
		return fmt.Errorf("%w: the basic metric category is always required", ErrInvalidRevision)
	}
	return nil
}

// isKnownCategory reports whether the category is one the contract declares.
func isKnownCategory(category contract.MetricCategory) bool {
	for _, candidate := range contract.MetricCategoryValues {
		if candidate == category {
			return true
		}
	}
	return false
}

// WithDefaults fills every unset cadence and limit from the documented defaults.
//
// A zero duration means "not supplied", so a partial payload still produces a usable
// revision. An explicit zero is never meaningful for a cadence: a loop with a zero
// interval would park forever, which is why the default is applied instead.
func (r Revision) WithDefaults() Revision {
	if r.HeartbeatInterval == 0 {
		r.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if r.TaskPollInterval == 0 {
		r.TaskPollInterval = DefaultTaskPollInterval
	}
	if r.CollectionInterval == 0 {
		r.CollectionInterval = DefaultCollectionInterval
	}
	if r.UploadInterval == 0 {
		r.UploadInterval = DefaultUploadInterval
	}
	if r.SamplingAnomaly == 0 {
		r.SamplingAnomaly = DefaultAnomalySamplingInterval
	}
	if r.SamplingSevere == 0 {
		r.SamplingSevere = DefaultSevereSamplingInterval
	}
	if r.UploadAnomaly == 0 {
		r.UploadAnomaly = DefaultAnomalyUploadInterval
	}
	if r.UploadSevereInitial == 0 {
		r.UploadSevereInitial = DefaultSevereUploadInterval
	}
	if r.Anomaly == (domain.AnomalyPolicy{}) {
		r.Anomaly = domain.DefaultAnomalyPolicy()
	}
	if r.InventoryInterval == 0 {
		r.InventoryInterval = DefaultInventoryInterval
	}
	if r.SystemdInterval == 0 {
		r.SystemdInterval = DefaultSystemdInterval
	}
	if r.EventInterval == 0 {
		r.EventInterval = DefaultEventInterval
	}
	if r.HealthInterval == 0 {
		r.HealthInterval = DefaultHealthInterval
	}
	if r.Limits.OfflineBufferRetention == 0 {
		r.Limits.OfflineBufferRetention = DefaultOfflineBufferRetention
	}
	if r.Limits.OfflineBufferMaxBytes == 0 {
		r.Limits.OfflineBufferMaxBytes = DefaultOfflineBufferBytes
	}
	if r.Limits.MaxLogLinesPerRequest == 0 {
		r.Limits.MaxLogLinesPerRequest = DefaultMaxLogLines
	}
	return r
}

// Interval returns the configured cadence for one scheduler loop.
//
// A loop name the revision does not know yields the zero duration, which the
// scheduler reads as "not scheduled". Adding a loop therefore cannot silently
// inherit another loop's cadence.
func (r Revision) Interval(loop string) time.Duration {
	switch loop {
	case LoopHeartbeat:
		return r.HeartbeatInterval
	case LoopCollection:
		return r.CollectionInterval
	case LoopUpload:
		return r.UploadInterval
	case LoopInventory:
		return r.InventoryInterval
	case LoopSystemd:
		return r.SystemdInterval
	case LoopDrift:
		return DefaultDriftInterval
	case LoopPackages:
		return DefaultPackagesInterval
	case LoopWatchtower:
		return DefaultWatchtowerInterval
	case LoopEvent:
		return r.EventInterval
	case LoopTaskPoll:
		return r.TaskPollInterval
	case LoopObservation:
		return DefaultObservationInterval
	case LoopHealth:
		return r.HealthInterval
	case LoopConfig:
		return DefaultConfigSyncInterval
	case LoopIdentity:
		return DefaultIdentityCheckInterval
	default:
		return 0
	}
}

// Intervals maps loop name to its configured base cadence. It is a snapshot: the
// scheduler reads it again whenever a revision is applied.
func (r Revision) Intervals() map[string]time.Duration {
	intervals := make(map[string]time.Duration, len(AllLoops()))
	for _, loop := range AllLoops() {
		intervals[loop] = r.Interval(loop)
	}
	return intervals
}

// HasCapability reports whether the server enabled one capability.
//
// The list is a hint for which collectors to start. It never authorizes
// anything: the server re-checks every call.
func (r Revision) HasCapability(kind generated.AgentCapabilityKind) bool {
	for _, candidate := range r.EnabledCapabilities {
		if candidate == kind {
			return true
		}
	}
	return false
}

// FromSnapshot converts a contract AgentConfigSnapshot into a local revision.
//
// The contract is the only source for a cadence it defines: heartbeat and task
// poll come from their own fields, and sampling and upload come from the
// EffectiveCollectionPolicy, which the Control Plane already resolved with
// node > group > global precedence. The Agent must never merge policies itself,
// so this function never looks at a policy scope.
//
// A field the contract leaves out falls back to the documented local default;
// this is how task_poll_interval_seconds (optional) and the inventory, event and
// health cadences are handled.
func FromSnapshot(snapshot generated.AgentConfigSnapshot, now time.Time) (Revision, error) {
	revision := DefaultRevision(now)
	revision.Revision = snapshot.Revision
	revision.ETag = snapshot.ETAG
	revision.AcceptedAt = now.UTC()

	if !snapshot.GeneratedAt.IsZero() {
		// Keep the server generation time as provenance only. The accepted-at
		// instant stays local, because the two answer different questions.
		revision.GeneratedAt = snapshot.GeneratedAt.UTC()
	}

	revision.HeartbeatInterval = seconds(snapshot.HeartbeatIntervalSeconds)
	if snapshot.TaskPollIntervalSeconds != nil {
		revision.TaskPollInterval = seconds(*snapshot.TaskPollIntervalSeconds)
	}

	policy := snapshot.CollectionPolicy
	revision.CollectionInterval = seconds(policy.Sampling.NormalSeconds)
	revision.UploadInterval = seconds(policy.Upload.NormalSeconds)
	if policy.Sampling.AnomalySeconds > 0 {
		revision.SamplingAnomaly = seconds(policy.Sampling.AnomalySeconds)
	}
	if policy.Sampling.SevereAnomalySeconds > 0 {
		revision.SamplingSevere = seconds(policy.Sampling.SevereAnomalySeconds)
	}
	if policy.Upload.AnomalySeconds > 0 {
		revision.UploadAnomaly = seconds(policy.Upload.AnomalySeconds)
	}
	if policy.Upload.SevereAnomalyInitialSeconds > 0 {
		revision.UploadSevereInitial = seconds(policy.Upload.SevereAnomalyInitialSeconds)
	}
	if policy.Upload.CriticalEventsImmediate != nil {
		revision.CriticalEventsImmediate = *policy.Upload.CriticalEventsImmediate
	}
	if policy.AnomalyDetection != nil {
		revision.Anomaly = anomalyPolicy(*policy.AnomalyDetection, revision.Anomaly)
	}
	if len(policy.Categories) > 0 {
		revision.EnabledCategories = make([]contract.MetricCategory, 0, len(policy.Categories))
		for _, category := range policy.Categories {
			revision.EnabledCategories = append(revision.EnabledCategories, contract.MetricCategory(category))
		}
	}

	if snapshot.Limits != nil {
		revision.Limits = RuntimeLimits{
			OfflineBufferRetention: hours(snapshot.Limits.OfflineBufferRetentionHours),
			OfflineBufferMaxBytes:  snapshot.Limits.OfflineBufferMaxBytes,
			MaxLogLinesPerRequest:  int(snapshot.Limits.MaxLogLinesPerRequest),
		}
	}

	if snapshot.EnabledCapabilities != nil {
		revision.EnabledCapabilities = append(
			[]generated.AgentCapabilityKind(nil), snapshot.EnabledCapabilities...)
	}

	if err := revision.Validate(); err != nil {
		return Revision{}, err
	}
	return revision, nil
}

// anomalyPolicy merges a wire policy over the documented defaults. The generated schema
// marks every field optional, so an omitted field must keep the baseline value instead of
// silently disabling detection or choosing zero thresholds.
func anomalyPolicy(wire generated.AnomalyPolicy, base domain.AnomalyPolicy) domain.AnomalyPolicy {
	out := base
	if wire.Enabled != nil {
		out.Enabled = *wire.Enabled
	}
	if wire.WindowSamples != nil {
		out.WindowSamples = int(*wire.WindowSamples)
	}
	if wire.LearningPausedDuringAnomaly != nil {
		out.LearningPausedDuringAnomaly = *wire.LearningPausedDuringAnomaly
	}
	if wire.MadMultiplierWarning != nil {
		out.MADMultiplierWarning = *wire.MadMultiplierWarning
	}
	if wire.MadMultiplierCritical != nil {
		out.MADMultiplierCritical = *wire.MadMultiplierCritical
	}
	if wire.ConsecutiveConfirmationSamples != nil {
		out.ConsecutiveConfirmationSamples = int(*wire.ConsecutiveConfirmationSamples)
	}
	if wire.RecoveryThresholdRatio != nil {
		out.RecoveryThresholdRatio = *wire.RecoveryThresholdRatio
	}
	return out
}

// seconds converts a contract second count into a duration.
func seconds(count int64) time.Duration {
	return time.Duration(count) * time.Second
}

// hours converts a contract hour count into a duration.
func hours(count int64) time.Duration {
	return time.Duration(count) * time.Hour
}

// LoopHeartbeat is the independent heartbeat loop name.
const LoopHeartbeat = "heartbeat"

// LoopCollection is the independent resource sampling loop.
const LoopCollection = "collection"

// LoopUpload is the independent batch upload loop.
const LoopUpload = "upload"

// LoopInventory is the independent full-inventory loop.
const LoopInventory = "inventory"

// LoopSystemd is the independent systemd inventory loop.
const LoopSystemd = "systemd"

// LoopDrift is the independent configuration-fingerprint loop (#22).
const LoopDrift = "drift"

// LoopPackages is the independent package-update detection loop (#24).
const LoopPackages = "packages"

// LoopWatchtower is the independent read-only Watchtower observation loop (#23).
const LoopWatchtower = "watchtower"

// LoopEvent is the independent event delivery loop.
const LoopEvent = "event"

// LoopTaskPoll is the independent task long-poll loop.
const LoopTaskPoll = "task_poll"

// LoopObservation is the independent read-only observation poll loop.
const LoopObservation = "observation"

// LoopHealth is the independent local health evaluation loop.
const LoopHealth = "health"

// LoopConfig is the configuration sync loop.
const LoopConfig = "config"

// LoopIdentity is the Agent identity key rotation loop.
const LoopIdentity = "identity"

// AllLoops lists every loop the runtime schedules, in a stable order.
func AllLoops() []string {
	return []string{
		LoopHeartbeat,
		LoopCollection,
		LoopUpload,
		LoopInventory,
		LoopSystemd,
		LoopDrift,
		LoopPackages,
		LoopWatchtower,
		LoopEvent,
		LoopTaskPoll,
		LoopObservation,
		LoopHealth,
		LoopConfig,
		LoopIdentity,
	}
}
