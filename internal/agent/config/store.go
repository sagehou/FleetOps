package config

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Persister stores the accepted revision durably.
//
// It is an interface, not a concrete database handle, so this package stays free
// of the SQLite driver and a test can substitute an in-memory implementation. The
// production implementation lives in internal/agent/state and writes inside a
// synchronous=FULL transaction.
type Persister interface {
	// LoadRevision returns the stored revision, or ErrNoRevision when none has
	// been accepted yet.
	LoadRevision(ctx context.Context) (StoredRevision, error)
	// SaveRevision durably stores a revision. It returns only after the write is
	// committed, so a successful return is the Agent's licence to publish it.
	SaveRevision(ctx context.Context, revision StoredRevision) error
}

// ErrNoRevision reports that no server revision has ever been accepted.
var ErrNoRevision = errors.New("no accepted agent configuration revision")

// StoredRevision is the persisted form of a revision.
//
// Durations are stored as whole seconds, matching the unit the contract uses for
// the same fields, so the stored row stays comparable with a server payload and a
// reviewer can check a cadence without converting nanoseconds.
type StoredRevision struct {
	Revision                int64
	ETag                    string
	GeneratedAt             time.Time
	AcceptedAt              time.Time
	HeartbeatIntervalSec    int64
	TaskPollIntervalSec     int64
	CollectionIntervalSec   int64
	UploadIntervalSec       int64
	SamplingAnomalySec      int64
	SamplingSevereSec       int64
	UploadAnomalySec        int64
	UploadSevereInitialSec  int64
	CriticalEventsImmediate bool
	Anomaly                 domain.AnomalyPolicy
	InventoryIntervalSec    int64
	SystemdIntervalSec      int64
	EventIntervalSec        int64
	HealthIntervalSec       int64
	JitterFraction          float64
	OfflineRetentionSec     int64
	OfflineBufferMaxBytes   int64
	MaxLogLinesPerRequest   int
	EnabledCapabilities     []generated.AgentCapabilityKind
	EnabledCategories       []contract.MetricCategory
}

// ToStored converts a revision to its persisted form, rounding durations up to
// whole seconds so a sub-second cadence never round-trips to zero.
func (r Revision) ToStored() StoredRevision {
	return StoredRevision{
		Revision:                r.Revision,
		ETag:                    r.ETag,
		GeneratedAt:             r.GeneratedAt.UTC(),
		AcceptedAt:              r.AcceptedAt.UTC(),
		HeartbeatIntervalSec:    wholeSeconds(r.HeartbeatInterval),
		TaskPollIntervalSec:     wholeSeconds(r.TaskPollInterval),
		CollectionIntervalSec:   wholeSeconds(r.CollectionInterval),
		UploadIntervalSec:       wholeSeconds(r.UploadInterval),
		SamplingAnomalySec:      wholeSeconds(r.SamplingAnomaly),
		SamplingSevereSec:       wholeSeconds(r.SamplingSevere),
		UploadAnomalySec:        wholeSeconds(r.UploadAnomaly),
		UploadSevereInitialSec:  wholeSeconds(r.UploadSevereInitial),
		CriticalEventsImmediate: r.CriticalEventsImmediate,
		Anomaly:                 r.Anomaly,
		InventoryIntervalSec:    wholeSeconds(r.InventoryInterval),
		SystemdIntervalSec:      wholeSeconds(r.SystemdInterval),
		EventIntervalSec:        wholeSeconds(r.EventInterval),
		HealthIntervalSec:       wholeSeconds(r.HealthInterval),
		JitterFraction:          r.JitterFraction,
		OfflineRetentionSec:     wholeSeconds(r.Limits.OfflineBufferRetention),
		OfflineBufferMaxBytes:   r.Limits.OfflineBufferMaxBytes,
		MaxLogLinesPerRequest:   r.Limits.MaxLogLinesPerRequest,
		EnabledCapabilities:     append([]generated.AgentCapabilityKind(nil), r.EnabledCapabilities...),
		EnabledCategories:       append([]contract.MetricCategory(nil), r.EnabledCategories...),
	}
}

// ToRevision converts a stored row back into a revision.
func (s StoredRevision) ToRevision() Revision {
	return Revision{
		Revision:                s.Revision,
		ETag:                    s.ETag,
		GeneratedAt:             s.GeneratedAt,
		AcceptedAt:              s.AcceptedAt,
		HeartbeatInterval:       seconds(s.HeartbeatIntervalSec),
		TaskPollInterval:        seconds(s.TaskPollIntervalSec),
		CollectionInterval:      seconds(s.CollectionIntervalSec),
		UploadInterval:          seconds(s.UploadIntervalSec),
		SamplingAnomaly:         seconds(s.SamplingAnomalySec),
		SamplingSevere:          seconds(s.SamplingSevereSec),
		UploadAnomaly:           seconds(s.UploadAnomalySec),
		UploadSevereInitial:     seconds(s.UploadSevereInitialSec),
		CriticalEventsImmediate: s.CriticalEventsImmediate,
		Anomaly:                 s.Anomaly,
		InventoryInterval:       seconds(s.InventoryIntervalSec),
		SystemdInterval:         seconds(s.SystemdIntervalSec),
		EventInterval:           seconds(s.EventIntervalSec),
		HealthInterval:          seconds(s.HealthIntervalSec),
		JitterFraction:          s.JitterFraction,
		Limits: RuntimeLimits{
			OfflineBufferRetention: seconds(s.OfflineRetentionSec),
			OfflineBufferMaxBytes:  s.OfflineBufferMaxBytes,
			MaxLogLinesPerRequest:  s.MaxLogLinesPerRequest,
		},
		EnabledCapabilities: append([]generated.AgentCapabilityKind(nil), s.EnabledCapabilities...),
		EnabledCategories:   append([]contract.MetricCategory(nil), s.EnabledCategories...),
	}
}

// wholeSeconds rounds a duration up to whole seconds and maps a non-positive
// duration to zero, which the caller then treats as "not supplied".
func wholeSeconds(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64((d + time.Second - 1) / time.Second)
}

// Store owns the accepted revision and publishes it to the runtime.
//
// It is safe for concurrent use: scheduler loops read the active revision while
// the config poll applies a new one.
type Store struct {
	persister Persister

	mu     sync.RWMutex
	active Revision
	// lastError records why the most recent load or apply failed, so health can
	// report "running on revision N after a rejected update" instead of showing a
	// silently stale revision.
	lastError error
	// lastRejectedRevision is the token of the rejected update, or -1.
	lastRejectedRevision int64
	// heartbeatHint is the cadence the Control Plane returned in its last heartbeat
	// acknowledgement. It is advisory runtime state, not a configuration revision: the
	// contract makes the server's hint authoritative for scheduling, so it overrides the
	// heartbeat interval without rewriting the accepted revision.
	heartbeatHint time.Duration
	// baselineResetToken is the last reset token delivered by the Control Plane. It is runtime
	// state, not a policy revision: the Agent compares it with the token it last applied and
	// clears its detector when it changes.
	baselineResetToken string
}

// NewStore builds a store and loads the last accepted revision.
//
// A missing row is not an error: it means this Agent has never accepted a server
// revision, so the documented defaults apply and the Agent can start offline.
// A corrupt or invalid row is reported through LastError but is not fatal either,
// because refusing to start would turn one bad row into an outage the Agent
// cannot repair from the server.
func NewStore(ctx context.Context, persister Persister, now time.Time) (*Store, error) {
	if persister == nil {
		return nil, errors.New("agent configuration persister is required")
	}
	store := &Store{
		persister:            persister,
		active:               DefaultRevision(now),
		lastRejectedRevision: -1,
	}

	revision, loadErr := loadAcceptedRevision(ctx, persister)
	if loadErr == nil {
		store.active = revision
		return store, nil
	}

	if errors.Is(loadErr, ErrNoRevision) {
		// Nothing has ever been accepted: the documented defaults apply and the Agent
		// can start offline. This is a normal first start, not a failure.
		return store, nil
	}

	// The problem is reported through LastError and the documented defaults stay
	// active. Refusing to start would turn one unusable row into an outage the Agent
	// cannot repair from the server, while the defaults are a working state.
	store.lastError = loadErr
	return store, nil
}

// loadAcceptedRevision reads and validates the stored revision.
//
// It returns ErrNoRevision when nothing has been accepted yet, which the caller treats
// as a normal first start rather than a failure.
func loadAcceptedRevision(ctx context.Context, persister Persister) (Revision, error) {
	stored, err := persister.LoadRevision(ctx)
	if err != nil {
		if errors.Is(err, ErrNoRevision) {
			return Revision{}, ErrNoRevision
		}
		return Revision{}, fmt.Errorf("load accepted configuration revision: %w", err)
	}

	revision := stored.ToRevision().WithDefaults()
	if validateErr := revision.Validate(); validateErr != nil {
		return Revision{}, validateErr
	}
	return revision, nil
}

// Active returns the revision currently in force.
//
// The returned value is a copy, so a caller cannot mutate the active revision by
// holding onto it. A heartbeat hint returned by the Control Plane is applied to the
// copy, because the contract makes the server's scheduling hint authoritative without
// creating a new configuration revision.
func (s *Store) Active() Revision {
	s.mu.RLock()
	defer s.mu.RUnlock()
	revision := cloneRevision(s.active)
	if s.heartbeatHint > 0 {
		revision.HeartbeatInterval = s.heartbeatHint
	}
	return revision
}

// Accepted returns the last accepted revision without the runtime heartbeat hint.
//
// It is the value a configuration fingerprint covers: the hint is a scheduling instruction from
// one acknowledgement, not a configuration edit, and including it would make every hint change
// look like drift.
func (s *Store) Accepted() Revision {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneRevision(s.active)
}

// SetHeartbeatHint records the cadence from a heartbeat acknowledgement.
//
// The hint is clamped to the same bounds a configured revision must satisfy, so a faulty
// or hostile response cannot schedule a loop outside the documented range. A zero hint
// clears the override and restores the accepted revision's cadence.
//
// It reports whether the effective cadence changed. Every acknowledgement carries a hint,
// and a caller must not wake every loop when the value is unchanged: a 15-second heartbeat
// hint would otherwise reset a 60-second upload wait before it could ever elapse.
func (s *Store) SetHeartbeatHint(hint time.Duration) bool {
	clamped := hint
	switch {
	case hint <= 0:
		clamped = 0
	case hint < MinHeartbeatInterval:
		clamped = MinHeartbeatInterval
	case hint > MaxHeartbeatInterval:
		clamped = MaxHeartbeatInterval
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.heartbeatHint == clamped {
		return false
	}
	s.heartbeatHint = clamped
	return true
}

// SetBaselineResetToken records the latest reset token delivered by the Control Plane.
//
// It reports whether the token changed. An empty token is a valid "no reset requested" value
// and replaces an older token only when the server explicitly sends it; this method does not
// clear a token on an empty response, because absence is not a reset request.
func (s *Store) SetBaselineResetToken(token string) bool {
	if token == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.baselineResetToken == token {
		return false
	}
	s.baselineResetToken = token
	return true
}

// BaselineResetToken returns the latest reset token, or "" when none has arrived.
func (s *Store) BaselineResetToken() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.baselineResetToken
}

// LastError reports why the most recent load or apply failed, or nil.
func (s *Store) LastError() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastError
}

// LastRejectedRevision reports the token of the most recent rejected update, or
// -1 when nothing has been rejected.
func (s *Store) LastRejectedRevision() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastRejectedRevision
}

// Apply validates and durably accepts a new revision.
//
// The order is the whole point of the method:
//
//  1. Validate. A rejected revision leaves the active one untouched.
//  2. Reject a stale token. Re-applying the accepted revision is a no-op success,
//     because duplicate delivery is normal on an at-least-once channel.
//  3. Persist and wait for the commit.
//  4. Only then publish in memory. A crash between 3 and 4 loses nothing: the
//     next start reads the row and accepts the same revision.
func (s *Store) Apply(ctx context.Context, revision Revision, now time.Time) error {
	revision = revision.WithDefaults()
	if revision.AcceptedAt.IsZero() {
		revision.AcceptedAt = now.UTC()
	}
	if err := revision.Validate(); err != nil {
		s.recordRejection(revision.Revision, err)
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case revision.Revision < s.active.Revision:
		err := fmt.Errorf("%w: got %d, accepted %d", ErrStaleRevision, revision.Revision, s.active.Revision)
		s.lastRejectedRevision = revision.Revision
		s.lastError = err
		return err
	case revision.Revision == s.active.Revision && s.active.Revision != 0:
		// Same token: already in force. Treat a replay as success, and clear an
		// older rejection so health stops reporting a problem that has since been
		// superseded.
		s.lastError = nil
		s.lastRejectedRevision = -1
		return nil
	}

	if err := s.persister.SaveRevision(ctx, revision.ToStored()); err != nil {
		// The active revision is unchanged, and the durable row is still the old
		// one because the transaction did not commit.
		s.lastRejectedRevision = revision.Revision
		s.lastError = err
		return fmt.Errorf("persist accepted configuration revision: %w", err)
	}

	s.active = revision
	// A new accepted revision supersedes the last server hint; the next heartbeat
	// acknowledgement will provide a fresh one.
	s.heartbeatHint = 0
	s.lastError = nil
	s.lastRejectedRevision = -1
	return nil
}

// recordRejection records a validation failure for health reporting.
func (s *Store) recordRejection(revision int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastRejectedRevision = revision
	s.lastError = err
}

// cloneRevision copies a revision, including its capability slice, so a caller
// cannot mutate shared state.
func cloneRevision(revision Revision) Revision {
	if revision.EnabledCapabilities != nil {
		revision.EnabledCapabilities = append(
			[]generated.AgentCapabilityKind(nil), revision.EnabledCapabilities...)
	}
	return revision
}
