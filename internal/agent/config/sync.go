package config

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
)

// ErrNoConfiguration reports that the Control Plane has not published a policy yet.
//
// It is not a failure: the Agent keeps the documented local defaults (or its last accepted
// revision) and retries later. Treating "no policy yet" as an outage would put every fresh
// deployment into a permanent degraded state before an operator creates the global policy.
var ErrNoConfiguration = errors.New("control plane has no agent configuration for this node")

// Fetcher fetches the effective configuration revision.
//
// notModified is true for a 304/If-None-Match hit. The implementation maps a 404 to
// ErrNoConfiguration rather than a generic failure, because that distinction decides whether
// the Agent reports degraded health.
type Fetcher interface {
	FetchConfig(ctx context.Context, etag string) (snapshot generated.AgentConfigSnapshot, notModified bool, err error)
}

// BaselineResetFetcher is the optional extension a transport implements when it can surface
// the administrator baseline-reset token. It is deliberately separate from Fetcher: a test
// fetcher and an older transport keep working, and the token is still delivered on a 304.
type BaselineResetFetcher interface {
	FetchConfigWithReset(ctx context.Context, etag string) (snapshot generated.AgentConfigSnapshot, resetToken string, notModified bool, err error)
}

// SyncResult describes one configuration sync run.
type SyncResult struct {
	// Applied is true when a new revision was durably accepted and published.
	Applied bool
	// NotModified is true when the conditional GET returned the accepted revision.
	NotModified bool
	// NoConfiguration is true when the Control Plane has no policy to deliver.
	NoConfiguration bool
	// Revision is the revision in force after the run.
	Revision int64
}

// Syncer fetches the effective configuration and applies it through the accepted-revision
// store.
//
// The ordering is the whole point: fetch, validate, persist, publish. A rejected or failed
// revision never touches the active configuration, and a successful one wakes the scheduler
// so the new cadence takes effect without a restart. Concurrent calls are serialized, so two
// triggers (the timer and a heartbeat hint) cannot race into two accepted revisions.
type Syncer struct {
	store   *Store
	fetcher Fetcher
	now     func() time.Time

	mu      sync.Mutex
	lastErr error
	last    SyncResult
}

// NewSyncer validates the dependencies and returns a syncer.
func NewSyncer(store *Store, fetcher Fetcher, now func() time.Time) (*Syncer, error) {
	if store == nil {
		return nil, errors.New("configuration store is required")
	}
	if fetcher == nil {
		return nil, errors.New("configuration fetcher is required")
	}
	if now == nil {
		now = time.Now
	}
	return &Syncer{store: store, fetcher: fetcher, now: now}, nil
}

// Sync performs one fetch-and-apply cycle.
func (s *Syncer) Sync(ctx context.Context) (SyncResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	accepted := s.store.Active()
	var (
		snapshot    generated.AgentConfigSnapshot
		resetToken  string
		notModified bool
		err         error
	)
	if fetcher, ok := s.fetcher.(BaselineResetFetcher); ok {
		snapshot, resetToken, notModified, err = fetcher.FetchConfigWithReset(ctx, accepted.ETag)
	} else {
		snapshot, notModified, err = s.fetcher.FetchConfig(ctx, accepted.ETag)
	}
	if err != nil {
		if errors.Is(err, ErrNoConfiguration) {
			result := SyncResult{NoConfiguration: true, Revision: accepted.Revision}
			s.record(result, nil)
			return result, nil
		}
		s.record(SyncResult{}, err)
		return SyncResult{}, err
	}
	if resetToken != "" {
		s.store.SetBaselineResetToken(resetToken)
	}
	if notModified {
		result := SyncResult{NotModified: true, Revision: accepted.Revision}
		s.record(result, nil)
		return result, nil
	}

	revision, err := FromSnapshot(snapshot, s.now())
	if err != nil {
		s.record(SyncResult{}, err)
		return SyncResult{}, fmt.Errorf("validate configuration revision: %w", err)
	}
	if err := s.store.Apply(ctx, revision, s.now()); err != nil {
		s.record(SyncResult{}, err)
		return SyncResult{}, fmt.Errorf("accept configuration revision: %w", err)
	}
	result := SyncResult{Applied: true, Revision: s.store.Active().Revision}
	s.record(result, nil)
	return result, nil
}

// LastError reports the most recent sync error, or nil.
func (s *Syncer) LastError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastErr
}

// LastResult reports the most recent sync outcome.
func (s *Syncer) LastResult() SyncResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// record stores the outcome for health reporting.
func (s *Syncer) record(result SyncResult, err error) {
	s.last = result
	s.lastErr = err
}
