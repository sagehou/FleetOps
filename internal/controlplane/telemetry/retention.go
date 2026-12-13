package telemetry

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// RetentionPolicy is the Control Plane's per-category retention configuration.
//
// The four categories are deliberately independent: raw samples are high-volume evidence
// around an incident, aggregates are the normal low-density history, events are the durable
// explanation, and task results are the outcome of accepted work. An operator can therefore
// keep task results and events longer than raw samples without keeping every counter sample.
//
// A zero duration means "keep forever", matching the audit retention convention. Negative
// durations are rejected rather than treated as "delete everything", because a sign typo must
// not silently destroy evidence.
type RetentionPolicy struct {
	// RawSamples applies to metric_samples.
	RawSamples time.Duration
	// Aggregates applies to metric_aggregates.
	Aggregates time.Duration
	// Events applies to events.
	Events time.Duration
	// TaskResults clears result payloads on finished tasks; the task row remains.
	TaskResults time.Duration
}

// Validate checks that every duration is non-negative.
func (p RetentionPolicy) Validate() error {
	for name, value := range map[string]time.Duration{
		"raw_samples":  p.RawSamples,
		"aggregates":   p.Aggregates,
		"events":       p.Events,
		"task_results": p.TaskResults,
	} {
		if value < 0 {
			return fmt.Errorf("%s retention must not be negative", name)
		}
	}
	return nil
}

// Enabled reports whether any category has a retention window.
func (p RetentionPolicy) Enabled() bool {
	return p.RawSamples > 0 || p.Aggregates > 0 || p.Events > 0 || p.TaskResults > 0
}

// RetentionResult counts the rows removed or cleared per category.
type RetentionResult struct {
	RawSamples  int64
	Aggregates  int64
	Events      int64
	TaskResults int64
}

// Total reports the number of affected rows across categories.
func (r RetentionResult) Total() int64 {
	return r.RawSamples + r.Aggregates + r.Events + r.TaskResults
}

// SweepRetention applies every configured category independently.
//
// The categories use different age columns on purpose: a raw sample is judged by when it was
// sampled, an aggregate by the end of its window, an event by when it occurred, and a task
// result by when the task finished. Using one receive time for all four would let a delayed
// Agent report extend evidence that is already older than its category allows.
func (s *Service) SweepRetention(ctx context.Context, now domain.Timestamp) (RetentionResult, error) {
	if now.IsZero() {
		return RetentionResult{}, fmt.Errorf("%w: retention sweep instant is required", ErrInvalidReport)
	}
	if !s.retention.Enabled() {
		return RetentionResult{}, nil
	}
	var result RetentionResult
	var errs []error
	if s.retention.RawSamples > 0 {
		removed, err := s.repository.DeleteMetricSamplesBefore(ctx, now.Add(-s.retention.RawSamples))
		if err != nil {
			errs = append(errs, fmt.Errorf("raw samples: %w", err))
		} else {
			result.RawSamples = removed
		}
	}
	if s.retention.Aggregates > 0 {
		removed, err := s.repository.DeleteMetricAggregatesBefore(ctx, now.Add(-s.retention.Aggregates))
		if err != nil {
			errs = append(errs, fmt.Errorf("aggregates: %w", err))
		} else {
			result.Aggregates = removed
		}
	}
	if s.retention.Events > 0 {
		removed, err := s.repository.DeleteEventsBefore(ctx, now.Add(-s.retention.Events))
		if err != nil {
			errs = append(errs, fmt.Errorf("events: %w", err))
		} else {
			result.Events = removed
		}
	}
	if s.retention.TaskResults > 0 {
		removed, err := s.repository.DeleteTaskResultsBefore(ctx, now.Add(-s.retention.TaskResults))
		if err != nil {
			errs = append(errs, fmt.Errorf("task results: %w", err))
		} else {
			result.TaskResults = removed
		}
	}
	if len(errs) > 0 {
		return result, errors.Join(errs...)
	}
	return result, nil
}
