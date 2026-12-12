package agent

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/health"
	"github.com/sagehou/FleetOps/internal/agent/scheduler"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// errMissingCadence reports a revision whose heartbeat cadence is not usable.
var errMissingCadence = errors.New("accepted revision has no heartbeat cadence")

// realAfter is the production wait implementation.
//
// It mirrors the scheduler's own clock so the runtime can inject a test clock into
// the scheduler while keeping every production wait cancellable.
func realAfter(ctx context.Context, d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	timer := time.NewTimer(d)
	go func() {
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case instant := <-timer.C:
			select {
			case ch <- instant:
			default:
			}
		}
	}()
	return ch
}

// buildSpecs declares every loop the runtime schedules.
//
// Each loop is its own entry with its own job. There is no shared dispatcher: a
// collector that blocks cannot delay the heartbeat, which is the property Issue #5
// asks for and the one a single ticker with a switch would quietly lose.
//
// The jobs are deliberately minimal in this Issue. #5 owns the runtime, the local
// state and the scheduler; what each loop reports is owned by #10 (heartbeat,
// inventory, metrics, events), #9 (enrollment), #20 (task polling) and #19 (log
// query). A placeholder therefore exercises the wiring and the local dependency of
// each loop without inventing a transport that a later Issue owns.
func buildSpecs(runtime *Runtime) []scheduler.Spec {
	return []scheduler.Spec{
		{
			Name:       config.LoopHeartbeat,
			Job:        runtime.heartbeatJob(),
			RunOnStart: true,
		},
		{
			Name: config.LoopCollection,
			Job:  runtime.placeholderJob("collection collectors are owned by Issue #10"),
		},
		{
			Name: config.LoopUpload,
			Job:  runtime.uploadJob(),
		},
		{
			Name: config.LoopInventory,
			Job:  runtime.placeholderJob("inventory collection is owned by Issue #10"),
		},
		{
			Name: config.LoopEvent,
			Job:  runtime.placeholderJob("event delivery is owned by Issue #10 and #15"),
		},
		{
			Name: config.LoopTaskPoll,
			Job:  runtime.placeholderJob("task polling is owned by Issue #20"),
		},
		{
			Name: config.LoopHealth,
			Job:  runtime.healthJob(),
		},
	}
}

// placeholderJob records that a loop ran but has no work in this Issue.
//
// It returns nil so the loop neither backs off nor reports a failure, and logs at
// debug level so the placeholder stays visible without flooding a normal log.
func (r *Runtime) placeholderJob(reason string) scheduler.Job {
	return func(context.Context) error {
		r.logger.Debug("loop has no work in this Issue", slog.String("reason", reason))
		return nil
	}
}

// heartbeatJob is the loop-liveness placeholder for the heartbeat.
//
// The real heartbeat is an authenticated HTTP call owned by #9/#10. Until that
// exists, the loop verifies the local dependency such a call needs — a usable
// accepted revision — and reports it as configuration health. It never fabricates a
// network result.
func (r *Runtime) heartbeatJob() scheduler.Job {
	return func(context.Context) error {
		active := r.store.Active()
		if active.HeartbeatInterval <= 0 {
			r.health.SetConfig(contract.HealthStateDegraded, "heartbeat_interval_missing")
			return errMissingCadence
		}
		r.health.SetConfig(contract.HealthStateOk, revisionDetail(active))
		return nil
	}
}

// revisionDetail renders the accepted revision as a stable machine-readable detail.
//
// It is a code, not a localized sentence: the health report is a machine interface.
func revisionDetail(revision config.Revision) string {
	return "revision=" + strconv.FormatInt(revision.Revision, 10)
}

// uploadJob evicts expired rows and reports buffer occupancy.
//
// Uploading itself belongs to #10. What this loop proves is that the bounded buffer
// is enforced and observable while it waits for that transport.
func (r *Runtime) uploadJob() scheduler.Job {
	return func(ctx context.Context) error {
		active := r.store.Active()
		if _, err := r.outbox.EvictExpired(ctx, r.now(), active.Limits.OfflineBufferRetention); err != nil {
			r.health.SetOutbox(contract.HealthStateUnavailable, "retention_eviction_failed")
			return err
		}
		stats, err := r.outbox.Stats(ctx)
		if err != nil {
			r.health.SetOutbox(contract.HealthStateUnavailable, "statistics_failed")
			return err
		}

		state := contract.HealthStateOk
		if stats.Bytes >= active.Limits.OfflineBufferMaxBytes {
			// A full buffer is not an outage: the Agent keeps the most important items
			// and keeps trying. It is reported as degraded so the condition is visible
			// before data loss becomes the only remaining option.
			state = contract.HealthStateDegraded
		}
		r.health.SetOutbox(state, "buffered")
		return nil
	}
}

// healthJob refreshes the loop snapshot the readiness report exposes.
//
// It also records which host capabilities are present, so a health report makes it
// visible when an adapter the server expects is missing on this host, instead of
// failing silently inside a collector that #17/#18 will add.
func (r *Runtime) healthJob() scheduler.Job {
	return func(context.Context) error {
		available := r.host.Available()
		present := 0
		for _, ok := range available {
			if ok {
				present++
			}
		}
		r.logger.Debug("host capabilities evaluated",
			slog.Int("present", present),
			slog.Int("total", len(available)))
		snapshot := make([]health.LoopHealth, 0, len(r.runner.Loops()))
		for _, loop := range r.runner.Health() {
			snapshot = append(snapshot, health.LoopHealth{
				Loop:      loop.Loop,
				Runs:      loop.Runs,
				Failures:  loop.Failures,
				LastError: loop.LastError,
			})
		}
		r.health.SetLoops(snapshot)
		return nil
	}
}
