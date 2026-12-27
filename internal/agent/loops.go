package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/health"
	"github.com/sagehou/FleetOps/internal/agent/scheduler"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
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
// inventory, metrics, events), #9 (enrollment) and #19 (log query). A placeholder
// therefore exercises the wiring and the local dependency of each loop without
// inventing a transport that a later Issue owns. Task polling is no longer a
// placeholder: #20 landed the loop, and it is scheduled only when a signed transport
// and an executor are both configured.
func buildSpecs(runtime *Runtime) []scheduler.Spec {
	specs := []scheduler.Spec{
		{
			Name:       config.LoopHeartbeat,
			Job:        runtime.heartbeatJob(),
			RunOnStart: true,
		},
		{
			// The first sample runs at start so an Agent that just enrolled produces
			// liveness evidence without waiting a full normal-sampling interval.
			Name:       config.LoopCollection,
			Job:        runtime.collectionJob(),
			RunOnStart: true,
			Cadence:    runtime.collectionCadence,
		},
		{
			// The first sync runs at start so a restarted Agent picks up the newest policy
			// before its first collection cycle. The timer is the safety net for a missed
			// heartbeat hint.
			Name:       config.LoopConfig,
			Job:        runtime.configJob(),
			RunOnStart: true,
		},
		{
			// An immediate pass drains anything a previous process left in the durable
			// outbox before the first normal upload interval elapses.
			Name:       config.LoopUpload,
			Job:        runtime.uploadJob(),
			RunOnStart: true,
			Cadence:    runtime.uploadCadence,
		},
		{
			// Inventory is a full snapshot, but the first one belongs to startup: an
			// operator expects a freshly enrolled node to appear with its platform.
			Name:       config.LoopInventory,
			Job:        runtime.inventoryJob(),
			RunOnStart: true,
		},
		{
			// systemd inventory is a registered-scope snapshot, not a full-host scan. It runs at
			// start so a freshly enrolled node shows its units without waiting one cadence.
			Name:       config.LoopSystemd,
			Job:        runtime.systemdJob(),
			RunOnStart: true,
		},
		{
			// Configuration fingerprints run at start so the first complete observation becomes
			// the baseline immediately. No event is produced by that first observation; only a
			// later change can be drift.
			Name:       config.LoopDrift,
			Job:        runtime.driftJob(),
			RunOnStart: true,
		},
		{
			// Package detection is a read-only cache simulation. It runs at start so a freshly
			// enrolled node shows its update state without waiting six hours.
			Name:       config.LoopPackages,
			Job:        runtime.packagesJob(),
			RunOnStart: true,
		},
		{
			// Watchtower observation reads the instance's bounded log tail and never touches a
			// container. It runs at start so a freshly enrolled node shows its Watchtower state
			// without waiting one cadence.
			Name:       config.LoopWatchtower,
			Job:        runtime.watchtowerJob(),
			RunOnStart: true,
		},
		{
			Name: config.LoopEvent,
			Job:  runtime.eventJob(),
		},
		{
			// Task polling claims one task at a time. It runs on start so a restarted Agent
			// re-claims work whose lease it lost instead of waiting a full poll interval while
			// the Control Plane believes it is still executing.
			Name:       config.LoopTaskPoll,
			Job:        runtime.taskLoopJob(),
			Timeout:    runtime.taskLoop.runTimeout(),
			RunOnStart: true,
		},
		{
			Name: config.LoopHealth,
			Job:  runtime.healthJob(),
		},
	}
	if runtime.rotation != nil && runtime.rotation.Client != nil {
		// The first tick resumes a rotation that was prepared before a restart. The loop is
		// scheduled only when a rotation client exists, so an unenrolled Agent has no key work.
		specs = append(specs, scheduler.Spec{
			Name:       config.LoopIdentity,
			Job:        runtime.rotationJob(),
			RunOnStart: true,
		})
	}
	return specs
}

// There is no placeholder job left. Every declared loop now has a real job: the
// last one, task polling, was replaced by #20. A loop that has no work is left out
// of the spec list instead of being registered as a no-op, so the scheduler's
// health accounting cannot report a loop as running when it does nothing.

// heartbeatJob verifies the local cadence and delivers the liveness report.
//
// Delivery is owned by #10; identity signing is supplied by the injected transport
// (#9/#30), so this job never fabricates a network result when telemetry is disabled. The
// response's next-heartbeat hint is applied to the configuration store and wakes the
// scheduler, because the contract makes the server's scheduling hint authoritative.
func (r *Runtime) heartbeatJob() scheduler.Job {
	return func(ctx context.Context) error {
		active := r.store.Active()
		if active.HeartbeatInterval <= 0 {
			r.health.SetConfig(contract.HealthStateDegraded, "heartbeat_interval_missing")
			return errMissingCadence
		}
		r.health.SetConfig(contract.HealthStateOk, revisionDetail(active))
		if r.telemetryManager == nil {
			return nil
		}
		ack, err := r.telemetryManager.Heartbeat(ctx)
		if err != nil {
			r.health.SetConfig(contract.HealthStateDegraded, "heartbeat_delivery_failed")
			return fmt.Errorf("deliver heartbeat: %w", err)
		}
		if ack.NextHeartbeatAfterSeconds > 0 {
			if r.store.SetHeartbeatHint(time.Duration(ack.NextHeartbeatAfterSeconds) * time.Second) {
				// Only a real cadence change may interrupt other loops. Every ack carries the
				// hint, so waking on an unchanged value would starve long-interval loops.
				r.runner.NotifyConfigChanged()
			}
		}
		if ack.ConfigChanged != nil && *ack.ConfigChanged {
			// The heartbeat response is the control channel's change hint. Fetch now instead
			// of waiting for the periodic loop, so a policy edit takes effect on the next
			// scheduling decision rather than up to one sync interval later.
			if syncErr := r.SyncConfig(ctx); syncErr != nil {
				r.logger.Warn("configuration sync after heartbeat hint failed",
					slog.String("error", syncErr.Error()))
			}
		}
		return nil
	}
}

// configJob fetches and applies the effective configuration revision.
func (r *Runtime) configJob() scheduler.Job {
	return func(ctx context.Context) error {
		if r.configSyncer == nil {
			r.logger.Debug("configuration sync skipped: no control-plane transport configured")
			return nil
		}
		return r.SyncConfig(ctx)
	}
}

// collectionCadence reports the adaptive sampling interval.
//
// The scheduler asks for the cadence before every wait, so a severe anomaly switches the
// next collection from 60s to 5s without restarting the loop. The Manager wakes the runner
// when the tier changes; reading the value here keeps the decision in one place.
func (r *Runtime) collectionCadence(revision config.Revision) time.Duration {
	if r.telemetryManager != nil {
		return r.telemetryManager.SamplingInterval()
	}
	return revision.CollectionInterval
}

// uploadCadence reports the adaptive upload interval.
func (r *Runtime) uploadCadence(revision config.Revision) time.Duration {
	if r.telemetryManager != nil {
		return r.telemetryManager.UploadInterval()
	}
	return revision.UploadInterval
}

// collectionJob samples host metrics into the bounded in-memory buffer.
func (r *Runtime) collectionJob() scheduler.Job {
	return func(ctx context.Context) error {
		if r.telemetryManager == nil {
			r.logger.Debug("collection skipped: telemetry is disabled")
			return nil
		}
		return r.telemetryManager.Collect(ctx)
	}
}

// inventoryJob collects the daily inventory snapshot into the durable outbox.
func (r *Runtime) inventoryJob() scheduler.Job {
	return func(ctx context.Context) error {
		if r.telemetryManager == nil {
			r.logger.Debug("inventory skipped: telemetry is disabled")
			return nil
		}
		started := time.Now()
		err := r.telemetryManager.CollectInventory(ctx)
		if errors.Is(err, telemetry.ErrInventoryUnavailable) {
			// A host without the OS adapter is a capability gap, not a loop failure.
			r.logger.Debug("inventory skipped: no host identity adapter")
			return nil
		}
		if err != nil {
			return err
		}
		r.logger.Info("inventory snapshot queued",
			slog.Duration("elapsed", time.Since(started)))
		// The inventory loop and the upload loop both run at start, and the upload may
		// drain the outbox before this snapshot is enqueued. Deliver the snapshot now
		// instead of making a fresh enrollment wait a full upload interval; the outbox
		// keeps it if this attempt is transient.
		if uploadErr := r.telemetryManager.Upload(ctx); uploadErr != nil {
			r.logger.Warn("inventory delivery did not complete; it remains buffered",
				slog.String("error", uploadErr.Error()))
			return nil
		}
		r.logger.Info("inventory snapshot delivery pass completed",
			slog.Duration("total_elapsed", time.Since(started)))
		return nil
	}
}

// systemdJob collects the registered systemd unit scope.
//
// A host without systemd, a restricted container and a permission refusal are reported through
// the capability state instead of failing the loop: they are permanent host conditions, and a
// loop that errors every cadence would report a healthy Agent as broken.
func (r *Runtime) systemdJob() scheduler.Job {
	return func(ctx context.Context) error {
		if r.telemetryManager == nil {
			r.logger.Debug("systemd inventory skipped: telemetry is disabled")
			return nil
		}
		err := r.telemetryManager.CollectSystemd(ctx)
		if errors.Is(err, telemetry.ErrSystemdUnavailable) {
			r.logger.Debug("systemd inventory skipped: no adapter configured")
			r.health.SetCapability(adapters.CapabilitySystemd,
				contract.HealthStateUnavailable, "adapter_absent")
			return nil
		}
		if err != nil {
			return err
		}
		r.reportSystemdCapability()
		return nil
	}
}

// driftJob observes configuration fingerprints and publishes due drift events.
//
// Every collector contributes a complete or incomplete observation; a host condition is not a
// loop failure. The engine itself bounds the work to the registered scope and content limits.
func (r *Runtime) driftJob() scheduler.Job {
	return func(ctx context.Context) error {
		if r.telemetryManager == nil {
			r.logger.Debug("configuration drift skipped: telemetry is disabled")
			return nil
		}
		return r.telemetryManager.CollectDrift(ctx)
	}
}

// packagesJob detects available package upgrades and publishes the event.
//
// A host without a supported manager, a restricted container, a permission refusal and a
// transient lock are reported through the capability state instead of failing the loop: they are
// host conditions, and a loop that errors every cadence would make a healthy Agent look broken.
func (r *Runtime) packagesJob() scheduler.Job {
	return func(ctx context.Context) error {
		if r.telemetryManager == nil {
			r.logger.Debug("package detection skipped: telemetry is disabled")
			return nil
		}
		err := r.telemetryManager.CollectPackages(ctx)
		if errors.Is(err, telemetry.ErrPackagesUnavailable) {
			r.logger.Debug("package detection skipped: no adapter configured")
			r.health.SetCapability(adapters.CapabilityPackages,
				contract.HealthStateUnavailable, "adapter_absent")
			return nil
		}
		if err != nil {
			return err
		}
		r.reportPackagesCapability()
		return nil
	}
}

// watchtowerJob observes an existing Watchtower instance without taking over its work.
//
// No Docker, no Watchtower, a permission refusal, an unreadable log and an unsupported version
// are host conditions reported through the collector state, not loop failures.
func (r *Runtime) watchtowerJob() scheduler.Job {
	return func(ctx context.Context) error {
		if r.telemetryManager == nil {
			r.logger.Debug("watchtower observation skipped: telemetry is disabled")
			return nil
		}
		err := r.telemetryManager.CollectWatchtower(ctx)
		if errors.Is(err, telemetry.ErrWatchtowerUnavailable) {
			r.logger.Debug("watchtower observation skipped: no observer configured")
			return nil
		}
		return err
	}
}

// reportPackagesCapability publishes the last package detection to the health report.
func (r *Runtime) reportPackagesCapability() {
	if r.telemetryManager == nil {
		return
	}
	state, ok := r.telemetryManager.PackageState()
	if !ok {
		r.health.SetCapability(adapters.CapabilityPackages,
			contract.HealthStateDegraded, "not_collected")
		return
	}
	r.health.SetCapability(adapters.CapabilityPackages, capabilityHealthState(state.State), state.Detail)
}

// reportSystemdCapability publishes the last systemd observation to the health report.
//
// The mapping is deliberately not "ok means active": a host with no systemd is healthy, and a
// container that cannot see the host's manager is a capability gap the operator must be able
// to read. Only a failed query is degraded, because that is the one state that may be transient.
func (r *Runtime) reportSystemdCapability() {
	if r.telemetryManager == nil {
		return
	}
	state, ok := r.telemetryManager.Systemd()
	if !ok {
		r.health.SetCapability(adapters.CapabilitySystemd,
			contract.HealthStateDegraded, "not_collected")
		return
	}
	r.health.SetCapability(adapters.CapabilitySystemd, systemdHealthState(state.State), state.Detail)
}

// capabilityHealthState maps a capability state onto the health vocabulary.
//
// A host without a capability and a restricted container are capability gaps rather than
// faults, so neither is reported as an error. Only a failed query is degraded, because that is
// the one state that may be transient.
func capabilityHealthState(state adapters.CapabilityState) contract.HealthState {
	switch state {
	case adapters.CapabilityStateAvailable:
		return contract.HealthStateOk
	case adapters.CapabilityStateUnavailable, adapters.CapabilityStateRestricted:
		return contract.HealthStateUnavailable
	case adapters.CapabilityStatePermissionDenied, adapters.CapabilityStateFailed:
		return contract.HealthStateDegraded
	default:
		return contract.HealthStateDegraded
	}
}

// systemdHealthState maps a capability state onto the health vocabulary.
//
// A host without systemd is healthy, and a restricted container is a capability gap rather than
// a fault, so neither is reported as an error. Only a failed query is degraded, because that is
// the one state that may be transient.
func systemdHealthState(state adapters.CapabilityState) contract.HealthState {
	switch state {
	case adapters.CapabilityStateAvailable:
		return contract.HealthStateOk
	case adapters.CapabilityStateUnavailable, adapters.CapabilityStateRestricted:
		return contract.HealthStateUnavailable
	case adapters.CapabilityStatePermissionDenied, adapters.CapabilityStateFailed:
		return contract.HealthStateDegraded
	default:
		// An unknown state is treated as degraded so a future value cannot read as healthy.
		return contract.HealthStateDegraded
	}
}

// eventJob drains event and task-result deliveries from the outbox.
func (r *Runtime) eventJob() scheduler.Job {
	return func(ctx context.Context) error {
		if r.telemetryManager == nil {
			r.logger.Debug("event delivery skipped: telemetry is disabled")
			return nil
		}
		return r.telemetryManager.FlushOutbox(ctx)
	}
}

// revisionDetail renders the accepted revision as a stable machine-readable detail.
//
// It is a code, not a localized sentence: the health report is a machine interface.
func revisionDetail(revision config.Revision) string {
	return "revision=" + strconv.FormatInt(revision.Revision, 10)
}

// uploadJob evicts expired rows, drains the metric buffer and delivers the outbox.
//
// Retention runs first so a partition longer than seven days cannot keep data the policy
// has already declared out of range. Delivery is bounded by the manager's per-run delivery
// count and leaves failed rows durable for the next tick.
func (r *Runtime) uploadJob() scheduler.Job {
	return func(ctx context.Context) error {
		active := r.store.Active()
		if _, err := r.outbox.EvictExpired(ctx, r.now(), active.Limits.OfflineBufferRetention); err != nil {
			r.health.SetOutbox(contract.HealthStateUnavailable, "retention_eviction_failed")
			return err
		}
		if r.telemetryManager != nil {
			if err := r.telemetryManager.Upload(ctx); err != nil {
				r.health.SetOutbox(contract.HealthStateDegraded, "delivery_failed")
				return err
			}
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
