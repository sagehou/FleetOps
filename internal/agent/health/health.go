// Package health reports the Agent's own health.
//
// The shape follows domain.HealthState so the Agent and the Control Plane speak
// the same vocabulary. The rule that matters is liveness versus readiness: an
// liveness probe must describe the process only, because restarting a healthy
// Agent because the Control Plane is unreachable turns a partial failure into an
// outage.
package health

import (
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Report is one health snapshot.
//
// It contains no path, no hostname and no secret: it is served to a probe and may
// be logged, so it stays deliberately shallow.
type Report struct {
	State     contract.HealthState
	CheckedAt time.Time
	Version   string
	Uptime    time.Duration
	// Database reports the local state store.
	Database *Component
	// Config reports the accepted configuration revision.
	Config *Component
	// Outbox reports the bounded offline buffer occupancy.
	Outbox *Component
	// Capabilities reports host capability availability by name. A capability the host
	// cannot provide is reported with the reason it could not be read, so "this node runs
	// no services" is distinguishable from "this Agent may not look".
	Capabilities map[string]Component
	// Loops reports scheduler loops that have failed recently.
	Loops []LoopHealth
}

// Component is one dependency's health.
type Component struct {
	State contract.HealthState
	// Detail is a stable machine-readable code, never a localized sentence.
	Detail string
	// CheckedAt is when the component was last evaluated.
	CheckedAt time.Time
}

// LoopHealth mirrors one scheduler loop's accounting.
type LoopHealth struct {
	Loop      string
	Runs      int64
	Failures  int64
	LastError string
}

// Tracker accumulates the Agent's health and produces reports.
//
// It is safe for concurrent use: scheduler loops report while a probe reads.
type Tracker struct {
	version   string
	startedAt time.Time
	now       func() time.Time

	mu           sync.RWMutex
	database     *Component
	config       *Component
	outbox       *Component
	capabilities map[string]Component
	loops        []LoopHealth
}

// NewTracker starts a tracker for a process that began at startedAt.
func NewTracker(version string, startedAt time.Time) *Tracker {
	return &Tracker{
		version:   version,
		startedAt: startedAt,
		now:       time.Now,
	}
}

// SetDatabase records the local state store's health.
func (t *Tracker) SetDatabase(state contract.HealthState, detail string) {
	t.setComponent(&t.database, state, detail)
}

// SetConfig records the accepted configuration revision's health.
func (t *Tracker) SetConfig(state contract.HealthState, detail string) {
	t.setComponent(&t.config, state, detail)
}

// SetOutbox records the offline buffer's health.
func (t *Tracker) SetOutbox(state contract.HealthState, detail string) {
	t.setComponent(&t.outbox, state, detail)
}

// setComponent writes one component under the lock.
func (t *Tracker) setComponent(target **Component, state contract.HealthState, detail string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	*target = &Component{State: state, Detail: detail, CheckedAt: t.now().UTC()}
}

// SetCapability records one host capability's availability.
//
// The detail is a stable machine code and never command output: a capability probe can fail
// with text from an external tool, and the health report is served to a probe.
func (t *Tracker) SetCapability(name string, state contract.HealthState, detail string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.capabilities == nil {
		t.capabilities = make(map[string]Component)
	}
	t.capabilities[name] = Component{State: state, Detail: detail, CheckedAt: t.now().UTC()}
}

// SetLoops replaces the loop snapshot.
func (t *Tracker) SetLoops(loops []LoopHealth) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.loops = append([]LoopHealth(nil), loops...)
}

// Liveness reports whether the process is healthy.
//
// It ignores every dependency on purpose: a database outage or an unreachable
// Control Plane must not cause a restart, because a restart cannot fix either and
// the process is still doing useful local work.
func (t *Tracker) Liveness() Report {
	return Report{
		State:     contract.HealthStateOk,
		CheckedAt: t.now().UTC(),
		Version:   t.version,
		Uptime:    t.now().Sub(t.startedAt),
	}
}

// Readiness reports whether the Agent can do its job.
//
// The local database and the configuration are required: without the database the
// Agent cannot buffer a report durably, and a configuration that failed to load or
// apply means the runtime is not on the revision it believes it is. The Control
// Plane being unreachable is not part of readiness, because delivering later is
// exactly what the bounded offline buffer exists for.
func (t *Tracker) Readiness() Report {
	t.mu.RLock()
	defer t.mu.RUnlock()

	state := contract.HealthStateOk
	for _, component := range []*Component{t.database, t.config} {
		if component == nil {
			state = contract.HealthStateDegraded
			continue
		}
		state = worst(state, component.State)
	}
	if t.outbox != nil {
		state = worst(state, t.outbox.State)
	}

	return Report{
		State:        state,
		CheckedAt:    t.now().UTC(),
		Version:      t.version,
		Uptime:       t.now().Sub(t.startedAt),
		Database:     t.database,
		Config:       t.config,
		Outbox:       t.outbox,
		Loops:        append([]LoopHealth(nil), t.loops...),
		Capabilities: copyCapabilities(t.capabilities),
	}
}

// copyCapabilities returns a defensive copy of the capability snapshot.
func copyCapabilities(capabilities map[string]Component) map[string]Component {
	if len(capabilities) == 0 {
		return nil
	}
	copied := make(map[string]Component, len(capabilities))
	for name, component := range capabilities {
		copied[name] = component
	}
	return copied
}

// worst returns the more severe of two states.
//
// The ordering is fixed by the contract enum: ok < degraded < unavailable. An
// unknown value is treated as unavailable so a future enum value cannot be read as
// healthy by an older Agent.
func worst(a, b contract.HealthState) contract.HealthState {
	return moreSevere(a, b)
}

// moreSevere ranks two health states.
func moreSevere(a, b contract.HealthState) contract.HealthState {
	rank := func(state contract.HealthState) int {
		switch state {
		case contract.HealthStateOk:
			return 0
		case contract.HealthStateDegraded:
			return 1
		case contract.HealthStateUnavailable:
			return 2
		default:
			return 2
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}
