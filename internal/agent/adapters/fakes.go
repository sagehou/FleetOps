package adapters

import (
	"context"
	"os"
	"sync"
	"time"
)

// This file provides the fakes Issue #5 requires.
//
// A fake is not a mock with expectations: it is a small host simulator whose
// behaviour a test sets directly. That keeps collector tests readable and, more
// importantly, keeps every collector test runnable on a GitHub-hosted runner with
// no Docker daemon, no systemd and no package manager.

// FakeOS is a settable OSHost.
type FakeOS struct {
	InfoValue OSInfo
	Err       error
	// Calls counts Info invocations, so a test can prove a loop ran.
	Calls int
	mu    sync.Mutex
}

// Info implements OSHost.
func (f *FakeOS) Info(_ context.Context) (OSInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls++
	if f.Err != nil {
		return OSInfo{}, f.Err
	}
	return f.InfoValue, nil
}

// FakeDocker is a settable DockerRuntime.
type FakeDocker struct {
	VersionValue    string
	VersionErr      error
	Containers      []ContainerState
	ListErr         error
	CapabilityValue DockerCapability
	// LifecycleErr is returned by a lifecycle call after its state change is recorded, so a
	// test can present a host that accepted the request but reported a failure.
	LifecycleErr error
	// LifecycleCalls records the fixed verb and container id in call order.
	LifecycleCalls []string
	mu             sync.Mutex
	ListCalls      int
}

// Capability implements DockerRuntime.
func (f *FakeDocker) Capability(_ context.Context) DockerCapability {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.CapabilityValue.State == "" {
		// A fake that was not configured still reports a usable Engine, so existing tests
		// that only care about containers do not have to set a state.
		return DockerCapability{State: CapabilityStateAvailable, APIVersion: f.VersionValue}
	}
	return f.CapabilityValue
}

// Version implements DockerRuntime.
func (f *FakeDocker) Version(_ context.Context) (string, error) {
	if f.VersionErr != nil {
		return "", f.VersionErr
	}
	return f.VersionValue, nil
}

// ListContainers implements DockerRuntime.
func (f *FakeDocker) ListContainers(_ context.Context) ([]ContainerState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ListCalls++
	if f.ListErr != nil {
		return nil, f.ListErr
	}
	return append([]ContainerState(nil), f.Containers...), nil
}

// StartContainer implements ContainerLifecycle.
func (f *FakeDocker) StartContainer(_ context.Context, ref ContainerRef) error {
	return f.lifecycle("start", ref.ID, "running")
}

// StopContainer implements ContainerLifecycle.
func (f *FakeDocker) StopContainer(_ context.Context, ref ContainerRef) error {
	return f.lifecycle("stop", ref.ID, "exited")
}

// RestartContainer implements ContainerLifecycle.
func (f *FakeDocker) RestartContainer(_ context.Context, ref ContainerRef) error {
	return f.lifecycle("restart", ref.ID, "running")
}

// lifecycle records one call and applies its simulated state change.
func (f *FakeDocker) lifecycle(verb, id, state string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.LifecycleCalls = append(f.LifecycleCalls, verb+":"+id)
	for index := range f.Containers {
		if f.Containers[index].ID == id {
			f.Containers[index].Status = state
		}
	}
	return f.LifecycleErr
}

// FakeSystemd is a settable SystemdUnits.
type FakeSystemd struct {
	Units []UnitState
	Err   error
	// LifecycleErr is returned by a lifecycle call after its state change is recorded.
	LifecycleErr error
	// LifecycleCalls records the fixed verb and unit name in call order.
	LifecycleCalls []string
	// DropinErr is returned by a drop-in apply/read after its state change is recorded.
	DropinErr error
	// Dropins is the simulated on-host drop-in content keyed by "<unit>/<name>".
	Dropins map[string]DropinState
	// DropinCalls records the fixed verb, unit and name in call order.
	DropinCalls []string
	mu          sync.Mutex
	Scopes      []UnitScope
	Queries     int
}

// ListUnits implements SystemdUnits.
func (f *FakeSystemd) ListUnits(_ context.Context, scope UnitScope) ([]UnitState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Queries++
	f.Scopes = append(f.Scopes, scope)
	if f.Err != nil {
		return nil, f.Err
	}
	units := append([]UnitState(nil), f.Units...)
	if scope.Limit > 0 && len(units) > scope.Limit {
		units = units[:scope.Limit]
	}
	return units, nil
}

// StartUnit implements UnitLifecycle.
func (f *FakeSystemd) StartUnit(_ context.Context, ref UnitRef) error {
	return f.lifecycle("start", ref.Name, "active")
}

// StopUnit implements UnitLifecycle.
func (f *FakeSystemd) StopUnit(_ context.Context, ref UnitRef) error {
	return f.lifecycle("stop", ref.Name, "inactive")
}

// RestartUnit implements UnitLifecycle.
func (f *FakeSystemd) RestartUnit(_ context.Context, ref UnitRef) error {
	return f.lifecycle("restart", ref.Name, "active")
}

// EnableUnit implements UnitLifecycle.
func (f *FakeSystemd) EnableUnit(_ context.Context, ref UnitRef) error {
	return f.lifecycle("enable", ref.Name, "")
}

// DisableUnit implements UnitLifecycle.
func (f *FakeSystemd) DisableUnit(_ context.Context, ref UnitRef) error {
	return f.lifecycle("disable", ref.Name, "")
}

// MaskUnit implements UnitLifecycle.
func (f *FakeSystemd) MaskUnit(_ context.Context, ref UnitRef) error {
	return f.lifecycle("mask", ref.Name, "")
}

// UnmaskUnit implements UnitLifecycle.
func (f *FakeSystemd) UnmaskUnit(_ context.Context, ref UnitRef) error {
	return f.lifecycle("unmask", ref.Name, "")
}

// DaemonReload implements UnitLifecycle.
func (f *FakeSystemd) DaemonReload(_ context.Context, ref UnitRef) error {
	return f.lifecycle("daemon-reload", ref.Name, "")
}

// ApplyDropin implements UnitDropin.
func (f *FakeSystemd) ApplyDropin(_ context.Context, ref UnitRef, spec DropinSpec) (DropinResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.DropinCalls = append(f.DropinCalls, "apply:"+ref.Name+":"+spec.Name)
	if f.DropinErr != nil {
		return DropinResult{}, f.DropinErr
	}
	key := ref.Name + "/" + spec.Name
	before := "absent"
	if existing, ok := f.Dropins[key]; ok {
		before = existing.ContentSHA256
	}
	if f.Dropins == nil {
		f.Dropins = make(map[string]DropinState)
	}
	f.Dropins[key] = DropinState{
		Name:          spec.Name,
		Path:          ref.Name + ".d/" + spec.Name,
		Content:       append([]byte(nil), spec.Content...),
		ContentSHA256: spec.Revision,
	}
	return DropinResult{
		Name:           spec.Name,
		Path:           ref.Name + ".d/" + spec.Name,
		BeforeSHA256:   before,
		AfterSHA256:    spec.Revision,
		Backup:         before != "absent",
		DaemonReloaded: true,
	}, nil
}

// ReadDropin implements UnitDropin.
func (f *FakeSystemd) ReadDropin(_ context.Context, ref UnitRef, name string) (DropinState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.DropinCalls = append(f.DropinCalls, "read:"+ref.Name+":"+name)
	if f.DropinErr != nil {
		return DropinState{}, f.DropinErr
	}
	state, ok := f.Dropins[ref.Name+"/"+name]
	if !ok {
		return DropinState{}, os.ErrNotExist
	}
	return state, nil
}

// lifecycle records one call and applies its simulated state change.
func (f *FakeSystemd) lifecycle(verb, name, state string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.LifecycleCalls = append(f.LifecycleCalls, verb+":"+name)
	for index := range f.Units {
		if f.Units[index].Name == name {
			if state != "" {
				f.Units[index].ActiveState = state
				if state == "active" {
					f.Units[index].SubState = "running"
				} else {
					f.Units[index].SubState = "dead"
				}
			}
			switch verb {
			case "enable":
				f.Units[index].UnitFileState = "enabled"
			case "disable":
				f.Units[index].UnitFileState = "disabled"
			case "mask":
				f.Units[index].UnitFileState = "masked"
			case "unmask":
				f.Units[index].UnitFileState = "disabled"
			}
		}
	}
	return f.LifecycleErr
}

// FakePackages is a settable PackageManager.
type FakePackages struct {
	Installed []Package
	Err       error
	// SnapshotValue is returned by DetectUpdates when DetectErr is nil.
	SnapshotValue PackageSnapshot
	// DetectErr is returned by DetectUpdates.
	DetectErr error
	mu        sync.Mutex
	Lists     int
	Detects   int
	Limits    []int
}

// ListInstalled implements PackageManager.
func (f *FakePackages) ListInstalled(_ context.Context, limit int) ([]Package, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Lists++
	if f.Err != nil {
		return nil, f.Err
	}
	packages := append([]Package(nil), f.Installed...)
	if limit > 0 && len(packages) > limit {
		packages = packages[:limit]
	}
	return packages, nil
}

// DetectUpdates implements PackageManager.
func (f *FakePackages) DetectUpdates(_ context.Context, limit int) (PackageSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Detects++
	f.Limits = append(f.Limits, limit)
	if f.DetectErr != nil {
		return f.SnapshotValue, f.DetectErr
	}
	snapshot := f.SnapshotValue
	snapshot.Updates = append([]PackageUpdate(nil), snapshot.Updates...)
	if limit > 0 && len(snapshot.Updates) > limit {
		snapshot.Updates = snapshot.Updates[:limit]
		snapshot.Truncated = true
	}
	return snapshot, nil
}

// FakeFilesystem is a settable Filesystem with an explicit root allowlist.
type FakeFilesystem struct {
	// Files maps an absolute path to its stat result.
	Files map[string]FileStat
	// RootList is the registered root allowlist.
	RootList []string
	// Err is returned for every Stat call.
	Err     error
	mu      sync.Mutex
	Stats   int
	Rejects []string
}

// Stat implements Filesystem.
//
// root is intentionally accepted and ignored: the fake keys its map by absolute path,
// so the real adapter's root-escape rules are exercised by that adapter's own tests
// rather than by a stand-in.
func (f *FakeFilesystem) Stat(_ context.Context, _ string, path string) (FileStat, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Stats++
	if f.Err != nil {
		return FileStat{}, f.Err
	}
	stat, ok := f.Files[path]
	if !ok {
		f.Rejects = append(f.Rejects, path)
		return FileStat{}, ErrDenied
	}
	return stat, nil
}

// Roots implements Filesystem.
func (f *FakeFilesystem) Roots(_ context.Context) ([]string, error) {
	return append([]string(nil), f.RootList...), nil
}

// FakeClock is a deterministic Clock.
//
// Advance moves the clock forward and releases every waiter whose deadline has
// passed, so a scheduler test observes real ordering without sleeping. It is safe
// for concurrent use.
type FakeClock struct {
	mu      sync.Mutex
	now     time.Time
	waiters []fakeWaiter
}

// fakeWaiter is one pending After call.
type fakeWaiter struct {
	deadline time.Time
	ch       chan time.Time
}

// NewFakeClock starts a fake clock at the given instant.
func NewFakeClock(start time.Time) *FakeClock {
	return &FakeClock{now: start.UTC()}
}

// Now implements Clock.
func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// After implements Clock.
//
// The channel is buffered so Advance never blocks on a waiter that has already
// stopped reading, which would deadlock a test that only checks the clock.
func (c *FakeClock) After(ctx context.Context, d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)

	c.mu.Lock()
	deadline := c.now.Add(d)
	if d <= 0 {
		immediate := c.now
		c.mu.Unlock()
		ch <- immediate
		return ch
	}
	c.waiters = append(c.waiters, fakeWaiter{deadline: deadline, ch: ch})
	c.mu.Unlock()

	// A cancelled context must release the waiter, otherwise a stopped loop would
	// keep its timer registered and the test would see a leak.
	go func() {
		<-ctx.Done()
		c.mu.Lock()
		defer c.mu.Unlock()
		for index, waiter := range c.waiters {
			if waiter.ch == ch {
				c.waiters = append(c.waiters[:index], c.waiters[index+1:]...)
				return
			}
		}
	}()

	return ch
}

// Advance moves the clock forward and fires every waiter whose deadline passed.
func (c *FakeClock) Advance(d time.Duration) {
	target := c.Now().Add(d)

	c.mu.Lock()
	c.now = target
	pending := c.waiters
	c.waiters = nil
	c.mu.Unlock()

	var remaining []fakeWaiter
	for _, waiter := range pending {
		if !waiter.deadline.After(target) {
			select {
			case waiter.ch <- waiter.deadline:
			default:
			}
			continue
		}
		remaining = append(remaining, waiter)
	}

	c.mu.Lock()
	c.waiters = append(c.waiters, remaining...)
	c.mu.Unlock()
}

// Set moves the clock to an explicit instant.
func (c *FakeClock) Set(instant time.Time) {
	c.Advance(instant.UTC().Sub(c.Now()))
}

// FakeMetrics is a settable MetricsSource.
//
// It is a simulator, not a mock: a collector test sets one value and asserts how the Agent
// mapped it, so the test never reads the runner's real CPU or disk.
type FakeMetrics struct {
	SampleValue HostMetrics
	Err         error

	mu    sync.Mutex
	calls int
}

// Sample implements MetricsSource.
func (f *FakeMetrics) Sample(_ context.Context) (HostMetrics, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.Err != nil {
		return HostMetrics{}, f.Err
	}
	return f.SampleValue, nil
}

// SetSample replaces the next sample value and clears any previous error.
func (f *FakeMetrics) SetSample(value HostMetrics) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.SampleValue = value
	f.Err = nil
}

// SetError makes every subsequent sample fail.
func (f *FakeMetrics) SetError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Err = err
}

// Calls reports how many times Sample ran.
func (f *FakeMetrics) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}
