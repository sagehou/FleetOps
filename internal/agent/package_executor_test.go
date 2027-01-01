package agent_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/health"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
)

// Package upgrade execution fixtures (Issue #26).
//
// The adapter is a fake in the same package style as FakePackages, but it records the exact
// targets each batch was given. That is what lets a test assert the plan binding rather than only
// the outcome: "the approved packages and nothing else were operands" is the security property,
// not "the command succeeded".

const (
	packageNodeID  = "33333333-3333-4333-8333-333333333333"
	packageTaskID  = "88888888-8888-4888-8888-888888888888"
	packagePlanFP  = "sha256:package-plan-fingerprint"
	packageTestNow = "2026-12-13T09:00:00.000000000Z"
)

// fakeUpgradeHost is a PackageUpgradeHost whose behaviour each test states explicitly.
type fakeUpgradeHost struct {
	mu sync.Mutex

	snapshot  adapters.PackageSnapshot
	detectErr error

	// host is the post-execution host evidence. It defaults to a known, roomy filesystem.
	host adapters.PackageHostState

	// upgradeErr is returned by the nth call (0-based) when upgradeErrs is nil.
	upgradeErr error
	// upgradeErrs overrides upgradeErr per batch index.
	upgradeErrs []error
	// applyOnFailure makes a failing batch still move the installed versions, which is the
	// partial side effect a timeout can leave behind.
	applyOnFailure bool

	// installed maps "name\x00architecture" to the installed version.
	installed map[string]string
	// installedErr fails the read-back entirely.
	installedErr error
	// versionDrift overrides the installed version reported for one key after the upgrade.
	versionDrift map[string]string

	// onUpgrade runs after each batch is recorded, before its result is returned.
	onUpgrade func(index int)

	upgradeCalls [][]corepackages.UpgradeTarget
	detects      int
	reads        int
}

func newFakeUpgradeHost(updates ...adapters.PackageUpdate) *fakeUpgradeHost {
	host := &fakeUpgradeHost{
		snapshot: adapters.PackageSnapshot{
			Manager:           "apt",
			Distribution:      adapters.PackageDistribution{ID: "ubuntu", Version: "24.04", Like: []string{"debian"}},
			Supported:         true,
			Updates:           updates,
			MetadataCacheOnly: true,
			Disk:              adapters.PackageDisk{Known: true, Path: "/", FreeBytes: 20 << 30, TotalBytes: 40 << 30},
		},
		host: adapters.PackageHostState{
			Disk: adapters.PackageDisk{Known: true, Path: "/", FreeBytes: 18 << 30, TotalBytes: 40 << 30},
		},
		installed: make(map[string]string, len(updates)),
	}
	for _, update := range updates {
		host.installed[update.Name+"\x00"+update.Architecture] = update.CurrentVersion
	}
	return host
}

// DetectUpdates implements agent.PackageUpgradeHost.
func (f *fakeUpgradeHost) DetectUpdates(context.Context, int) (adapters.PackageSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.detects++
	if f.detectErr != nil {
		return adapters.PackageSnapshot{}, f.detectErr
	}
	snapshot := f.snapshot
	snapshot.Updates = append([]adapters.PackageUpdate(nil), f.snapshot.Updates...)
	return snapshot, nil
}

// Upgrade records the batch and applies it unless the test configured a failure.
func (f *fakeUpgradeHost) Upgrade(_ context.Context, _ string, targets []corepackages.UpgradeTarget) error {
	f.mu.Lock()
	index := len(f.upgradeCalls)
	f.upgradeCalls = append(f.upgradeCalls, append([]corepackages.UpgradeTarget(nil), targets...))
	err := f.upgradeErr
	if index < len(f.upgradeErrs) {
		err = f.upgradeErrs[index]
	}
	apply := err == nil || f.applyOnFailure
	hook := f.onUpgrade
	f.mu.Unlock()
	if hook != nil {
		hook(index)
	}

	if !apply {
		return err
	}
	f.mu.Lock()
	for _, target := range targets {
		f.installed[target.Name+"\x00"+target.Architecture] = target.CandidateVersion
	}
	f.mu.Unlock()
	return err
}

// InstalledVersions implements agent.PackageUpgradeHost.
func (f *fakeUpgradeHost) InstalledVersions(_ context.Context, _ string, refs []corepackages.PackageRef) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.installedErr != nil {
		return nil, f.installedErr
	}
	versions := make(map[string]string, len(refs))
	for _, ref := range refs {
		key := ref.Name + "\x00" + ref.Architecture
		version, ok := f.installed[key]
		if !ok {
			continue
		}
		if override, drifted := f.versionDrift[key]; drifted {
			version = override
		}
		versions[key] = version
	}
	return versions, nil
}

// HostState implements agent.PackageUpgradeHost.
func (f *fakeUpgradeHost) HostState(context.Context) adapters.PackageHostState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.host
}

// batches returns the recorded upgrade calls.
func (f *fakeUpgradeHost) batches() [][]corepackages.UpgradeTarget {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]corepackages.UpgradeTarget(nil), f.upgradeCalls...)
}

// packageUpdateFixture is one ordinary update.
func packageUpdateFixture(name, current, candidate string) adapters.PackageUpdate {
	return adapters.PackageUpdate{
		Name: name, Architecture: "amd64", CurrentVersion: current, CandidateVersion: candidate,
		Repository: "Ubuntu:24.04/noble-updates", Security: false, SecuritySource: "none",
		Kind: string(domain.PackageUpdateKindApplication),
	}
}

// kernelUpdateFixture is a reboot-relevant update.
func kernelUpdateFixture(name, current, candidate string) adapters.PackageUpdate {
	return adapters.PackageUpdate{
		Name: name, Architecture: "amd64", CurrentVersion: current, CandidateVersion: candidate,
		Repository: "Ubuntu:24.04/noble-updates", Security: false, SecuritySource: "none",
		Kind: string(domain.PackageUpdateKindKernel),
	}
}

// packageTask builds the approved task the Control Plane would hand the Agent.
//
// The parameters hash is computed with the same pure function the plan service uses, from the
// same observation the fake host returns. A test that wants a mismatch overrides the hash.
func packageTask(t *testing.T, host *fakeUpgradeHost, updates ...adapters.PackageUpdate) generated.Task {
	t.Helper()
	state, err := packageStateForTest(t, host)
	if err != nil {
		t.Fatalf("build package state: %v", err)
	}
	selected, err := corepackages.ResolveTargetsByID(domain.NodeID(packageNodeID), state.Updates,
		packageTargetIDs(updates))
	if err != nil {
		t.Fatalf("resolve targets: %v", err)
	}
	parameters, err := corepackages.StepParameters(state, selected)
	if err != nil {
		t.Fatalf("build step parameters: %v", err)
	}
	hash, err := domain.HashParameters(parameters)
	if err != nil {
		t.Fatalf("hash parameters: %v", err)
	}
	fingerprint := packagePlanFP
	task := generated.Task{
		ID:              generated.TaskID(packageTaskID),
		Type:            corepackages.TaskTypePackageUpgrade,
		Status:          generated.TaskStatusRunning,
		Risk:            generated.RiskLevelHigh,
		PlanFingerprint: &fingerprint,
		Targets: []generated.ResourceScope{
			{ScopeType: generated.ScopeTypeNode, ScopeID: scope(packageNodeID)},
		},
		Steps: []generated.TaskStep{{
			StepID:         corepackages.StepIDPackageBatch,
			Operation:      corepackages.OperationPackageUpgrade,
			ParametersHash: &hash,
			FailurePolicy:  generated.TaskStepFailurePolicyStopDependents,
			Status:         generated.StepStatusPending,
		}},
	}
	for _, update := range updates {
		resourceID := corepackages.PackageResourceID(domain.NodeID(packageNodeID), update.Name, update.Architecture)
		task.Targets = append(task.Targets, generated.ResourceScope{
			ScopeType: generated.ScopeTypeResource, ScopeID: scope(resourceID),
		})
	}
	return task
}

// packageTargetIDs maps fixture updates onto their stable package resource identities.
func packageTargetIDs(updates []adapters.PackageUpdate) []domain.ResourceID {
	ids := make([]domain.ResourceID, 0, len(updates))
	for _, update := range updates {
		ids = append(ids, corepackages.PackageResourceID(domain.NodeID(packageNodeID),
			update.Name, update.Architecture))
	}
	return ids
}

// packageStateForTest converts the fake's snapshot into the shared package model.
//
// The conversion is written out here rather than reused from the executor on purpose: the
// executor recomputes the parameter hash from its own conversion, so if the two disagree the
// approved hash stops matching and every test fails loudly. That makes this helper a check on the
// production conversion instead of a copy of it.
func packageStateForTest(t *testing.T, host *fakeUpgradeHost) (domain.PackageUpdateState, error) {
	t.Helper()
	snapshot, err := host.DetectUpdates(context.Background(), 0)
	if err != nil {
		return domain.PackageUpdateState{}, err
	}
	now, err := time.Parse(time.RFC3339Nano, packageTestNow)
	if err != nil {
		t.Fatalf("parse fixture instant: %v", err)
	}
	updates := make([]domain.PackageUpdate, 0, len(snapshot.Updates))
	for _, update := range snapshot.Updates {
		updates = append(updates, domain.PackageUpdate{
			Name:             update.Name,
			Architecture:     update.Architecture,
			CurrentVersion:   update.CurrentVersion,
			CandidateVersion: update.CandidateVersion,
			Repository:       update.Repository,
			Security:         update.Security,
			SecuritySource:   update.SecuritySource,
			Kind:             domain.PackageUpdateKind(update.Kind),
		})
	}
	normalized, err := domain.NormalizePackageUpdates(updates)
	if err != nil {
		return domain.PackageUpdateState{}, err
	}
	state := domain.PackageUpdateState{
		NodeID:  domain.NodeID(packageNodeID),
		Manager: snapshot.Manager,
		Distribution: domain.PackageDistribution{
			ID: snapshot.Distribution.ID, Version: snapshot.Distribution.Version,
			Like: append([]string(nil), snapshot.Distribution.Like...),
		},
		Supported:            snapshot.Supported,
		State:                domain.PackageAvailabilityAvailable,
		Detail:               "collected",
		CollectedAt:          now.UTC(),
		ReceivedAt:           now.UTC(),
		Updates:              normalized,
		RebootRequired:       snapshot.RebootRequired,
		RebootRequiredSource: snapshot.RebootRequiredSource,
		Disk: domain.PackageDisk{
			Known: snapshot.Disk.Known, Path: snapshot.Disk.Path,
			FreeBytes: snapshot.Disk.FreeBytes, TotalBytes: snapshot.Disk.TotalBytes,
		},
		MetadataCacheOnly: snapshot.MetadataCacheOnly,
		Truncated:         snapshot.Truncated,
	}
	if err := state.Validate(); err != nil {
		return domain.PackageUpdateState{}, err
	}
	return state, nil
}

// newPackageExecutor builds the executor under test with a fixed clock and small bounds.
func newPackageExecutor(t *testing.T, host *fakeUpgradeHost, mutate func(*agent.PackageExecutorOptions)) agent.TaskExecutor {
	t.Helper()
	options := agent.PackageExecutorOptions{
		NodeID:           domain.NodeID(packageNodeID),
		Packages:         host,
		BatchSize:        2,
		StepTimeout:      5 * time.Second,
		HealthTimeout:    2 * time.Second,
		MinDiskFreeBytes: 1 << 30,
		Now:              func() time.Time { return mustParseInstant(t, packageTestNow) },
	}
	if mutate != nil {
		mutate(&options)
	}
	executor, err := agent.NewPackageExecutor(options)
	if err != nil {
		t.Fatalf("build package executor: %v", err)
	}
	return withTestConfirmation(executor)
}

// mustParseInstant parses a fixture instant.
func mustParseInstant(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatalf("parse %q: %v", value, err)
	}
	return parsed
}

// TestPackageUpgradeAppliesTheApprovedTargetsInBatches is the success path: every approved
// package reaches its candidate version, the batches honour the bound, and the result reports the
// applied list rather than assuming the command's exit code.
func TestPackageUpgradeAppliesTheApprovedTargetsInBatches(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{
		packageUpdateFixture("curl", "1.0", "1.1"),
		packageUpdateFixture("libssl3", "3.0.2-1", "3.0.2-2"),
		packageUpdateFixture("openssh-client", "9.0", "9.1"),
	}
	host := newFakeUpgradeHost(updates...)
	executor := newPackageExecutor(t, host, nil)
	result, steps := executor.Execute(context.Background(), packageTask(t, host, updates...), nil)

	if result.Outcome != string(domain.TaskOutcomeSucceeded) {
		t.Fatalf("outcome = %s, want succeeded (%+v)", result.Outcome, result.ExitSummary)
	}
	if len(result.CompletedSteps) != 1 || result.CompletedSteps[0] != corepackages.StepIDPackageBatch {
		t.Fatalf("completed = %v", result.CompletedSteps)
	}
	if len(result.FailedSteps) != 0 {
		t.Fatalf("failed = %v", result.FailedSteps)
	}
	if steps[0].Status != generated.StepStatusSucceeded {
		t.Fatalf("step status = %s, want succeeded", steps[0].Status)
	}
	batches := host.batches()
	if len(batches) != 2 {
		t.Fatalf("batches = %d, want 2 for 3 packages at a bound of 2", len(batches))
	}
	if got := len(batches[0]) + len(batches[1]); got != 3 {
		t.Fatalf("batch operands = %d, want the 3 approved packages", got)
	}
	// The operand set must be exactly the approved targets, never a superset.
	approved := map[string]bool{"curl": true, "libssl3": true, "openssh-client": true}
	for _, batch := range batches {
		for _, target := range batch {
			if !approved[target.Name] {
				t.Errorf("batch upgraded %q, which the plan did not approve", target.Name)
			}
			delete(approved, target.Name)
		}
	}
	if len(approved) != 0 {
		t.Errorf("approved packages never passed to the manager: %v", approved)
	}
	if result.ExitSummary["applied_count"] != 3 || result.ExitSummary["not_applied_count"] != 0 {
		t.Errorf("applied/not applied = %v/%v", result.ExitSummary["applied_count"],
			result.ExitSummary["not_applied_count"])
	}
	if result.ExitSummary["reason_code"] != nil {
		t.Errorf("reason_code = %v, want none on success", result.ExitSummary["reason_code"])
	}
}

// TestPackageUpgradeStopsAtTheFirstFailedBatch is the batch fuse: a failed batch must stop the
// remaining batches, and the result must describe the exact applied/not-applied partition that a
// read-back proves rather than the manager's exit code.
func TestPackageUpgradeStopsAtTheFirstFailedBatch(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{
		packageUpdateFixture("curl", "1.0", "1.1"),
		packageUpdateFixture("libssl3", "3.0.2-1", "3.0.2-2"),
		packageUpdateFixture("openssh-client", "9.0", "9.1"),
		packageUpdateFixture("vim", "8.0", "8.1"),
	}
	host := newFakeUpgradeHost(updates...)
	// The second batch fails and applies nothing.
	host.upgradeErrs = []error{nil, adapters.ErrPackageUpgradeFailed}
	executor := newPackageExecutor(t, host, nil)
	result, steps := executor.Execute(context.Background(), packageTask(t, host, updates...), nil)

	if batches := host.batches(); len(batches) != 2 {
		t.Fatalf("batches = %d, want 2: the fuse must stop the third batch", len(batches))
	}
	if result.Outcome != string(domain.TaskOutcomePartiallySucceeded) {
		t.Fatalf("outcome = %s, want partially_succeeded (%+v)", result.Outcome, result.ExitSummary)
	}
	if result.ExitSummary["applied_count"] != 2 || result.ExitSummary["not_applied_count"] != 2 {
		t.Fatalf("applied/not applied = %v/%v, want 2/2",
			result.ExitSummary["applied_count"], result.ExitSummary["not_applied_count"])
	}
	if result.ExitSummary["reason_code"] != "package_upgrade_failed" {
		t.Errorf("reason_code = %v, want package_upgrade_failed", result.ExitSummary["reason_code"])
	}
	if steps[0].Status != generated.StepStatusFailed {
		t.Errorf("step status = %s, want failed for a partial apply", steps[0].Status)
	}
	// The not-applied rows must name the reason per package, not just a count.
	notApplied, ok := result.ExitSummary["not_applied_packages"].([]map[string]any)
	if !ok || len(notApplied) != 2 {
		t.Fatalf("not_applied_packages = %#v, want 2 named rows", result.ExitSummary["not_applied_packages"])
	}
	for _, row := range notApplied {
		if row["reason_code"] == nil || row["reason_code"] == "" {
			t.Errorf("not-applied row has no reason: %#v", row)
		}
	}
}

// TestPackageUpgradeRefusesALockedPackageManager proves a lock is a definite preflight refusal:
// nothing is mutated and the reason is the stable machine code.
func TestPackageUpgradeRefusesALockedPackageManager(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{packageUpdateFixture("curl", "1.0", "1.1")}
	host := newFakeUpgradeHost(updates...)
	host.detectErr = adapters.ErrPackageManagerLocked
	executor := newPackageExecutor(t, host, nil)
	result, steps := executor.Execute(context.Background(), packageTaskForDetectionFailure(t), nil)

	if len(host.batches()) != 0 {
		t.Fatalf("a locked manager still ran %d upgrade commands", len(host.batches()))
	}
	if result.Outcome != string(domain.TaskOutcomeFailed) {
		t.Fatalf("outcome = %s, want failed", result.Outcome)
	}
	if result.ExitSummary["reason_code"] != "package_manager_locked" {
		t.Errorf("reason_code = %v, want package_manager_locked", result.ExitSummary["reason_code"])
	}
	if steps[0].Status != generated.StepStatusBlocked {
		t.Errorf("step status = %s, want blocked", steps[0].Status)
	}
}

// TestPackageUpgradeRefusesInsufficientDisk proves the disk precondition is checked before the
// first mutation, so a full filesystem is refused rather than half-upgraded.
func TestPackageUpgradeRefusesInsufficientDisk(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{packageUpdateFixture("curl", "1.0", "1.1")}
	host := newFakeUpgradeHost(updates...)
	// The snapshot reports plenty of room, but the executor's own host read is the authority.
	host.host = adapters.PackageHostState{
		Disk: adapters.PackageDisk{Known: true, Path: "/", FreeBytes: 64 << 20, TotalBytes: 40 << 30},
	}
	executor := newPackageExecutor(t, host, func(options *agent.PackageExecutorOptions) {
		options.MinDiskFreeBytes = 1 << 30
	})
	result, steps := executor.Execute(context.Background(), packageTask(t, host, updates...), nil)

	if len(host.batches()) != 0 {
		t.Fatalf("a low-disk host still ran %d upgrade commands", len(host.batches()))
	}
	if result.ExitSummary["reason_code"] != "package_disk_insufficient" {
		t.Errorf("reason_code = %v, want package_disk_insufficient", result.ExitSummary["reason_code"])
	}
	if steps[0].Status != generated.StepStatusBlocked {
		t.Errorf("step status = %s, want blocked", steps[0].Status)
	}
}

// TestPackageUpgradeReportsATimeoutAsUnknown proves an uncertain side effect is never reported as
// a clean failure: a timeout reports `unknown`, and the read-back still names what did apply.
func TestPackageUpgradeReportsATimeoutAsUnknown(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{
		packageUpdateFixture("curl", "1.0", "1.1"),
		packageUpdateFixture("libssl3", "3.0.2-1", "3.0.2-2"),
	}
	host := newFakeUpgradeHost(updates...)
	// The batch timed out after applying its packages: the side effect happened.
	host.upgradeErr = adapters.ErrPackageUpgradeTimeout
	host.applyOnFailure = true
	executor := newPackageExecutor(t, host, nil)
	result, steps := executor.Execute(context.Background(), packageTask(t, host, updates...), nil)

	if result.Outcome != string(domain.TaskOutcomeUnknown) {
		t.Fatalf("outcome = %s, want unknown for a timed-out upgrade (%+v)", result.Outcome, result.ExitSummary)
	}
	if steps[0].Status != generated.StepStatusUnknown {
		t.Errorf("step status = %s, want unknown", steps[0].Status)
	}
	if result.ExitSummary["reason_code"] != "package_upgrade_timeout" {
		t.Errorf("reason_code = %v, want package_upgrade_timeout", result.ExitSummary["reason_code"])
	}
	// The read-back proves the packages did land, so the operator is not told to retry blindly.
	if result.ExitSummary["applied_count"] != 2 {
		t.Errorf("applied_count = %v, want the 2 packages the read-back proves",
			result.ExitSummary["applied_count"])
	}
}

// TestPackageUpgradeRecordsTheRebootRequirement proves a reboot signal reaches the result instead
// of being swallowed by a successful exit code.
func TestPackageUpgradeRecordsTheRebootRequirement(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{kernelUpdateFixture("linux-image-generic", "6.8.0-45", "6.8.0-49")}
	host := newFakeUpgradeHost(updates...)
	host.host = adapters.PackageHostState{
		RebootRequired: true,
		RebootSource:   "reboot_required_file",
		Disk:           adapters.PackageDisk{Known: true, Path: "/", FreeBytes: 18 << 30, TotalBytes: 40 << 30},
	}
	executor := newPackageExecutor(t, host, nil)
	result, _ := executor.Execute(context.Background(), packageTask(t, host, updates...), nil)

	if result.ExitSummary["reboot_required"] != true {
		t.Fatalf("reboot_required = %v, want true", result.ExitSummary["reboot_required"])
	}
	if result.ExitSummary["reboot_source"] != "reboot_required_file" {
		t.Errorf("reboot_source = %v", result.ExitSummary["reboot_source"])
	}
	health, ok := result.ExitSummary["health"].(map[string]any)
	if !ok || health["reboot_required"] != true {
		t.Errorf("health = %#v, want the reboot signal", result.ExitSummary["health"])
	}
}

// TestPackageUpgradeRefusesAChangedParameterBinding proves the approval binding is enforced: when
// a candidate version moved since planning, the recomputed hash differs and nothing executes.
func TestPackageUpgradeRefusesAChangedParameterBinding(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{packageUpdateFixture("curl", "1.0", "1.1")}
	host := newFakeUpgradeHost(updates...)
	executor := newPackageExecutor(t, host, nil)
	task := packageTask(t, host, updates...)
	// The repository published a newer candidate after the approval.
	host.snapshot.Updates[0].CandidateVersion = "1.2"

	result, steps := executor.Execute(context.Background(), task, nil)

	if len(host.batches()) != 0 {
		t.Fatalf("a changed candidate still ran %d upgrade commands", len(host.batches()))
	}
	if result.ExitSummary["reason_code"] != "parameter_binding_mismatch" {
		t.Errorf("reason_code = %v, want parameter_binding_mismatch", result.ExitSummary["reason_code"])
	}
	if steps[0].Status != generated.StepStatusBlocked {
		t.Errorf("step status = %s, want blocked", steps[0].Status)
	}
}

// TestPackageUpgradeRefusesATargetThatIsNoLongerPending proves the plan's package set is resolved
// against a fresh observation: a package that disappeared is a refusal, never a silent skip.
func TestPackageUpgradeRefusesATargetThatIsNoLongerPending(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{packageUpdateFixture("curl", "1.0", "1.1")}
	host := newFakeUpgradeHost(updates...)
	executor := newPackageExecutor(t, host, nil)
	task := packageTask(t, host, updates...)
	// The package was upgraded out-of-band, so it is no longer in the update list.
	host.snapshot.Updates = nil

	result, steps := executor.Execute(context.Background(), task, nil)

	if len(host.batches()) != 0 {
		t.Fatalf("a vanished target still ran %d upgrade commands", len(host.batches()))
	}
	if result.ExitSummary["reason_code"] != "package_not_pending" {
		t.Errorf("reason_code = %v, want package_not_pending", result.ExitSummary["reason_code"])
	}
	if steps[0].Status != generated.StepStatusBlocked {
		t.Errorf("step status = %s, want blocked", steps[0].Status)
	}
}

// TestPackageUpgradeReportsPostUpgradeHealth proves the health check is evidence with an explicit
// unknown, so a degraded component is visible instead of a fabricated ok.
func TestPackageUpgradeReportsPostUpgradeHealth(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{packageUpdateFixture("curl", "1.0", "1.1")}
	host := newFakeUpgradeHost(updates...)
	systemd := &adapters.FakeSystemd{Units: []adapters.UnitState{
		{Name: "nginx.service", Kind: "service", ActiveState: "active", SubState: "running"},
	}}
	executor := newPackageExecutor(t, host, func(options *agent.PackageExecutorOptions) {
		options.Systemd = systemd
		options.SystemdScope = adapters.UnitScope{Patterns: []string{"nginx.*"}, Limit: 16}
		options.Health = func() health.Report { return health.Report{State: contract.HealthStateOk} }
		options.NetworkProbe = func(context.Context) error { return nil }
	})
	task := packageTask(t, host, updates...)
	result, _ := executor.Execute(context.Background(), task, nil)

	report, ok := result.ExitSummary["health"].(map[string]any)
	if !ok {
		t.Fatalf("health = %#v, want a structured report", result.ExitSummary["health"])
	}
	components, ok := report["components"].(map[string]any)
	if !ok {
		t.Fatalf("components = %#v", report["components"])
	}
	for _, name := range []string{"agent", "systemd", "docker", "disk", "network"} {
		if _, present := components[name]; !present {
			t.Errorf("health report has no %q component", name)
		}
	}
	if report["state"] != "ok" {
		t.Errorf("health state = %v, want ok with every component configured", report["state"])
	}
	// Docker was not configured, so it must be an explicit unknown rather than a silent ok.
	docker, _ := components["docker"].(map[string]any)
	if docker["state"] != "unknown" || docker["detail"] != "not_configured" {
		t.Errorf("docker = %#v, want an explicit not_configured unknown", docker)
	}
}

// TestPackageUpgradeReportsADegradedUnitAsDegradedHealth proves a critical unit that stopped
// after the upgrade is reported as degraded, not hidden behind a successful package batch.
func TestPackageUpgradeReportsADegradedUnitAsDegradedHealth(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{packageUpdateFixture("nginx", "1.24", "1.25")}
	host := newFakeUpgradeHost(updates...)
	systemd := &adapters.FakeSystemd{Units: []adapters.UnitState{
		{Name: "nginx.service", Kind: "service", ActiveState: "active", SubState: "running"},
	}}
	executor := newPackageExecutor(t, host, func(options *agent.PackageExecutorOptions) {
		options.Systemd = systemd
		options.SystemdScope = adapters.UnitScope{Patterns: []string{"nginx.*"}, Limit: 16}
	})
	// The upgrade stopped the unit and did not bring it back.
	systemd.Units = []adapters.UnitState{
		{Name: "nginx.service", Kind: "service", ActiveState: "failed", SubState: "failed"},
	}
	result, _ := executor.Execute(context.Background(), packageTask(t, host, updates...), nil)

	report, _ := result.ExitSummary["health"].(map[string]any)
	if report["state"] != "degraded" {
		t.Fatalf("health state = %v, want degraded", report["state"])
	}
	components, _ := report["components"].(map[string]any)
	systemdReport, _ := components["systemd"].(map[string]any)
	if systemdReport["state"] != "degraded" {
		t.Errorf("systemd = %#v, want degraded", systemdReport)
	}
	// A degraded health report does not undo an applied batch: the package result stays true.
	if result.ExitSummary["applied_count"] != 1 {
		t.Errorf("applied_count = %v, want the applied package recorded", result.ExitSummary["applied_count"])
	}
}

// TestPackageUpgradeRefusesAnUnreadableVersionReadBack proves "could not verify" is never reported
// as success: an unreadable read-back makes the outcome unknown.
func TestPackageUpgradeRefusesAnUnreadableVersionReadBack(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{packageUpdateFixture("curl", "1.0", "1.1")}
	host := newFakeUpgradeHost(updates...)
	executor := newPackageExecutor(t, host, nil)
	task := packageTask(t, host, updates...)
	// The upgrade succeeds, but the read-back cannot run.
	host.installedErr = adapters.ErrPackageMetadataUnavailable

	result, steps := executor.Execute(context.Background(), task, nil)

	if result.Outcome != string(domain.TaskOutcomeUnknown) {
		t.Fatalf("outcome = %s, want unknown when the read-back is unreadable", result.Outcome)
	}
	if steps[0].Status != generated.StepStatusUnknown {
		t.Errorf("step status = %s, want unknown", steps[0].Status)
	}
	if result.ExitSummary["reason_code"] != "verification_unreadable" {
		t.Errorf("reason_code = %v, want verification_unreadable", result.ExitSummary["reason_code"])
	}
}

// TestPackageUpgradeRefusesATaskForAnotherNode proves the executor only runs work addressed to its
// own node, so a mis-routed task cannot mutate the wrong host.
func TestPackageUpgradeRefusesATaskForAnotherNode(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{packageUpdateFixture("curl", "1.0", "1.1")}
	host := newFakeUpgradeHost(updates...)
	executor := newPackageExecutor(t, host, nil)
	task := packageTask(t, host, updates...)
	task.Targets[0].ScopeID = scope("44444444-4444-4444-8444-444444444444")

	result, steps := executor.Execute(context.Background(), task, nil)

	if len(host.batches()) != 0 {
		t.Fatalf("a task for another node still ran %d upgrade commands", len(host.batches()))
	}
	if result.ExitSummary["reason_code"] != "node_mismatch" {
		t.Errorf("reason_code = %v, want node_mismatch", result.ExitSummary["reason_code"])
	}
	if steps[0].Status != generated.StepStatusBlocked {
		t.Errorf("step status = %s, want blocked", steps[0].Status)
	}
}

// TestPackageUpgradeStopsAtACancellationCheckpoint proves a cancelled task stops between batches
// and reports the applied prefix instead of continuing to mutate the host.
func TestPackageUpgradeStopsAtACancellationCheckpoint(t *testing.T) {
	t.Parallel()

	updates := []adapters.PackageUpdate{
		packageUpdateFixture("curl", "1.0", "1.1"),
		packageUpdateFixture("libssl3", "3.0.2-1", "3.0.2-2"),
		packageUpdateFixture("vim", "8.0", "8.1"),
	}
	host := newFakeUpgradeHost(updates...)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The cancellation lands after the first batch applied and before the next one starts.
	host.onUpgrade = func(index int) {
		if index == 0 {
			cancel()
		}
	}
	executor := newPackageExecutor(t, host, nil)
	task := packageTask(t, host, updates...)

	result, _ := executor.Execute(ctx, task, nil)

	if result.Outcome != string(domain.TaskOutcomeCancelled) &&
		result.Outcome != string(domain.TaskOutcomePartiallySucceeded) {
		t.Fatalf("outcome = %s, want cancelled or partially_succeeded after a checkpoint stop (%+v)",
			result.Outcome, result.ExitSummary)
	}
	if batches := host.batches(); len(batches) >= 3 {
		t.Fatalf("batches = %d: cancellation did not stop the remaining batches", len(batches))
	}
}

// packageTaskForDetectionFailure builds a task whose preflight detection fails.
//
// The parameter hash cannot be computed from a failed observation, so the fixture carries an
// arbitrary approved hash: the executor refuses at detection before it compares the binding.
func packageTaskForDetectionFailure(t *testing.T) generated.Task {
	t.Helper()
	hash, err := domain.HashParameters(map[string]any{"batch_digest": "sha256:unknown"})
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	fingerprint := packagePlanFP
	return generated.Task{
		ID:              generated.TaskID(packageTaskID),
		Type:            corepackages.TaskTypePackageUpgrade,
		Status:          generated.TaskStatusRunning,
		Risk:            generated.RiskLevelHigh,
		PlanFingerprint: &fingerprint,
		Targets: []generated.ResourceScope{
			{ScopeType: generated.ScopeTypeNode, ScopeID: scope(packageNodeID)},
			{ScopeType: generated.ScopeTypeResource, ScopeID: scope(corepackages.PackageResourceID(
				domain.NodeID(packageNodeID), "curl", "amd64"))},
		},
		Steps: []generated.TaskStep{{
			StepID:         corepackages.StepIDPackageBatch,
			Operation:      corepackages.OperationPackageUpgrade,
			ParametersHash: &hash,
			FailurePolicy:  generated.TaskStepFailurePolicyStopDependents,
			Status:         generated.StepStatusPending,
		}},
	}
}

// TestPackageUpgradeRequiresAnUpgradeCapableAdapter proves a read-only package adapter cannot be
// used for execution: the wiring refuses to build an executor from it.
func TestPackageUpgradeRequiresAnUpgradeCapableAdapter(t *testing.T) {
	t.Parallel()

	_, err := agent.NewPackageExecutor(agent.PackageExecutorOptions{NodeID: domain.NodeID(packageNodeID)})
	if err == nil {
		t.Fatal("an executor without a package host was built")
	}
	if !strings.Contains(err.Error(), "package upgrade adapter") {
		t.Fatalf("refusal = %q, want it to name the missing adapter", err)
	}
}

func TestPackageUpgradeRechecksStopAfterBatchProgress(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		batches int
		outcome domain.TaskOutcome
	}{
		{"before first batch", 0, domain.TaskOutcomeCancelled},
		{"after one batch", 1, domain.TaskOutcomePartiallySucceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			updates := []adapters.PackageUpdate{
				packageUpdateFixture("curl", "1.0", "1.1"),
				packageUpdateFixture("vim", "8.0", "8.1"),
			}
			host := newFakeUpgradeHost(updates...)
			executor := newPackageExecutor(t, host, func(options *agent.PackageExecutorOptions) {
				options.BatchSize = 1
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reports := 0
			result, _ := executor.Execute(ctx, packageTask(t, host, updates...), func(float64, string, []generated.TaskStep) {
				reports++
				// The initial step report precedes the individual batch reports.
				if reports == tc.batches+2 {
					cancel()
				}
			})
			if reports != tc.batches+2 || len(host.batches()) != tc.batches || result.Outcome != string(tc.outcome) {
				t.Fatalf("reports=%d batches=%d outcome=%s", reports, len(host.batches()), result.Outcome)
			}
		})
	}
}
