package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/health"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
)

// Package upgrade execution (Issue #26).
//
// This executor is the Agent half of an approved `package.upgrade` plan. Three properties are
// structural rather than conventions:
//
//   - The package set is the plan's package *targets*. The Agent derives the same stable package
//     identity from its own fresh observation and resolves each target; an unobserved target is a
//     refusal, never a best-effort miss. Packages outside the target list are never operands.
//   - The step parameter hash is recomputed from that fresh observation with the same pure
//     function the Control Plane used. A changed candidate version, repository, security
//     classification, package kind or reboot signal makes the hash differ and nothing executes.
//   - Execution is batched and verified after every batch. The first failed batch stops the
//     remaining batches; there is no rollback and no repair command.
//
// Health checks run after the execution attempt. They are evidence in the result, not a second
// fuse: a package batch that applied is not undone because the Agent's readiness degraded, and a
// degraded component is reported with a stable state instead of a fabricated success.

// PackageUpgradeHost is the typed mutation surface a package executor needs.
//
// It is deliberately separate from adapters.PackageManager, which stays read-only for collectors.
// A process that did not enable upgrades has no implementation of this interface.
type PackageUpgradeHost interface {
	DetectUpdates(ctx context.Context, limit int) (adapters.PackageSnapshot, error)
	Upgrade(ctx context.Context, manager string, targets []corepackages.UpgradeTarget) error
	InstalledVersions(ctx context.Context, manager string, refs []corepackages.PackageRef) (map[string]string, error)
	HostState(ctx context.Context) adapters.PackageHostState
}

// PackageExecutorOptions configure the package-upgrade executor.
type PackageExecutorOptions struct {
	// NodeID is the enrolled Agent's node. Required: package identities include the node.
	NodeID domain.NodeID
	// Packages observes and mutates packages. Required.
	Packages PackageUpgradeHost
	// Systemd observes the registered unit scope for the post-upgrade health check. Optional.
	Systemd adapters.SystemdUnits
	// SystemdScope is the registered scope used for that observation.
	SystemdScope adapters.UnitScope
	// Docker observes the Engine's availability for the health check. Optional.
	Docker adapters.DockerRuntime
	// Health reports the Agent's own readiness. Nil reports the executor process as running.
	Health func() health.Report
	// NetworkProbe checks the path to the Control Plane. Nil records the network as unknown.
	NetworkProbe func(context.Context) error
	// BatchSize bounds one package-manager invocation. Zero uses the documented default.
	BatchSize int
	// StepTimeout bounds one upgrade command. Zero uses the documented default.
	StepTimeout time.Duration
	// HealthTimeout bounds one post-upgrade probe. Zero uses the documented default.
	HealthTimeout time.Duration
	// MinDiskFreeBytes is refused before the first mutation when the inspected filesystem has
	// less free space. Zero uses the documented default.
	MinDiskFreeBytes uint64
	// Now supplies report instants. A nil function uses the system clock.
	Now func() time.Time
	// Logger receives structured lines without package output or repository credentials.
	Logger *slog.Logger
}

// Package upgrade execution bounds.
const (
	defaultPackageBatchSize       = 10
	maxPackageBatchSize           = 50
	defaultPackageStepTimeout     = 10 * time.Minute
	defaultPackageHealthTimeout   = 30 * time.Second
	defaultPackageMinDiskFreeByte = uint64(512 << 20)
	packageDetectionLimit         = domain.MaxPackageUpdates
	maxHealthUnitNames            = 20
)

// packageNotApplied is one approved target that did not reach its candidate version.
type packageNotApplied struct {
	Target           corepackages.UpgradeTarget
	ReasonCode       string
	InstalledVersion string
}

// packageVerification is the read-back of one or more approved targets.
type packageVerification struct {
	Applied      []corepackages.UpgradeTarget
	NotApplied   []packageNotApplied
	Unreadable   bool
	ReasonDetail string
}

// packageHealthBaseline is the state captured before the first mutation.
type packageHealthBaseline struct {
	systemdConfigured bool
	activeUnits       map[string]struct{}
	systemdDetail     string
	dockerConfigured  bool
	dockerState       adapters.CapabilityState
}

// packageExecutor implements TaskExecutor for `package.upgrade`.
type packageExecutor struct {
	options PackageExecutorOptions
}

var _ TaskExecutor = (*packageExecutor)(nil)

// NewPackageExecutor validates the adapter set and bounds.
func NewPackageExecutor(options PackageExecutorOptions) (TaskExecutor, error) {
	if strings.TrimSpace(options.NodeID) == "" {
		return nil, errors.New("package executor: node id is required")
	}
	if options.Packages == nil {
		return nil, errors.New("package executor: the package upgrade adapter is required")
	}
	if options.BatchSize == 0 {
		options.BatchSize = defaultPackageBatchSize
	}
	if options.BatchSize < 1 || options.BatchSize > maxPackageBatchSize {
		return nil, fmt.Errorf("package executor: batch size must be between 1 and %d", maxPackageBatchSize)
	}
	if options.StepTimeout == 0 {
		options.StepTimeout = defaultPackageStepTimeout
	}
	if options.StepTimeout < time.Second || options.StepTimeout > 30*time.Minute {
		return nil, errors.New("package executor: step timeout must be between 1s and 30m")
	}
	if options.HealthTimeout == 0 {
		options.HealthTimeout = defaultPackageHealthTimeout
	}
	if options.HealthTimeout < time.Second || options.HealthTimeout > 5*time.Minute {
		return nil, errors.New("package executor: health timeout must be between 1s and 5m")
	}
	if options.MinDiskFreeBytes == 0 {
		options.MinDiskFreeBytes = defaultPackageMinDiskFreeByte
	}
	if options.Now == nil {
		options.Now = func() time.Time { return time.Now().UTC() }
	}
	if options.Logger == nil {
		options.Logger = slog.New(slog.DiscardHandler)
	}
	if options.Systemd != nil && len(options.SystemdScope.Patterns) == 0 {
		return nil, errors.New("package executor: systemd observation requires a registered unit scope")
	}
	return &packageExecutor{options: options}, nil
}

// Execute runs the approved batch, stops at the first failure and reports what happened.
func (e *packageExecutor) Execute(ctx context.Context, task generated.Task, progress ProgressReporter) (generated.TaskResult, []generated.TaskStep) {
	steps := initialSteps(task)
	if task.Type != corepackages.TaskTypePackageUpgrade {
		return e.blockedResult(steps, "unsupported_task_type",
			"the task type is not a package upgrade", "")
	}
	nodeID, targetIDs, err := packageTaskTargets(task)
	if err != nil {
		e.options.Logger.Warn("package task target mapping invalid", "task_id", task.ID, "error", err.Error())
		return e.blockedResult(steps, "target_mapping_invalid",
			"the task does not map a package target list onto a node", "")
	}
	if nodeID != e.options.NodeID {
		return e.blockedResult(steps, "node_mismatch", "the task targets a different node", "")
	}
	if task.PlanFingerprint == nil || strings.TrimSpace(*task.PlanFingerprint) == "" {
		return e.blockedResult(steps, "plan_fingerprint_missing",
			"the task has no approved plan fingerprint", "")
	}
	fingerprint := strings.TrimSpace(*task.PlanFingerprint)
	if len(steps) != 1 {
		return e.blockedResult(steps, "step_mapping_invalid",
			"a package upgrade task must carry exactly one package-batch step", fingerprint)
	}
	step := &steps[0]
	if step.StepID != corepackages.StepIDPackageBatch || step.Operation != corepackages.OperationPackageUpgrade {
		return e.blockedResult(steps, "operation_mismatch",
			"the step is not the approved package-batch operation", fingerprint)
	}
	if len(step.DependsOn) != 0 {
		return e.blockedResult(steps, "step_graph_invalid",
			"the package-batch step must not depend on another step", fingerprint)
	}
	if step.FailurePolicy != generated.TaskStepFailurePolicyStopDependents &&
		step.FailurePolicy != generated.TaskStepFailurePolicyStopTask {
		return e.blockedResult(steps, "step_graph_invalid",
			"the package-batch step must stop the task on failure", fingerprint)
	}
	if step.ParametersHash == nil || strings.TrimSpace(*step.ParametersHash) == "" {
		return e.blockedResult(steps, "parameter_binding_mismatch",
			"the step has no approved parameter hash", fingerprint)
	}

	// Preflight is read-only. The detection answers the host conditions, the target mapping
	// answers "what exactly was approved", and the recomputed parameter hash answers "does the
	// approval still describe this host".
	snapshot, detectErr := e.options.Packages.DetectUpdates(ctx, packageDetectionLimit)
	if detectErr != nil {
		if ctx.Err() != nil {
			return e.cancelledResult(steps, fingerprint, "cancelled_before_start", nil)
		}
		reason := packagePreflightReason(detectErr)
		e.options.Logger.Warn("package upgrade preflight detection failed",
			"task_id", task.ID, "reason", reason)
		return e.blockedResult(steps, reason, "the package manager could not be observed", fingerprint)
	}
	state, stateErr := packageStateFromSnapshot(e.options.NodeID, snapshot, e.options.Now())
	if stateErr != nil {
		return e.blockedResult(steps, "package_detection_failed",
			"the package manager returned an unusable snapshot", fingerprint)
	}
	if state.State != domain.PackageAvailabilityAvailable || !state.Supported ||
		(state.Manager != "apt" && state.Manager != "dnf") {
		reason := "package_state_unavailable"
		if state.State == domain.PackageAvailabilityAvailable && !state.Supported {
			reason = "package_distribution_unsupported"
		}
		return e.blockedResult(steps, reason, state.Detail, fingerprint)
	}
	selected, resolveErr := corepackages.ResolveTargetsByID(nodeID, state.Updates, targetIDs)
	if resolveErr != nil {
		e.options.Logger.Warn("package upgrade target is not pending", "task_id", task.ID, "error", resolveErr.Error())
		return e.blockedResult(steps, "package_not_pending",
			"one or more approved packages are not in the current update list", fingerprint)
	}
	parameters, paramErr := corepackages.StepParameters(state, selected)
	if paramErr != nil {
		return e.blockedResult(steps, "parameter_binding_mismatch",
			"the current observation cannot recompute the approved parameters", fingerprint)
	}
	recomputed, hashErr := domain.HashParameters(parameters)
	if hashErr != nil || recomputed != strings.TrimSpace(*step.ParametersHash) {
		e.options.Logger.Warn("package upgrade parameter binding changed",
			"task_id", task.ID, "approved_hash", *step.ParametersHash, "recomputed_hash", recomputed)
		return e.blockedResult(steps, "parameter_binding_mismatch",
			"the approved package versions or host state changed since planning", fingerprint)
	}
	hostState := e.options.Packages.HostState(ctx)
	if !hostState.Disk.Known {
		return e.blockedResult(steps, "package_disk_unknown",
			"the upgrade filesystem capacity could not be observed", fingerprint)
	}
	if hostState.Disk.FreeBytes < e.options.MinDiskFreeBytes {
		e.options.Logger.Warn("package upgrade refused for insufficient disk",
			"task_id", task.ID, "free_bytes", hostState.Disk.FreeBytes, "required", e.options.MinDiskFreeBytes)
		return e.blockedResult(steps, "package_disk_insufficient",
			"the upgrade filesystem does not have the minimum free space", fingerprint)
	}

	baseline := e.captureHealthBaseline(ctx)
	started := e.options.Now().UTC()
	step.StartedAt = &started
	step.Status = generated.StepStatusRunning
	reportProgress(progress, 0, 1, *step, steps)

	batches := packageBatches(selected, e.options.BatchSize)
	result := generated.TaskResult{
		Outcome:        string(domain.TaskOutcomeSucceeded),
		CompletedSteps: []string{},
		FailedSteps:    []string{},
		ExitSummary: map[string]any{
			"operation":        corepackages.OperationPackageUpgrade,
			"node_id":          nodeID,
			"manager":          state.Manager,
			"plan_fingerprint": fingerprint,
		},
	}
	verification := packageVerification{}
	reasonCode := ""
	uncertain := false
	completedBatches := 0
	attempted := false
	stoppedAtCheckpoint := false

	for index, batch := range batches {
		if ctx.Err() != nil {
			stoppedAtCheckpoint = true
			break
		}
		reportProgress(progress, index, len(batches), *step, steps)
		// The progress response itself can withdraw authorization or request a stop.
		if ctx.Err() != nil {
			stoppedAtCheckpoint = true
			break
		}
		batchResources := make([]string, 0, len(batch))
		for _, update := range batch {
			batchResources = append(batchResources, corepackages.PackageResourceID(nodeID, update.Name, update.Architecture))
		}
		permit, confirmErr := RequestWriteConfirmation(ctx, WriteConfirmationRequest{
			StepID:            step.StepID,
			SubOperation:      int64(index),
			Operation:         corepackages.OperationPackageUpgrade,
			ParametersHash:    strings.TrimSpace(*step.ParametersHash),
			PlanBindingDigest: stringValue(task.PlanBindingDigest),
			ResourceIDs:       batchResources,
		})
		if confirmErr != nil {
			if ctx.Err() != nil {
				stoppedAtCheckpoint = true
				break
			}
			reasonCode = operationFailureReason(confirmErr)
			verification = e.verify(ctx, state.Manager, selected)
			e.options.Logger.Warn("package upgrade batch had no usable write confirmation",
				"task_id", task.ID, "batch", index+1, "reason", reasonCode)
			break
		}
		if !e.options.Now().UTC().Before(permit.ExpiresAt) {
			reasonCode = "write_confirmation_expired"
			verification = e.verify(ctx, state.Manager, selected)
			break
		}
		if ctx.Err() != nil {
			stoppedAtCheckpoint = true
			break
		}
		attempted = true
		stepCtx, cancel := context.WithTimeout(ctx, e.options.StepTimeout)
		upgradeErr := e.options.Packages.Upgrade(stepCtx, state.Manager,
			corepackages.UpgradeTargets(batch))
		cancel()
		completedBatches = index + 1
		if upgradeErr != nil {
			reasonCode = packageUpgradeFailureReason(ctx, upgradeErr)
			uncertain = errors.Is(upgradeErr, adapters.ErrPackageUpgradeTimeout) ||
				errors.Is(upgradeErr, context.DeadlineExceeded) ||
				errors.Is(upgradeErr, context.Canceled) ||
				ctx.Err() == context.Canceled
			// Read back every approved target, not only the failed batch: the manager may have
			// applied part of the batch before it exited, and the operator needs the exact
			// applied/not-applied partition. No further batch runs after this point.
			verification = e.verify(ctx, state.Manager, selected)
			e.options.Logger.Warn("package upgrade batch failed", "task_id", task.ID,
				"batch", index+1, "reason", reasonCode)
			break
		}
		batchVerification := e.verify(ctx, state.Manager, batch)
		verification = mergeVerification(verification, batchVerification)
		if batchVerification.Unreadable {
			reasonCode = "verification_unreadable"
			uncertain = true
			break
		}
		if len(batchVerification.NotApplied) > 0 {
			reasonCode = "package_version_mismatch"
			// The batch command reported success but a version did not change. Read back every
			// target so the result describes the whole plan, not only this batch.
			verification = e.verify(ctx, state.Manager, selected)
			break
		}
	}

	if !attempted {
		if ctx.Err() != nil {
			return e.cancelledResult(steps, fingerprint, "cancelled_before_start", nil)
		}
		verification = e.verify(ctx, state.Manager, selected)
	}

	// A success path still verifies every target once more: a manager can report success while a
	// package stayed at its old version, and "all applied" must be a read fact.
	verification = completeVerification(verification, e.verify(ctx, state.Manager, selected))
	if verification.Unreadable && reasonCode == "" {
		reasonCode = "verification_unreadable"
		uncertain = true
	}

	finished := e.options.Now().UTC()
	step.FinishedAt = &finished
	hostAfter := e.options.Packages.HostState(context.WithoutCancel(ctx))
	healthReport := e.checkHealth(baseline, hostAfter)
	applied := verification.Applied
	notApplied := verification.NotApplied

	switch {
	case uncertain:
		result.Outcome = string(domain.TaskOutcomeUnknown)
		step.Status = generated.StepStatusUnknown
	case stoppedAtCheckpoint && len(applied) == 0:
		result.Outcome = string(domain.TaskOutcomeCancelled)
		step.Status = generated.StepStatusSkipped
		if reasonCode == "" {
			reasonCode = "cancelled_at_checkpoint"
		}
	case len(applied) == len(selected) && len(notApplied) == 0:
		result.Outcome = string(domain.TaskOutcomeSucceeded)
		step.Status = generated.StepStatusSucceeded
	case len(applied) > 0:
		result.Outcome = string(domain.TaskOutcomePartiallySucceeded)
		step.Status = generated.StepStatusFailed
	default:
		result.Outcome = string(domain.TaskOutcomeFailed)
		step.Status = generated.StepStatusFailed
	}
	if reasonCode == "" && len(notApplied) > 0 && !stoppedAtCheckpoint {
		reasonCode = "package_version_mismatch"
	}
	if stoppedAtCheckpoint && len(applied) > 0 {
		reasonCode = "cancelled_after_apply"
	}
	if step.Status == generated.StepStatusSucceeded {
		result.CompletedSteps = append(result.CompletedSteps, step.StepID)
	}
	if step.Status == generated.StepStatusFailed || step.Status == generated.StepStatusUnknown {
		result.FailedSteps = append(result.FailedSteps, step.StepID)
	}
	step.ResultSummary = packageStepSummary(state.Manager, len(selected), applied, notApplied,
		len(batches), completedBatches, reasonCode, hostAfter.RebootRequired, healthReport)
	result.ExitSummary["package_count"] = len(selected)
	result.ExitSummary["applied_count"] = len(applied)
	result.ExitSummary["not_applied_count"] = len(notApplied)
	result.ExitSummary["batch_count"] = len(batches)
	result.ExitSummary["batches_completed"] = completedBatches
	result.ExitSummary["applied_packages"] = packageResultList(applied)
	result.ExitSummary["not_applied_packages"] = packageNotAppliedList(notApplied)
	result.ExitSummary["reboot_required"] = hostAfter.RebootRequired
	result.ExitSummary["reboot_source"] = boundedText(hostAfter.RebootSource, 64)
	result.ExitSummary["disk_free_bytes"] = hostAfter.Disk.FreeBytes
	result.ExitSummary["disk_known"] = hostAfter.Disk.Known
	result.ExitSummary["health"] = healthReport
	result.ExitSummary["started_at"] = started.Format(time.RFC3339Nano)
	result.ExitSummary["finished_at"] = finished.Format(time.RFC3339Nano)
	result.ExitSummary["duration_ms"] = finished.Sub(started).Milliseconds()
	if reasonCode != "" {
		result.ExitSummary["reason_code"] = reasonCode
	}
	if verification.ReasonDetail != "" {
		result.ExitSummary["verification_detail"] = verification.ReasonDetail
	}
	e.options.Logger.Info("package upgrade finished",
		"task_id", task.ID,
		"outcome", result.Outcome,
		"applied", len(applied),
		"not_applied", len(notApplied),
		"reason", reasonCode)
	return result, steps
}

// packageTaskTargets extracts the one node and the ordered package target identities.
func packageTaskTargets(task generated.Task) (domain.NodeID, []domain.ResourceID, error) {
	var nodeID domain.NodeID
	resources := make([]domain.ResourceID, 0, len(task.Targets))
	for _, target := range task.Targets {
		switch contract.ScopeType(target.ScopeType) {
		case contract.ScopeTypeNode:
			scopeID := stringValue(target.ScopeID)
			if nodeID != "" && nodeID != scopeID {
				return "", nil, errors.New("the task names more than one node")
			}
			nodeID = scopeID
		case contract.ScopeTypeResource:
			resources = append(resources, stringValue(target.ScopeID))
		default:
			return "", nil, fmt.Errorf("unsupported target scope %q", target.ScopeType)
		}
	}
	if nodeID == "" {
		return "", nil, errors.New("the task has no node target")
	}
	if len(resources) == 0 {
		return "", nil, errors.New("the task has no package target")
	}
	return nodeID, resources, nil
}

// packageStateFromSnapshot converts the adapter's observation into the shared package model.
func packageStateFromSnapshot(nodeID domain.NodeID, snapshot adapters.PackageSnapshot, now time.Time) (domain.PackageUpdateState, error) {
	updates := make([]domain.PackageUpdate, 0, len(snapshot.Updates))
	for _, update := range snapshot.Updates {
		kind := domain.PackageUpdateKind(update.Kind)
		if kind == "" {
			kind = domain.PackageUpdateKindApplication
		}
		updates = append(updates, domain.PackageUpdate{
			Name:             update.Name,
			Architecture:     update.Architecture,
			CurrentVersion:   update.CurrentVersion,
			CandidateVersion: update.CandidateVersion,
			Repository:       update.Repository,
			Security:         update.Security,
			SecuritySource:   update.SecuritySource,
			Kind:             kind,
		})
	}
	state := domain.PackageUpdateState{
		NodeID:  nodeID,
		Manager: snapshot.Manager,
		Distribution: domain.PackageDistribution{
			ID:      snapshot.Distribution.ID,
			Version: snapshot.Distribution.Version,
			Like:    append([]string(nil), snapshot.Distribution.Like...),
		},
		Supported:            snapshot.Supported,
		State:                domain.PackageAvailabilityAvailable,
		Detail:               "collected",
		CollectedAt:          now.UTC(),
		ReceivedAt:           now.UTC(),
		Updates:              updates,
		RebootRequired:       snapshot.RebootRequired,
		RebootRequiredSource: snapshot.RebootRequiredSource,
		Disk: domain.PackageDisk{
			Known:      snapshot.Disk.Known,
			Path:       snapshot.Disk.Path,
			FreeBytes:  snapshot.Disk.FreeBytes,
			TotalBytes: snapshot.Disk.TotalBytes,
		},
		MetadataCacheOnly: snapshot.MetadataCacheOnly,
		Truncated:         snapshot.Truncated,
	}
	normalized, err := domain.NormalizePackageUpdates(state.Updates)
	if err != nil {
		return domain.PackageUpdateState{}, err
	}
	state.Updates = normalized
	if err := state.Validate(); err != nil {
		return domain.PackageUpdateState{}, err
	}
	return state, nil
}

// packageBatches splits the canonical target list into bounded manager invocations.
func packageBatches(targets []domain.PackageUpdate, size int) [][]domain.PackageUpdate {
	if len(targets) == 0 {
		return nil
	}
	if size <= 0 {
		size = defaultPackageBatchSize
	}
	batches := make([][]domain.PackageUpdate, 0, (len(targets)+size-1)/size)
	for start := 0; start < len(targets); start += size {
		end := start + size
		if end > len(targets) {
			end = len(targets)
		}
		batches = append(batches, targets[start:end])
	}
	return batches
}

// verify reads the installed versions of the approved targets.
func (e *packageExecutor) verify(ctx context.Context, manager string, targets []domain.PackageUpdate) packageVerification {
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.options.HealthTimeout)
	defer cancel()
	refs := make([]corepackages.PackageRef, 0, len(targets))
	for _, target := range targets {
		refs = append(refs, corepackages.PackageRef{Name: target.Name, Architecture: target.Architecture})
	}
	installed, err := e.options.Packages.InstalledVersions(checkCtx, manager, refs)
	if err != nil {
		return packageVerification{Unreadable: true, ReasonDetail: packageReadFailureDetail(err)}
	}
	verification := packageVerification{
		Applied:    make([]corepackages.UpgradeTarget, 0, len(targets)),
		NotApplied: make([]packageNotApplied, 0, len(targets)),
	}
	for _, target := range targets {
		upgradeTarget := corepackages.UpgradeTarget{
			Name:             target.Name,
			Architecture:     target.Architecture,
			CurrentVersion:   target.CurrentVersion,
			CandidateVersion: target.CandidateVersion,
		}
		version, found := packageInstalledVersion(installed, target.Name, target.Architecture)
		switch {
		case found && normalisePackageVersion(version) == normalisePackageVersion(target.CandidateVersion):
			verification.Applied = append(verification.Applied, upgradeTarget)
		case !found:
			verification.NotApplied = append(verification.NotApplied, packageNotApplied{
				Target: upgradeTarget, ReasonCode: "not_installed",
			})
		case normalisePackageVersion(version) == normalisePackageVersion(target.CurrentVersion):
			verification.NotApplied = append(verification.NotApplied, packageNotApplied{
				Target: upgradeTarget, ReasonCode: "unchanged",
				InstalledVersion: boundedText(version, 256),
			})
		default:
			verification.NotApplied = append(verification.NotApplied, packageNotApplied{
				Target: upgradeTarget, ReasonCode: "unexpected_version",
				InstalledVersion: boundedText(version, 256),
			})
		}
	}
	return verification
}

// mergeVerification combines two read-backs without double-counting a target.
func mergeVerification(first, second packageVerification) packageVerification {
	if second.Unreadable {
		return second
	}
	if first.Unreadable {
		return first
	}
	result := packageVerification{
		Applied:    append([]corepackages.UpgradeTarget(nil), first.Applied...),
		NotApplied: append([]packageNotApplied(nil), first.NotApplied...),
	}
	result.Applied = append(result.Applied, second.Applied...)
	result.NotApplied = append(result.NotApplied, second.NotApplied...)
	return result
}

// completeVerification prefers a readable full read-back and keeps a single answer per target.
func completeVerification(previous packageVerification, full packageVerification) packageVerification {
	if full.Unreadable {
		if previous.Unreadable {
			return previous
		}
		return previous
	}
	return full
}

// captureHealthBaseline records the unit and Engine state before the first mutation.
func (e *packageExecutor) captureHealthBaseline(ctx context.Context) packageHealthBaseline {
	baseline := packageHealthBaseline{}
	if e.options.Systemd != nil {
		baseline.systemdConfigured = true
		units, err := e.options.Systemd.ListUnits(ctx, e.options.SystemdScope)
		if err != nil {
			baseline.systemdDetail = "systemd_probe_failed"
		} else {
			baseline.activeUnits = make(map[string]struct{}, len(units))
			for _, unit := range units {
				if strings.EqualFold(unit.ActiveState, "active") {
					baseline.activeUnits[unit.Name] = struct{}{}
				}
			}
		}
	}
	if e.options.Docker != nil {
		baseline.dockerConfigured = true
		capability := e.options.Docker.Capability(ctx)
		baseline.dockerState = capability.State
	}
	return baseline
}

// checkHealth runs the post-upgrade probes and returns the bounded structured summary.
func (e *packageExecutor) checkHealth(baseline packageHealthBaseline, host adapters.PackageHostState) map[string]any {
	components := map[string]any{}
	overall := "ok"
	mark := func(state string) {
		switch state {
		case "unavailable":
			overall = "unavailable"
		case "degraded":
			if overall != "unavailable" {
				overall = "degraded"
			}
		}
	}

	if e.options.Health == nil {
		components["agent"] = map[string]any{"state": "ok", "detail": "executor_running"}
	} else {
		report := e.options.Health()
		state := string(report.State)
		if state == "" {
			state = "unknown"
		}
		components["agent"] = map[string]any{"state": state, "detail": boundedText(string(report.State), 64)}
		mark(state)
	}

	components["systemd"] = e.probeSystemd(baseline)
	mark(componentState(components["systemd"]))
	components["docker"] = e.probeDocker(baseline)
	mark(componentState(components["docker"]))

	diskState := "ok"
	diskDetail := "enough_free_space"
	if !host.Disk.Known {
		diskState = "unknown"
		diskDetail = "capacity_unreadable"
	} else if host.Disk.FreeBytes < e.options.MinDiskFreeBytes {
		diskState = "degraded"
		diskDetail = "low_free_space"
	}
	components["disk"] = map[string]any{
		"state":       diskState,
		"detail":      diskDetail,
		"free_bytes":  host.Disk.FreeBytes,
		"total_bytes": host.Disk.TotalBytes,
		"known":       host.Disk.Known,
	}
	mark(diskState)

	components["network"] = e.probeNetwork()
	mark(componentState(components["network"]))

	if overall == "ok" && !e.SystemdConfigured() && !e.DockerConfigured() {
		overall = "unknown"
	}
	return map[string]any{
		"state":           overall,
		"checked_at":      e.options.Now().UTC().Format(time.RFC3339Nano),
		"reboot_required": host.RebootRequired,
		"components":      components,
	}
}

// probeSystemd compares the registered scope's active units with the baseline.
func (e *packageExecutor) probeSystemd(baseline packageHealthBaseline) map[string]any {
	if !baseline.systemdConfigured {
		return map[string]any{"state": "unknown", "detail": "not_configured"}
	}
	if baseline.systemdDetail != "" {
		return map[string]any{"state": "unknown", "detail": baseline.systemdDetail}
	}
	ctx, cancel := context.WithTimeout(context.Background(), e.options.HealthTimeout)
	defer cancel()
	units, err := e.options.Systemd.ListUnits(ctx, e.options.SystemdScope)
	if err != nil {
		return map[string]any{"state": "unknown", "detail": "systemd_probe_failed"}
	}
	changed := make([]string, 0, maxHealthUnitNames)
	failed := 0
	for _, unit := range units {
		if strings.EqualFold(unit.ActiveState, "failed") {
			failed++
		}
	}
	for name := range baseline.activeUnits {
		active := false
		for _, unit := range units {
			if unit.Name == name {
				active = strings.EqualFold(unit.ActiveState, "active")
				break
			}
		}
		if !active && len(changed) < maxHealthUnitNames {
			changed = append(changed, boundedText(name, 256))
		}
	}
	sort.Strings(changed)
	state := "ok"
	detail := "units_active"
	if len(changed) > 0 || failed > 0 {
		state = "degraded"
		detail = "critical_unit_changed"
	}
	return map[string]any{
		"state":         state,
		"detail":        detail,
		"failed_units":  failed,
		"changed_units": changed,
	}
}

// probeDocker reports the Engine availability after the execution.
func (e *packageExecutor) probeDocker(baseline packageHealthBaseline) map[string]any {
	if !baseline.dockerConfigured {
		return map[string]any{"state": "unknown", "detail": "not_configured"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), e.options.HealthTimeout)
	defer cancel()
	capability := e.options.Docker.Capability(ctx)
	state := dockerHealthState(capability.State)
	detail := string(capability.State)
	if state == "degraded" && baseline.dockerState == adapters.CapabilityStateAvailable {
		detail = "docker_unavailable_after_upgrade"
	}
	return map[string]any{"state": state, "detail": boundedText(detail, 64)}
}

// probeNetwork calls the configured Control Plane reachability probe.
func (e *packageExecutor) probeNetwork() map[string]any {
	if e.options.NetworkProbe == nil {
		return map[string]any{"state": "unknown", "detail": "not_configured"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), e.options.HealthTimeout)
	defer cancel()
	if err := e.options.NetworkProbe(ctx); err != nil {
		return map[string]any{"state": "degraded", "detail": "network_probe_failed"}
	}
	return map[string]any{"state": "ok", "detail": "control_plane_reachable"}
}

// SystemdConfigured reports whether the health check can observe units.
func (e *packageExecutor) SystemdConfigured() bool { return e.options.Systemd != nil }

// DockerConfigured reports whether the health check can observe the Engine.
func (e *packageExecutor) DockerConfigured() bool { return e.options.Docker != nil }

// componentState reads the state from one component map.
func componentState(component any) string {
	value, ok := component.(map[string]any)
	if !ok {
		return "unknown"
	}
	state, _ := value["state"].(string)
	return state
}

// dockerHealthState maps the Engine capability taxonomy onto the result health states.
func dockerHealthState(state adapters.CapabilityState) string {
	switch state {
	case adapters.CapabilityStateAvailable:
		return "ok"
	case adapters.CapabilityStateUnavailable:
		return "unavailable"
	case adapters.CapabilityStateRestricted, adapters.CapabilityStatePermissionDenied,
		adapters.CapabilityStateFailed, adapters.CapabilityStateUnsupportedVersion:
		return "degraded"
	default:
		return "unknown"
	}
}

// packageStepSummary builds the bounded step result.
func packageStepSummary(manager string, packageCount int, applied []corepackages.UpgradeTarget,
	notApplied []packageNotApplied, batchCount, completedBatches int, reason string,
	rebootRequired bool, health map[string]any) map[string]any {
	summary := map[string]any{
		"package_count":     packageCount,
		"applied_count":     len(applied),
		"not_applied_count": len(notApplied),
		"batch_count":       batchCount,
		"batches_completed": completedBatches,
		"manager":           manager,
		"reboot_required":   rebootRequired,
		"health_state":      health["state"],
	}
	if reason != "" {
		summary["reason_code"] = reason
	}
	return summary
}

// packageResultList renders the applied targets as bounded structured rows.
func packageResultList(targets []corepackages.UpgradeTarget) []map[string]any {
	out := make([]map[string]any, 0, len(targets))
	for _, target := range targets {
		out = append(out, map[string]any{
			"name":         boundedText(target.Name, 200),
			"architecture": boundedText(target.Architecture, 64),
			"from_version": boundedText(target.CurrentVersion, 256),
			"to_version":   boundedText(target.CandidateVersion, 256),
			"status":       "applied",
		})
	}
	return out
}

// packageNotAppliedList renders the not-applied targets with a stable reason.
func packageNotAppliedList(notApplied []packageNotApplied) []map[string]any {
	out := make([]map[string]any, 0, len(notApplied))
	for _, item := range notApplied {
		row := map[string]any{
			"name":         boundedText(item.Target.Name, 200),
			"architecture": boundedText(item.Target.Architecture, 64),
			"from_version": boundedText(item.Target.CurrentVersion, 256),
			"to_version":   boundedText(item.Target.CandidateVersion, 256),
			"status":       "not_applied",
			"reason_code":  boundedText(item.ReasonCode, 64),
		}
		if item.InstalledVersion != "" {
			row["installed_version"] = item.InstalledVersion
		}
		out = append(out, row)
	}
	return out
}

// packageInstalledVersion resolves a reference against the adapter's installed map.
func packageInstalledVersion(installed map[string]string, name, architecture string) (string, bool) {
	if version, ok := installed[name+"\x00"+architecture]; ok && version != "" {
		return version, true
	}
	version, ok := installed[name+"\x00"]
	return version, ok && version != ""
}

// normalisePackageVersion compares epoch spelling without hiding a real epoch.
func normalisePackageVersion(version string) string {
	return strings.TrimPrefix(strings.TrimSpace(version), "0:")
}

// boundedText trims and truncates a printable value for a result summary.
func boundedText(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

// packagePreflightReason maps a detection failure onto a stable preflight code.
func packagePreflightReason(err error) string {
	switch {
	case errors.Is(err, adapters.ErrPackageManagerLocked):
		return "package_manager_locked"
	case errors.Is(err, adapters.ErrPackageMetadataUnavailable):
		return "package_metadata_unavailable"
	case errors.Is(err, adapters.ErrPackageQueryTimeout):
		return "package_query_timeout"
	case errors.Is(err, adapters.ErrPackageOutputTooLarge):
		return "package_output_too_large"
	case errors.Is(err, adapters.ErrPackageDiskInsufficient):
		return "package_disk_insufficient"
	case errors.Is(err, adapters.ErrPackageManagerNeedsRepair):
		return "package_manager_needs_repair"
	case errors.Is(err, adapters.ErrPackageNetworkUnavailable):
		return "package_network_unavailable"
	case errors.Is(err, adapters.ErrCapabilityUnavailable):
		return "package_manager_absent"
	case errors.Is(err, adapters.ErrCapabilityRestricted):
		return "package_manager_restricted"
	case errors.Is(err, adapters.ErrPermissionDenied):
		return "package_permission_denied"
	default:
		return "package_detection_failed"
	}
}

// packageUpgradeFailureReason maps an upgrade failure onto a stable result code.
func packageUpgradeFailureReason(ctx context.Context, err error) string {
	switch {
	case ctx.Err() == context.Canceled:
		return "stop_unconfirmed"
	case errors.Is(err, adapters.ErrPackageUpgradeTimeout), errors.Is(err, context.DeadlineExceeded):
		return "package_upgrade_timeout"
	case errors.Is(err, adapters.ErrPackageManagerLocked):
		return "package_manager_locked"
	case errors.Is(err, adapters.ErrPackageDiskInsufficient):
		return "package_disk_insufficient"
	case errors.Is(err, adapters.ErrPackageManagerNeedsRepair):
		return "package_manager_needs_repair"
	case errors.Is(err, adapters.ErrPackageNetworkUnavailable):
		return "package_network_unavailable"
	case errors.Is(err, adapters.ErrPermissionDenied):
		return "package_permission_denied"
	case errors.Is(err, adapters.ErrCapabilityRestricted):
		return "package_manager_restricted"
	case errors.Is(err, adapters.ErrCapabilityUnavailable):
		return "package_manager_unavailable"
	case errors.Is(err, adapters.ErrPackageMetadataUnavailable):
		return "package_metadata_unavailable"
	case errors.Is(err, adapters.ErrPackageOutputTooLarge):
		return "package_output_too_large"
	case errors.Is(err, adapters.ErrPackageUpgradeUnavailable):
		return "package_upgrade_unavailable"
	default:
		return "package_upgrade_failed"
	}
}

// packageReadFailureDetail keeps a stable reason for an unreadable installed-version check.
func packageReadFailureDetail(err error) string {
	switch {
	case errors.Is(err, adapters.ErrPackageMetadataUnavailable):
		return "package_metadata_unavailable"
	case errors.Is(err, adapters.ErrPackageManagerLocked):
		return "package_manager_locked"
	case errors.Is(err, adapters.ErrPermissionDenied):
		return "package_permission_denied"
	case errors.Is(err, context.DeadlineExceeded):
		return "installed_version_timeout"
	default:
		return "installed_version_read_failed"
	}
}

// cancelledResult reports a stop before the first side effect.
func (e *packageExecutor) cancelledResult(steps []generated.TaskStep, fingerprint, reason string, manager any) (generated.TaskResult, []generated.TaskStep) {
	for index := range steps {
		markStep(&steps[index], generated.StepStatusSkipped)
	}
	exit := map[string]any{
		"operation":        corepackages.OperationPackageUpgrade,
		"plan_fingerprint": fingerprint,
		"reason_code":      reason,
		"completed_count":  0,
		"failed_count":     0,
	}
	if manager != nil {
		exit["manager"] = manager
	}
	return generated.TaskResult{
		Outcome:        string(domain.TaskOutcomeCancelled),
		CompletedSteps: []string{},
		FailedSteps:    []string{},
		ExitSummary:    exit,
	}, steps
}

// blockedResult reports a preflight refusal that did not execute anything.
func (e *packageExecutor) blockedResult(steps []generated.TaskStep, reason, detail, fingerprint string) (generated.TaskResult, []generated.TaskStep) {
	for index := range steps {
		markStep(&steps[index], generated.StepStatusBlocked)
		steps[index].ResultSummary = map[string]any{"reason_code": reason}
	}
	exit := map[string]any{
		"operation":       corepackages.OperationPackageUpgrade,
		"reason_code":     reason,
		"reason_detail":   detail,
		"completed_count": 0,
		"failed_count":    len(steps),
	}
	if fingerprint != "" {
		exit["plan_fingerprint"] = fingerprint
	}
	return generated.TaskResult{
		Outcome:        string(domain.TaskOutcomeFailed),
		CompletedSteps: []string{},
		FailedSteps:    stepIDs(steps),
		ExitSummary:    exit,
	}, steps
}
