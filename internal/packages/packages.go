// Package packages implements the shared Linux package-update model for Issue #24.
//
// The Agent detects available updates with fixed, read-only package-manager commands and
// reports an untrusted snapshot through the existing event pipeline. The Control Plane validates
// that payload, projects the current state and turns it into an immutable #25 plan. Detection
// never installs, upgrades or repairs anything, and plan generation is a pure function so the
// same observation always produces the same fingerprint.
//
// # Why the event payload is the wire shape
//
// The frozen contract publishes an inventory resource for package identity, but a Resource has
// no attributes: current version, candidate version, repository and security evidence would not
// fit without putting state into a display name. The contract's Event payload is explicitly
// structured, language-neutral data, and event types are additive. `package.updates_detected`
// is therefore an additive event type, and this package owns its versioned shape and validation.
//
// # Why the plan targets package resources
//
// A task carries targets, steps, parameter hashes and names, but never raw parameter values. The
// Agent executing a later upgrade (#26) needs to resolve the exact packages the approval bound.
// Targeting one stable package resource per update gives it that resolution path without storing
// a second copy of the package list. The batch digest in the step parameters binds the versions,
// so a changed candidate makes the step's parameter hash fail to match.
package packages

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// PayloadVersion is the version of the event payload this build reads and writes.
//
// A newer version is refused rather than guessed: a field added by a later Agent may mean
// something the current plan builder does not understand, and a plan is an approval-bound object.
const PayloadVersion = "1"

// EventSource is the stable event source for package detection.
const EventSource = "agent.packages"

// Plan task and operation names.
const (
	// TaskTypePackageUpgrade is the plan's task type.
	TaskTypePackageUpgrade = "package.upgrade"
	// OperationPackageUpgrade is the fixed operation each package plan step names.
	OperationPackageUpgrade = domain.OperationPackageUpgrade
)

// Step parameter names. They are stable machine identifiers, never localized.
//
// The set is deliberately derivable from a fresh Agent observation plus the plan's package
// targets: the task carries only the parameter hash, so an executor that could not recompute
// every value could not prove the approved binding. `security_only` is therefore a request
// intent (it selects the target list) rather than a step parameter; the target list is the
// durable statement of what was selected.
const (
	ParameterBatchDigest     = "batch_digest"
	ParameterPackageCount    = "package_count"
	ParameterSecurityCount   = "security_count"
	ParameterKernelCount     = "kernel_updates"
	ParameterDriverCount     = "driver_updates"
	ParameterRebootRequired  = "reboot_required"
	ParameterManager         = "package_manager"
	ParameterDistributionID  = "distribution_id"
	ParameterDistributionVer = "distribution_version"
)

// Step parameter bound. The exact declared set is closed: an unknown name is refused rather than
// ignored, because the approval fingerprint covers the parameter hash and a hidden value would
// authorize content no executor can reproduce.
var packageUpgradeParameterNames = []string{
	ParameterBatchDigest,
	ParameterPackageCount,
	ParameterSecurityCount,
	ParameterKernelCount,
	ParameterDriverCount,
	ParameterRebootRequired,
	ParameterManager,
	ParameterDistributionID,
	ParameterDistributionVer,
}

// Step and batch identifiers.
const (
	// StepIDPackageBatch is the single package-batch step a plan carries.
	StepIDPackageBatch = "package-batch-1"
)

// Errors returned to the caller. They are stable sentinels so an adapter can map one rule to one
// problem code without parsing a sentence.
var (
	// ErrUnsupportedDistribution reports a distribution outside the supported set.
	ErrUnsupportedDistribution = errors.New("the distribution is not supported for package upgrades")
	// ErrPackageStateUnavailable reports a snapshot that could not be read.
	ErrPackageStateUnavailable = errors.New("package update state is not available")
	// ErrNoUpdates reports a valid snapshot with no matching updates.
	ErrNoUpdates = errors.New("no package updates match the request")
	// ErrTooManyUpdates reports more packages than one plan can target.
	ErrTooManyUpdates = errors.New("too many package updates for one plan")
	// ErrUnknownPackage reports a requested package that the snapshot does not contain.
	ErrUnknownPackage = errors.New("a requested package is not in the current update snapshot")
	// ErrUnknownTarget reports a plan target the Agent cannot map onto its current observation.
	ErrUnknownTarget = errors.New("a plan target is not in the current update snapshot")
	// ErrParameterBinding reports a step parameter set that is not the declared package set.
	ErrParameterBinding = errors.New("the package upgrade parameter binding is invalid")
)

// Payload is the versioned event payload for `package.updates_detected`.
type Payload struct {
	Version           string       `json:"version"`
	Manager           string       `json:"manager"`
	Distribution      Distribution `json:"distribution"`
	Supported         bool         `json:"supported"`
	State             string       `json:"state"`
	Detail            string       `json:"detail"`
	CollectedAt       time.Time    `json:"collected_at"`
	Updates           []Update     `json:"updates"`
	RebootRequired    bool         `json:"reboot_required"`
	RebootSource      string       `json:"reboot_required_source,omitempty"`
	Disk              Disk         `json:"disk"`
	MetadataCacheOnly bool         `json:"metadata_cache_only"`
	Truncated         bool         `json:"truncated"`
}

// Distribution is the os-release identity carried by one snapshot.
type Distribution struct {
	ID      string   `json:"id"`
	Version string   `json:"version,omitempty"`
	Like    []string `json:"like,omitempty"`
}

// Update is one available package upgrade.
type Update struct {
	Name             string `json:"name"`
	Architecture     string `json:"architecture,omitempty"`
	CurrentVersion   string `json:"current_version"`
	CandidateVersion string `json:"candidate_version"`
	Repository       string `json:"repository,omitempty"`
	Security         bool   `json:"security"`
	SecuritySource   string `json:"security_source,omitempty"`
	Kind             string `json:"kind"`
}

// Disk is the free-space evidence carried by one snapshot.
type Disk struct {
	Known      bool   `json:"known"`
	Path       string `json:"path,omitempty"`
	FreeBytes  uint64 `json:"free_bytes"`
	TotalBytes uint64 `json:"total_bytes"`
}

// UpgradeTarget is one exact package version an approved plan authorizes.
//
// The values come from the same observation that produced the plan. The Agent passes them to the
// host adapter, which builds the package manager's fixed argv from them; no caller-supplied
// command or free-form argument reaches the host.
type UpgradeTarget struct {
	Name             string
	Architecture     string
	CurrentVersion   string
	CandidateVersion string
}

// PackageRef identifies one installed package for a read-back check.
type PackageRef struct {
	Name         string
	Architecture string
}

// UpgradeTargets converts a canonical update list into exact upgrade targets.
func UpgradeTargets(updates []domain.PackageUpdate) []UpgradeTarget {
	targets := make([]UpgradeTarget, 0, len(updates))
	for _, update := range updates {
		targets = append(targets, UpgradeTarget{
			Name:             update.Name,
			Architecture:     update.Architecture,
			CurrentVersion:   update.CurrentVersion,
			CandidateVersion: update.CandidateVersion,
		})
	}
	return targets
}

// PackageRefs returns the installed-package references for a set of upgrade targets.
func PackageRefs(targets []UpgradeTarget) []PackageRef {
	refs := make([]PackageRef, 0, len(targets))
	for _, target := range targets {
		refs = append(refs, PackageRef{Name: target.Name, Architecture: target.Architecture})
	}
	return refs
}

// ParsePayload validates and converts one event payload.
//
// The parser is the Control Plane's single shape check for package events. It refuses an unknown
// version, an undeclared availability state, a non-available state that still carries updates,
// duplicate packages and every value outside the documented bounds. Unknown JSON fields are
// tolerated so a later additive field does not break an older Control Plane; the version gate
// remains the compatibility boundary.
func ParsePayload(raw map[string]any) (Payload, error) {
	if len(raw) == 0 {
		return Payload{}, errors.New("package update payload is empty")
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return Payload{}, fmt.Errorf("encode package update payload: %w", err)
	}
	var payload Payload
	if err := json.Unmarshal(encoded, &payload); err != nil {
		return Payload{}, fmt.Errorf("decode package update payload: %w", err)
	}
	if payload.Version != PayloadVersion {
		return Payload{}, fmt.Errorf("unsupported package update payload version %q", payload.Version)
	}
	if err := payload.Validate(); err != nil {
		return Payload{}, err
	}
	return payload, nil
}

// Validate checks the payload bounds.
func (p Payload) Validate() error {
	if p.Version != PayloadVersion {
		return fmt.Errorf("unsupported package update payload version %q", p.Version)
	}
	switch p.Manager {
	case "apt", "dnf", "unsupported":
	default:
		return fmt.Errorf("undeclared package manager %q", p.Manager)
	}
	if err := p.Distribution.validate(); err != nil {
		return err
	}
	if !domain.IsKnownPackageAvailability(domain.PackageAvailability(p.State)) {
		return fmt.Errorf("undeclared package availability %q", p.State)
	}
	if err := validateDetail(p.Detail); err != nil {
		return err
	}
	if p.Manager == "unsupported" && p.Supported {
		return errors.New("an unsupported package manager must not be reported as supported")
	}
	if p.RebootSource != "" {
		if err := validateDetail(p.RebootSource); err != nil {
			return fmt.Errorf("reboot_required_source: %w", err)
		}
	}
	if p.CollectedAt.IsZero() {
		return errors.New("package update payload requires a collected_at instant")
	}
	if !p.Disk.Known && (p.Disk.FreeBytes != 0 || p.Disk.TotalBytes != 0) {
		return errors.New("an unknown disk usage must not carry byte values")
	}
	if p.Disk.Known && strings.TrimSpace(p.Disk.Path) == "" {
		return errors.New("a known disk usage requires a path")
	}
	if p.Disk.Known && p.Disk.TotalBytes > 0 && p.Disk.FreeBytes > p.Disk.TotalBytes {
		return errors.New("disk free bytes cannot exceed total bytes")
	}
	if len(p.Updates) > domain.MaxPackageUpdates {
		return fmt.Errorf("package update payload has %d updates, limit is %d",
			len(p.Updates), domain.MaxPackageUpdates)
	}
	if domain.PackageAvailability(p.State) != domain.PackageAvailabilityAvailable && len(p.Updates) != 0 {
		return errors.New("a non-available package state must not carry updates")
	}
	updates := make([]domain.PackageUpdate, 0, len(p.Updates))
	for index, update := range p.Updates {
		mapped, err := update.toDomain()
		if err != nil {
			return fmt.Errorf("update %d: %w", index, err)
		}
		updates = append(updates, mapped)
	}
	if _, err := domain.NormalizePackageUpdates(updates); err != nil {
		return err
	}
	return nil
}

func (d Distribution) validate() error {
	mapped := domain.PackageDistribution{ID: d.ID, Version: d.Version, Like: append([]string(nil), d.Like...)}
	return mapped.Validate()
}

func (u Update) toDomain() (domain.PackageUpdate, error) {
	kind := domain.PackageUpdateKind(u.Kind)
	if kind == "" {
		kind = domain.PackageUpdateKindApplication
	}
	update := domain.PackageUpdate{
		Name:             u.Name,
		Architecture:     u.Architecture,
		CurrentVersion:   u.CurrentVersion,
		CandidateVersion: u.CandidateVersion,
		Repository:       u.Repository,
		Security:         u.Security,
		SecuritySource:   u.SecuritySource,
		Kind:             kind,
	}
	if update.SecuritySource == "" {
		if update.Security {
			update.SecuritySource = "repository"
		} else {
			update.SecuritySource = "none"
		}
	}
	if err := update.Validate(); err != nil {
		return domain.PackageUpdate{}, err
	}
	return update, nil
}

// PayloadFromState converts a domain state into the event payload shape.
func PayloadFromState(state domain.PackageUpdateState) (Payload, error) {
	if err := state.Validate(); err != nil {
		return Payload{}, err
	}
	updates := make([]Update, 0, len(state.Updates))
	for _, update := range state.Updates {
		updates = append(updates, Update{
			Name:             update.Name,
			Architecture:     update.Architecture,
			CurrentVersion:   update.CurrentVersion,
			CandidateVersion: update.CandidateVersion,
			Repository:       update.Repository,
			Security:         update.Security,
			SecuritySource:   update.SecuritySource,
			Kind:             string(update.Kind),
		})
	}
	return Payload{
		Version:        PayloadVersion,
		Manager:        state.Manager,
		Distribution:   Distribution{ID: state.Distribution.ID, Version: state.Distribution.Version, Like: append([]string(nil), state.Distribution.Like...)},
		Supported:      state.Supported,
		State:          string(state.State),
		Detail:         state.Detail,
		CollectedAt:    state.CollectedAt.UTC(),
		Updates:        updates,
		RebootRequired: state.RebootRequired,
		RebootSource:   state.RebootRequiredSource,
		Disk: Disk{
			Known:      state.Disk.Known,
			Path:       state.Disk.Path,
			FreeBytes:  state.Disk.FreeBytes,
			TotalBytes: state.Disk.TotalBytes,
		},
		MetadataCacheOnly: state.MetadataCacheOnly,
		Truncated:         state.Truncated,
	}, nil
}

// StateFromPayload converts a validated payload into the current-state projection.
func StateFromPayload(nodeID domain.NodeID, receivedAt time.Time, payload Payload) (domain.PackageUpdateState, error) {
	if err := payload.Validate(); err != nil {
		return domain.PackageUpdateState{}, err
	}
	updates := make([]domain.PackageUpdate, 0, len(payload.Updates))
	for _, update := range payload.Updates {
		mapped, err := update.toDomain()
		if err != nil {
			return domain.PackageUpdateState{}, err
		}
		updates = append(updates, mapped)
	}
	normalized, err := domain.NormalizePackageUpdates(updates)
	if err != nil {
		return domain.PackageUpdateState{}, err
	}
	state := domain.PackageUpdateState{
		NodeID:               nodeID,
		Manager:              payload.Manager,
		Distribution:         domain.PackageDistribution{ID: payload.Distribution.ID, Version: payload.Distribution.Version, Like: append([]string(nil), payload.Distribution.Like...)},
		Supported:            payload.Supported,
		State:                domain.PackageAvailability(payload.State),
		Detail:               payload.Detail,
		CollectedAt:          payload.CollectedAt.UTC(),
		ReceivedAt:           receivedAt.UTC(),
		Updates:              normalized,
		RebootRequired:       payload.RebootRequired,
		RebootRequiredSource: payload.RebootSource,
		Disk: domain.PackageDisk{
			Known:      payload.Disk.Known,
			Path:       payload.Disk.Path,
			FreeBytes:  payload.Disk.FreeBytes,
			TotalBytes: payload.Disk.TotalBytes,
		},
		MetadataCacheOnly: payload.MetadataCacheOnly,
		Truncated:         payload.Truncated,
	}
	if err := state.Validate(); err != nil {
		return domain.PackageUpdateState{}, err
	}
	return state, nil
}

// MarshalPayload encodes a payload into the event payload map shape.
func MarshalPayload(payload Payload) (map[string]any, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode package update payload: %w", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(encoded, &raw); err != nil {
		return nil, fmt.Errorf("decode package update payload map: %w", err)
	}
	return raw, nil
}

// PlanStep is one declarative step of an upgrade plan.
type PlanStep struct {
	StepID        string
	Operation     string
	DependsOn     []string
	FailurePolicy domain.TaskStepFailurePolicy
	Parameters    map[string]any
}

// UpgradeSummary is the bounded, human-readable impact summary for one plan.
//
// It is not persisted on the plan (the immutable plan carries only targets, steps and the impact
// snapshot); it is returned to the caller and used in tests and logs.
type UpgradeSummary struct {
	Manager             string
	DistributionID      string
	DistributionVersion string
	UpdateCount         int
	SecurityCount       int
	KernelCount         int
	DriverCount         int
	RebootRequired      bool
	DiskKnown           bool
	DiskFreeBytes       uint64
	DiskTotalBytes      uint64
	Truncated           bool
}

// UpgradePlan is the pure result the Control Plane passes to Issue #25's PlanService.
type UpgradePlan struct {
	TaskType string
	Targets  []domain.ResourceScope
	Steps    []PlanStep
	Impact   domain.ImpactSnapshot
	Summary  UpgradeSummary
}

// UpgradeOptions select the updates a plan covers.
type UpgradeOptions struct {
	// SecurityOnly restricts the plan to updates classified as security updates.
	SecurityOnly bool
	// PackageNames, when non-empty, restricts the plan to these exact package names.
	PackageNames []string
	// MaxPackages overrides the package target bound. Zero uses MaxPackagePlanTargets.
	MaxPackages int
}

// BuildUpgradePlan converts one validated snapshot into an immutable plan description.
//
// It is pure: the same snapshot, options and instant produce the same targets, steps and impact
// resources, so Issue #25's fingerprint is reproducible. The only time-dependent field is the
// impact snapshot's captured_at, which is provenance and is excluded from the fingerprint.
func BuildUpgradePlan(nodeID domain.NodeID, state domain.PackageUpdateState, options UpgradeOptions, now time.Time) (UpgradePlan, error) {
	if strings.TrimSpace(nodeID) == "" {
		return UpgradePlan{}, errors.New("a node id is required")
	}
	if err := state.Validate(); err != nil {
		return UpgradePlan{}, err
	}
	if state.NodeID != nodeID {
		return UpgradePlan{}, errors.New("the package snapshot belongs to a different node")
	}
	if state.State != domain.PackageAvailabilityAvailable {
		return UpgradePlan{}, fmt.Errorf("%w: %s", ErrPackageStateUnavailable, state.Detail)
	}
	if !state.Supported {
		return UpgradePlan{}, fmt.Errorf("%w: %s", ErrUnsupportedDistribution, state.Distribution.ID)
	}
	if len(state.Updates) == 0 {
		return UpgradePlan{}, ErrNoUpdates
	}
	if now.IsZero() {
		return UpgradePlan{}, errors.New("a plan instant is required")
	}

	maxPackages := options.MaxPackages
	if maxPackages <= 0 || maxPackages > domain.MaxPackagePlanTargets {
		maxPackages = domain.MaxPackagePlanTargets
	}
	selected, err := selectUpdates(state.Updates, options)
	if err != nil {
		return UpgradePlan{}, err
	}
	if len(selected) == 0 {
		return UpgradePlan{}, ErrNoUpdates
	}
	if len(selected) > maxPackages {
		return UpgradePlan{}, fmt.Errorf("%w: %d selected, limit is %d",
			ErrTooManyUpdates, len(selected), maxPackages)
	}

	targets := make([]domain.ResourceScope, 0, len(selected)+1)
	targets = append(targets, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: nodeID})
	impacted := make([]domain.ImpactedResource, 0, len(selected)+1)
	for _, update := range selected {
		resourceID := PackageResourceID(nodeID, update.Name, update.Architecture)
		targets = append(targets, domain.ResourceScope{
			Type: contract.ScopeTypeResource,
			ID:   resourceID,
		})
		impacted = append(impacted, domain.ImpactedResource{
			ResourceID: resourceID,
			Kind:       contract.ResourceKindPackage,
			Confidence: contract.ImpactConfidenceActive,
			Path:       []domain.ResourceID{},
		})
	}
	summary := UpgradeSummary{
		Manager:             state.Manager,
		DistributionID:      state.Distribution.ID,
		DistributionVersion: state.Distribution.Version,
		UpdateCount:         len(selected),
		SecurityCount:       countSecurity(selected),
		KernelCount:         countKind(selected, domain.PackageUpdateKindKernel),
		DriverCount:         countKind(selected, domain.PackageUpdateKindDriver),
		RebootRequired:      selectedRequiresReboot(state, selected),
		DiskKnown:           state.Disk.Known,
		DiskFreeBytes:       state.Disk.FreeBytes,
		DiskTotalBytes:      state.Disk.TotalBytes,
		Truncated:           state.Truncated,
	}
	rebootRequired := summary.RebootRequired
	if rebootRequired {
		// A reboot-relevant update changes the host itself, not only a package row. Recording
		// the node in the frozen impact snapshot is the mapping Issue #25's existing risk rules
		// consume; it does not invent a second scale.
		impacted = append(impacted, domain.ImpactedResource{
			ResourceID: nodeID,
			Kind:       contract.ResourceKindNode,
			Confidence: contract.ImpactConfidenceActive,
			Path:       []domain.ResourceID{},
		})
	}
	sort.Slice(impacted, func(i, j int) bool {
		return impacted[i].ResourceID < impacted[j].ResourceID
	})

	parameters, err := StepParameters(state, selected)
	if err != nil {
		return UpgradePlan{}, err
	}
	step := PlanStep{
		StepID:        StepIDPackageBatch,
		Operation:     OperationPackageUpgrade,
		DependsOn:     []string{},
		FailurePolicy: contract.TaskStepFailurePolicyStopDependents,
		Parameters:    parameters,
	}
	return UpgradePlan{
		TaskType: TaskTypePackageUpgrade,
		Targets:  targets,
		Steps:    []PlanStep{step},
		Impact: domain.ImpactSnapshot{
			CapturedAt:           now.UTC(),
			DirectlyChanged:      impacted,
			IndirectlyAffected:   []domain.ImpactedResource{},
			BlockedRelationships: []domain.ResourceRelationship{},
		},
		Summary: summary,
	}, nil
}

// StepParameters builds the exact, derivable parameter set an approved package step binds.
//
// The Control Plane hashes raw values away; the Agent receives only the hash. Every value this
// function returns can therefore be recomputed from a fresh observation of the host and the
// plan's package targets. A candidate-version, repository, security-classification or package-kind
// change changes the batch digest, and a changed reboot signal changes the reboot flag; either
// makes the recomputed hash differ from the approval.
func StepParameters(state domain.PackageUpdateState, selected []domain.PackageUpdate) (map[string]any, error) {
	if err := state.Validate(); err != nil {
		return nil, err
	}
	normalized, err := domain.NormalizePackageUpdates(selected)
	if err != nil {
		return nil, err
	}
	if len(normalized) == 0 {
		return nil, ErrNoUpdates
	}
	if len(normalized) > domain.MaxPackagePlanTargets {
		return nil, fmt.Errorf("%w: %d selected, limit is %d",
			ErrTooManyUpdates, len(normalized), domain.MaxPackagePlanTargets)
	}
	digest, err := BatchDigest(normalized)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		ParameterBatchDigest:     digest,
		ParameterPackageCount:    len(normalized),
		ParameterSecurityCount:   countSecurity(normalized),
		ParameterKernelCount:     countKind(normalized, domain.PackageUpdateKindKernel),
		ParameterDriverCount:     countKind(normalized, domain.PackageUpdateKindDriver),
		ParameterRebootRequired:  selectedRequiresReboot(state, normalized),
		ParameterManager:         state.Manager,
		ParameterDistributionID:  state.Distribution.ID,
		ParameterDistributionVer: state.Distribution.Version,
	}, nil
}

// ValidateStepParameters checks the closed package-step parameter set and every value.
//
// The plan service calls it before the values are hashed and approved; the Agent calls the same
// rule after recomputing the set. One implementation keeps "the approved plan and the executed
// parameters agree" from depending on two slightly different readers.
func ValidateStepParameters(parameters map[string]any) error {
	if len(parameters) != len(packageUpgradeParameterNames) {
		return fmt.Errorf("%w: expected %d parameters, got %d",
			ErrParameterBinding, len(packageUpgradeParameterNames), len(parameters))
	}
	for _, name := range packageUpgradeParameterNames {
		if _, present := parameters[name]; !present {
			return fmt.Errorf("%w: missing parameter %q", ErrParameterBinding, name)
		}
	}
	for name := range parameters {
		known := false
		for _, declared := range packageUpgradeParameterNames {
			if name == declared {
				known = true
				break
			}
		}
		if !known {
			return fmt.Errorf("%w: undeclared parameter %q", ErrParameterBinding, name)
		}
	}
	digest, err := parameterString(parameters, ParameterBatchDigest)
	if err != nil {
		return err
	}
	if err := validateBatchDigest(digest); err != nil {
		return err
	}
	packageCount, err := parameterCount(parameters, ParameterPackageCount, 1, domain.MaxPackagePlanTargets)
	if err != nil {
		return err
	}
	for _, name := range []string{ParameterSecurityCount, ParameterKernelCount, ParameterDriverCount} {
		if _, err := parameterCount(parameters, name, 0, packageCount); err != nil {
			return err
		}
	}
	if _, ok := parameters[ParameterRebootRequired].(bool); !ok {
		return fmt.Errorf("%w: %s must be a boolean", ErrParameterBinding, ParameterRebootRequired)
	}
	manager, err := parameterString(parameters, ParameterManager)
	if err != nil {
		return err
	}
	if manager != "apt" && manager != "dnf" {
		return fmt.Errorf("%w: %s must be apt or dnf", ErrParameterBinding, ParameterManager)
	}
	for _, name := range []string{ParameterDistributionID, ParameterDistributionVer} {
		value, err := parameterString(parameters, name)
		if err != nil {
			return err
		}
		if len(value) > 64 {
			return fmt.Errorf("%w: %s exceeds 64 characters", ErrParameterBinding, name)
		}
		for _, char := range value {
			if char < 0x20 || char == 0x7f {
				return fmt.Errorf("%w: %s contains a control character", ErrParameterBinding, name)
			}
		}
	}
	if distribution, _ := parameters[ParameterDistributionID].(string); strings.TrimSpace(distribution) == "" {
		return fmt.Errorf("%w: %s is required", ErrParameterBinding, ParameterDistributionID)
	}
	return nil
}

// PackageTargetCount returns the declared package count after validating the parameter set.
func PackageTargetCount(parameters map[string]any) (int, error) {
	if err := ValidateStepParameters(parameters); err != nil {
		return 0, err
	}
	return parameterCount(parameters, ParameterPackageCount, 1, domain.MaxPackagePlanTargets)
}

// ValidateUpgradeTargets checks the target shape a package plan must have.
//
// One node plus exactly the package targets the parameter set declares. A plan with an extra
// target would authorize a package the count and digest do not bind; a missing target would leave
// a selected package unaddressable.
func ValidateUpgradeTargets(targets []domain.ResourceScope, parameters map[string]any) error {
	packageCount, err := PackageTargetCount(parameters)
	if err != nil {
		return err
	}
	nodeTargets := 0
	resourceIDs := make([]domain.ResourceID, 0, len(targets))
	seen := make(map[domain.ResourceID]struct{}, len(targets))
	for _, target := range targets {
		switch target.Type {
		case contract.ScopeTypeNode:
			nodeTargets++
			if strings.TrimSpace(target.ID) == "" {
				return errors.New("a package plan node target must have an id")
			}
		case contract.ScopeTypeResource:
			if strings.TrimSpace(target.ID) == "" {
				return errors.New("a package plan package target must have an id")
			}
			if _, duplicate := seen[target.ID]; duplicate {
				return fmt.Errorf("a package plan repeats target %s", target.ID)
			}
			seen[target.ID] = struct{}{}
			resourceIDs = append(resourceIDs, target.ID)
		case contract.ScopeTypeNodeGroup, contract.ScopeTypeInstance:
			return errors.New("a package plan must name one concrete node, not a group or instance scope")
		default:
			return fmt.Errorf("a package plan contains an undeclared target scope %q", target.Type)
		}
	}
	if nodeTargets != 1 {
		return errors.New("a package plan must name exactly one node target")
	}
	if len(resourceIDs) != packageCount {
		return fmt.Errorf("a package plan declares %d packages but names %d package targets",
			packageCount, len(resourceIDs))
	}
	return nil
}

// ResolveTargetsByID maps the plan's stable package resource IDs onto the Agent's current
// observation and returns the exact updates the approval covers.
//
// The mapping is by derived identity, never by position or display name, so a reordered plan or a
// package whose display name changed cannot redirect the upgrade. Every target must resolve; an
// unobserved target is a refusal rather than a partial batch.
func ResolveTargetsByID(nodeID domain.NodeID, updates []domain.PackageUpdate, targetIDs []domain.ResourceID) ([]domain.PackageUpdate, error) {
	if strings.TrimSpace(nodeID) == "" {
		return nil, errors.New("a node id is required")
	}
	if len(targetIDs) == 0 {
		return nil, errors.New("at least one package target is required")
	}
	normalized, err := domain.NormalizePackageUpdates(updates)
	if err != nil {
		return nil, err
	}
	byID := make(map[domain.ResourceID]domain.PackageUpdate, len(normalized))
	for _, update := range normalized {
		id := PackageResourceID(nodeID, update.Name, update.Architecture)
		if _, duplicate := byID[id]; duplicate {
			return nil, fmt.Errorf("%w: package identity %s is not unique", ErrUnknownTarget, id)
		}
		byID[id] = update
	}
	seen := make(map[domain.ResourceID]struct{}, len(targetIDs))
	selected := make([]domain.PackageUpdate, 0, len(targetIDs))
	for _, targetID := range targetIDs {
		if _, duplicate := seen[targetID]; duplicate {
			return nil, fmt.Errorf("%w: target %s is repeated", ErrUnknownTarget, targetID)
		}
		seen[targetID] = struct{}{}
		update, found := byID[targetID]
		if !found {
			return nil, fmt.Errorf("%w: %s", ErrUnknownTarget, targetID)
		}
		selected = append(selected, update)
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].Key() < selected[j].Key() })
	return selected, nil
}

// RegisterTaskSchema declares the package step's required parameter names to the Task Engine.
//
// The values are validated by ValidateStepParameters in the plan service and recomputed by the
// Agent; this registration makes the claim refuse a task that lost the hash's declared shape.
func RegisterTaskSchema() {
	domain.RegisterStepOperationSchema(domain.StepOperationSchema{
		Operation:          OperationPackageUpgrade,
		RequiredParameters: []string{ParameterBatchDigest, ParameterPackageCount},
		MaxParameters:      len(packageUpgradeParameterNames),
	})
}

// countSecurity counts security-classified updates.
func countSecurity(updates []domain.PackageUpdate) int {
	count := 0
	for _, update := range updates {
		if update.Security {
			count++
		}
	}
	return count
}

// countKind counts one bounded package kind.
func countKind(updates []domain.PackageUpdate, kind domain.PackageUpdateKind) int {
	count := 0
	for _, update := range updates {
		if update.Kind == kind {
			count++
		}
	}
	return count
}

// selectedRequiresReboot reports the reboot signal for the selected batch.
//
// The host's own marker is authoritative. A kernel, driver or firmware update inside the approved
// batch is reboot-relevant even when the distribution does not create a marker file yet; an
// unrelated update outside the batch does not change what this plan selected.
func selectedRequiresReboot(state domain.PackageUpdateState, selected []domain.PackageUpdate) bool {
	if state.RebootRequired {
		return true
	}
	return countKind(selected, domain.PackageUpdateKindKernel) > 0 ||
		countKind(selected, domain.PackageUpdateKindDriver) > 0 ||
		countKind(selected, domain.PackageUpdateKindFirmware) > 0
}

// parameterString reads a required string parameter without accepting a silently coerced value.
func parameterString(parameters map[string]any, name string) (string, error) {
	value, ok := parameters[name].(string)
	if !ok {
		return "", fmt.Errorf("%w: %s must be a string", ErrParameterBinding, name)
	}
	return value, nil
}

// parameterCount reads a bounded integral parameter.
//
// The REST layer decodes JSON numbers as float64 while an in-process caller may supply int; both
// must produce the same binding, so the reader accepts any integral representation and refuses a
// fraction, NaN or a value outside the declared range.
func parameterCount(parameters map[string]any, name string, lower, upper int) (int, error) {
	raw, present := parameters[name]
	if !present {
		return 0, fmt.Errorf("%w: missing parameter %q", ErrParameterBinding, name)
	}
	value := 0
	switch typed := raw.(type) {
	case int:
		value = typed
	case int32:
		value = int(typed)
	case int64:
		if typed < math.MinInt32 || typed > math.MaxInt32 {
			return 0, fmt.Errorf("%w: %s is out of range", ErrParameterBinding, name)
		}
		value = int(typed)
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) || typed != math.Trunc(typed) {
			return 0, fmt.Errorf("%w: %s must be an integer", ErrParameterBinding, name)
		}
		if typed < math.MinInt32 || typed > math.MaxInt32 {
			return 0, fmt.Errorf("%w: %s is out of range", ErrParameterBinding, name)
		}
		value = int(typed)
	case json.Number:
		parsed, err := typed.Int64()
		if err != nil {
			return 0, fmt.Errorf("%w: %s must be an integer", ErrParameterBinding, name)
		}
		value = int(parsed)
	default:
		return 0, fmt.Errorf("%w: %s must be an integer", ErrParameterBinding, name)
	}
	if value < lower || value > upper {
		return 0, fmt.Errorf("%w: %s must be between %d and %d", ErrParameterBinding, name, lower, upper)
	}
	return value, nil
}

// validateBatchDigest checks the canonical `sha256:<64 lowercase hex>` shape.
func validateBatchDigest(digest string) error {
	const prefix = "sha256:"
	if !strings.HasPrefix(digest, prefix) || len(digest) != len(prefix)+64 {
		return fmt.Errorf("%w: %s is not a sha256 digest", ErrParameterBinding, ParameterBatchDigest)
	}
	if _, err := hex.DecodeString(digest[len(prefix):]); err != nil {
		return fmt.Errorf("%w: %s is not lowercase hexadecimal", ErrParameterBinding, ParameterBatchDigest)
	}
	return nil
}

// selectUpdates applies the request filters and returns a deterministic list.
func selectUpdates(updates []domain.PackageUpdate, options UpgradeOptions) ([]domain.PackageUpdate, error) {
	requested := make(map[string]struct{}, len(options.PackageNames))
	for _, raw := range options.PackageNames {
		name := strings.TrimSpace(raw)
		if name == "" {
			return nil, errors.New("a requested package name must not be empty")
		}
		requested[name] = struct{}{}
	}
	selected := make([]domain.PackageUpdate, 0, len(updates))
	found := make(map[string]struct{}, len(requested))
	for _, update := range updates {
		if options.SecurityOnly && !update.Security {
			continue
		}
		if len(requested) > 0 {
			if _, ok := requested[update.Name]; !ok {
				continue
			}
			found[update.Name] = struct{}{}
		}
		selected = append(selected, update)
	}
	for name := range requested {
		if _, ok := found[name]; !ok {
			return nil, fmt.Errorf("%w: %s", ErrUnknownPackage, name)
		}
	}
	sort.Slice(selected, func(i, j int) bool {
		return selected[i].Key() < selected[j].Key()
	})
	return selected, nil
}

// BatchDigest is the canonical digest of the exact package set and versions a step binds.
//
// The Agent executing the plan recomputes this value from its current detection. A changed
// candidate version, repository, security classification or package kind therefore produces a
// different digest and the step's parameter hash no longer matches the approved plan.
func BatchDigest(updates []domain.PackageUpdate) (string, error) {
	normalized, err := domain.NormalizePackageUpdates(updates)
	if err != nil {
		return "", err
	}
	var builder strings.Builder
	for _, update := range normalized {
		fmt.Fprintf(&builder, "%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%t\x00%s\n",
			update.Name,
			update.Architecture,
			update.CurrentVersion,
			update.CandidateVersion,
			update.Repository,
			update.SecuritySource,
			update.Security,
			update.Kind,
		)
	}
	sum := sha256.Sum256([]byte(builder.String()))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// PackageResourceID is the stable Resource identity of one package on one node.
//
// The identity is a name-based UUID over the node, package name and architecture, so a package
// keeps its ID across restarts and rediscoveries while the same package name on two nodes is two
// resources. It follows Issue #40's rule that a display name is metadata and identity is stable.
func PackageResourceID(nodeID domain.NodeID, name, architecture string) domain.ResourceID {
	return stableUUID("fleetops:package:" + nodeID + ":" + name + ":" + architecture)
}

// stableUUID derives a name-based UUID from a stable input.
//
// The version and variant bits are set so the value is a well-formed UUID the contract accepts.
func stableUUID(name string) domain.ResourceID {
	sum := sha256.Sum256([]byte(name))
	var raw [16]byte
	copy(raw[:], sum[:16])
	raw[6] = (raw[6] & 0x0f) | 0x50
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x",
		raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}

// ClassifyPackage maps a package name onto the bounded risk-relevant kind.
//
// The heuristic is deliberately small and documented. It never changes a risk level by itself:
// the kind travels in the impact snapshot and step parameters, and Issue #25's existing rules
// decide the level. Unknown names are ordinary applications, which is the conservative default
// because a kernel or driver name that is not recognised is still high risk through the
// `package.upgrade` operation class.
func ClassifyPackage(name string) domain.PackageUpdateKind {
	lowered := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.Contains(lowered, "firmware"), strings.Contains(lowered, "microcode"):
		return domain.PackageUpdateKindFirmware
	case strings.Contains(lowered, "linux-image"),
		strings.Contains(lowered, "linux-headers"),
		strings.Contains(lowered, "linux-modules"),
		strings.Contains(lowered, "linux-generic"),
		strings.Contains(lowered, "linux-virtual"),
		strings.Contains(lowered, "kernel-core"),
		strings.Contains(lowered, "kernel-modules"),
		strings.Contains(lowered, "kernel-devel"),
		strings.Contains(lowered, "kernel-default"),
		strings.Contains(lowered, "kernel-generic"),
		strings.Contains(lowered, "kernel-rt"):
		return domain.PackageUpdateKindKernel
	case strings.Contains(lowered, "nvidia"),
		strings.Contains(lowered, "xorg-video"),
		strings.Contains(lowered, "xserver-xorg-video"),
		strings.Contains(lowered, "amdgpu"),
		strings.Contains(lowered, "radeon"),
		strings.Contains(lowered, "nouveau"),
		strings.Contains(lowered, "i915"),
		strings.Contains(lowered, "broadcom"),
		strings.Contains(lowered, "wireless"),
		strings.Contains(lowered, "dkms"),
		strings.Contains(lowered, "kmod"):
		return domain.PackageUpdateKindDriver
	case strings.HasPrefix(lowered, "lib"),
		strings.Contains(lowered, "-libs"),
		strings.Contains(lowered, "-devel"),
		strings.Contains(lowered, "-dev"):
		return domain.PackageUpdateKindLibrary
	default:
		return domain.PackageUpdateKindApplication
	}
}

// SecurityFromRepository reports whether a repository id carries the documented security marker.
//
// apt exposes a separate `-security` suite, and several dnf distributions use a `security`
// repository id. RHEL-family security advisories are not distinguishable by repository id, so the
// adapter additionally consults updateinfo when it is available and records the evidence in
// `security_source`.
func SecurityFromRepository(repository string) bool {
	return strings.Contains(strings.ToLower(repository), "security")
}

// validateDetail checks the stable reason code.
func validateDetail(detail string) error {
	if detail == "" || len(detail) > 64 {
		return errors.New("a package detail of 1-64 characters is required")
	}
	if detail != strings.TrimSpace(detail) {
		return fmt.Errorf("package detail %q has surrounding whitespace", detail)
	}
	for _, char := range detail {
		switch {
		case char >= 'a' && char <= 'z',
			char >= '0' && char <= '9',
			char == '_', char == '-':
		default:
			return fmt.Errorf("package detail %q is not a stable machine code", detail)
		}
	}
	return nil
}
