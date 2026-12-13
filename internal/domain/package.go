package domain

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Linux package update detection and upgrade planning (Issue #24).
//
// The types here are shared by the Agent and the Control Plane. The Agent observes a host and
// reports an untrusted snapshot; the Control Plane validates that snapshot, projects the current
// state and turns it into a #25 plan. Keeping the shape in the domain means the two sides cannot
// disagree about a package name, a version bound or an availability state.
//
// A snapshot is not a promise that an update still exists. It is evidence with an observation
// instant, and the plan builder refuses a snapshot that is too old instead of approving stale
// package versions.

// PackageAvailability is the observable availability of the package-manager capability.
//
// It reuses the same four conditions as every other host collector (available, unavailable,
// restricted, permission_denied) plus failed as the catch-all. A package manager that is locked
// is a failed query with the stable detail `package_manager_locked`, not a fifth state: a lock is
// transient and does not change whether the capability exists.
type PackageAvailability string

// Declared package availability states. They are stable machine values, never localized.
const (
	// PackageAvailabilityAvailable means the host answered and the update list is complete.
	PackageAvailabilityAvailable PackageAvailability = "available"
	// PackageAvailabilityUnavailable means the host has no supported package manager.
	PackageAvailabilityUnavailable PackageAvailability = "unavailable"
	// PackageAvailabilityRestricted means the manager exists but this environment confines it.
	PackageAvailabilityRestricted PackageAvailability = "restricted"
	// PackageAvailabilityPermissionDenied means the host refused the Agent's account.
	PackageAvailabilityPermissionDenied PackageAvailability = "permission_denied"
	// PackageAvailabilityFailed means the manager exists but the query failed.
	PackageAvailabilityFailed PackageAvailability = "failed"
)

// IsKnownPackageAvailability reports whether the value is a declared state.
func IsKnownPackageAvailability(state PackageAvailability) bool {
	switch state {
	case PackageAvailabilityAvailable, PackageAvailabilityUnavailable,
		PackageAvailabilityRestricted, PackageAvailabilityPermissionDenied,
		PackageAvailabilityFailed:
		return true
	default:
		return false
	}
}

// PackageUpdateKind is the risk-relevant class of one updated package.
//
// The classification is a bounded, name-based heuristic owned by Issue #24. It exists so a plan
// can mark a kernel, driver or firmware change without inventing a second risk scale: the class
// becomes an impact and parameter fact, and #25's existing risk rules decide the level.
type PackageUpdateKind string

// Declared package update kinds.
const (
	// PackageUpdateKindKernel is a kernel image, module or header package.
	PackageUpdateKindKernel PackageUpdateKind = "kernel"
	// PackageUpdateKindDriver is a driver, GPU, wireless or DKMS package.
	PackageUpdateKindDriver PackageUpdateKind = "driver"
	// PackageUpdateKindFirmware is a firmware or microcode package.
	PackageUpdateKindFirmware PackageUpdateKind = "firmware"
	// PackageUpdateKindLibrary is a shared library or development package.
	PackageUpdateKindLibrary PackageUpdateKind = "library"
	// PackageUpdateKindApplication is an ordinary application package.
	PackageUpdateKindApplication PackageUpdateKind = "application"
)

// IsKnownPackageUpdateKind reports whether the value is a declared kind.
func IsKnownPackageUpdateKind(kind PackageUpdateKind) bool {
	switch kind {
	case PackageUpdateKindKernel, PackageUpdateKindDriver, PackageUpdateKindFirmware,
		PackageUpdateKindLibrary, PackageUpdateKindApplication:
		return true
	default:
		return false
	}
}

// PackageUpdate is one available upgrade from the host's package manager.
//
// Only the fields an approval and a plan need are carried. The package manager's raw output is
// never stored: it is untrusted external text, can be unbounded and may contain repository
// credentials. The parser keeps these typed values and drops everything else.
type PackageUpdate struct {
	// Name is the package name.
	Name string
	// Architecture is the package architecture, or empty when the manager does not print one.
	Architecture string
	// CurrentVersion is the installed version.
	CurrentVersion string
	// CandidateVersion is the version the manager would install.
	CandidateVersion string
	// Repository is the source repository identifier as reported, for example
	// `Ubuntu:22.04/jammy-security` or `baseos`. It is evidence, not a URL.
	Repository string
	// Security reports that the update is classified as a security update.
	Security bool
	// SecuritySource is the evidence for Security: `repository`, `advisory` or `none`.
	//
	// A repository-name classifier is a documented heuristic, not proof. Recording the source
	// lets a reviewer see when a `security` label came from a repository id rather than from an
	// advisory database.
	SecuritySource string
	// Kind is the bounded risk-relevant class of the package.
	Kind PackageUpdateKind
}

// PackageUpdateKey is the stable identity of one package on one architecture.
func (u PackageUpdate) Key() string {
	return u.Name + "\x00" + u.Architecture
}

// Validate checks the bounds the Control Plane and the plan builder rely on.
func (u PackageUpdate) Validate() error {
	if err := validatePackageText("package name", u.Name, 1, maxPackageNameLength); err != nil {
		return err
	}
	if err := validatePackageText("package architecture", u.Architecture, 0, maxPackageArchitectureLength); err != nil {
		return err
	}
	if err := validatePackageText("current version", u.CurrentVersion, 1, maxPackageVersionLength); err != nil {
		return err
	}
	if err := validatePackageText("candidate version", u.CandidateVersion, 1, maxPackageVersionLength); err != nil {
		return err
	}
	if err := validatePackageText("repository", u.Repository, 0, maxPackageRepositoryLength); err != nil {
		return err
	}
	switch u.SecuritySource {
	case "", "repository", "advisory", "none":
	default:
		return fmt.Errorf("undeclared security source %q", u.SecuritySource)
	}
	if !IsKnownPackageUpdateKind(u.Kind) {
		return fmt.Errorf("undeclared package update kind %q", u.Kind)
	}
	return nil
}

// PackageDistribution is the host distribution identity used to choose a package manager.
type PackageDistribution struct {
	// ID is the os-release ID, for example `ubuntu` or `rocky`.
	ID string
	// Version is the os-release VERSION_ID, or empty when the host omits it.
	Version string
	// Like is the os-release ID_LIKE list, deduplicated and sorted.
	Like []string
}

// Validate checks the bounded distribution values.
func (d PackageDistribution) Validate() error {
	if err := validatePackageText("distribution id", d.ID, 0, maxPackageDistributionLength); err != nil {
		return err
	}
	if err := validatePackageText("distribution version", d.Version, 0, maxPackageDistributionLength); err != nil {
		return err
	}
	if len(d.Like) > maxPackageDistributionLike {
		return fmt.Errorf("distribution id_like has %d entries, limit is %d", len(d.Like), maxPackageDistributionLike)
	}
	seen := make(map[string]struct{}, len(d.Like))
	for _, value := range d.Like {
		if err := validatePackageText("distribution id_like entry", value, 1, maxPackageDistributionLength); err != nil {
			return err
		}
		if _, duplicate := seen[value]; duplicate {
			return fmt.Errorf("distribution id_like contains duplicate %q", value)
		}
		seen[value] = struct{}{}
	}
	return nil
}

// PackageDisk is the free-space evidence for the package manager's target filesystem.
//
// Zero bytes with Known false means the Agent could not read the filesystem. That is different
// from a full filesystem and must not be read as "no space".
type PackageDisk struct {
	// Known reports whether the values were observed.
	Known bool
	// Path is the filesystem path that was inspected.
	Path string
	// FreeBytes is the available capacity in bytes.
	FreeBytes uint64
	// TotalBytes is the total capacity in bytes.
	TotalBytes uint64
}

// Validate checks the disk evidence shape.
func (d PackageDisk) Validate() error {
	if !d.Known {
		if d.FreeBytes != 0 || d.TotalBytes != 0 {
			return errors.New("an unknown disk usage must not carry byte values")
		}
		return nil
	}
	if err := validatePackageText("disk path", d.Path, 1, maxPackageDiskPathLength); err != nil {
		return err
	}
	if d.TotalBytes > 0 && d.FreeBytes > d.TotalBytes {
		return errors.New("disk free bytes cannot exceed total bytes")
	}
	return nil
}

// PackageUpdateState is one current package-update observation for one node.
//
// The Control Plane stores this as its projection of the last accepted
// `package.updates_detected` event. History stays in the event stream; this is the read-optimised
// current state a plan is generated from.
type PackageUpdateState struct {
	// NodeID owns the observation.
	NodeID NodeID
	// Manager is `apt`, `dnf` or `unsupported`.
	Manager string
	// Distribution is the os-release identity.
	Distribution PackageDistribution
	// Supported reports whether the distribution is in the supported set. An unsupported
	// distribution may still be detected, but it may never produce an upgrade plan.
	Supported bool
	// State is the availability of the detection.
	State PackageAvailability
	// Detail is a stable machine reason, never localized prose.
	Detail string
	// CollectedAt is when the Agent observed the host.
	CollectedAt Timestamp
	// ReceivedAt is when the Control Plane accepted the report.
	ReceivedAt Timestamp
	// Updates are the available upgrades, sorted by name then architecture.
	Updates []PackageUpdate
	// RebootRequired reports the host's reboot-required signal.
	RebootRequired bool
	// RebootRequiredSource is the evidence, for example `reboot_required_file`.
	RebootRequiredSource string
	// Disk is the free-space evidence.
	Disk PackageDisk
	// MetadataCacheOnly reports that detection used the local metadata cache and never
	// refreshed it, so an old cache can produce an old answer.
	MetadataCacheOnly bool
	// Truncated reports that the update list hit the collector's bound.
	Truncated bool
}

// Validate checks every invariant a stored projection must satisfy.
func (s PackageUpdateState) Validate() error {
	if strings.TrimSpace(s.NodeID) == "" {
		return errors.New("package state requires a node id")
	}
	switch s.Manager {
	case "apt", "dnf", "unsupported":
	default:
		return fmt.Errorf("undeclared package manager %q", s.Manager)
	}
	if err := s.Distribution.Validate(); err != nil {
		return err
	}
	if !IsKnownPackageAvailability(s.State) {
		return fmt.Errorf("undeclared package availability %q", s.State)
	}
	if err := validatePackageText("package detail", s.Detail, 1, maxPackageDetailLength); err != nil {
		return err
	}
	if s.CollectedAt.IsZero() {
		return errors.New("package state requires a collected_at instant")
	}
	if s.ReceivedAt.IsZero() {
		return errors.New("package state requires a received_at instant")
	}
	if s.CollectedAt.After(s.ReceivedAt.Add(maxPackageClockSkew)) {
		return errors.New("package state collected_at is in the future")
	}
	if err := s.Disk.Validate(); err != nil {
		return err
	}
	if err := validatePackageText("reboot source", s.RebootRequiredSource, 0, maxPackageDetailLength); err != nil {
		return err
	}
	if s.State != PackageAvailabilityAvailable && len(s.Updates) != 0 {
		// "we could not ask" is not "there are no updates"; carrying a list with a failed
		// state would let a caller publish a partial answer as a complete one.
		return errors.New("a non-available package state must not carry updates")
	}
	if len(s.Updates) > MaxPackageUpdates {
		return fmt.Errorf("package state has %d updates, limit is %d", len(s.Updates), MaxPackageUpdates)
	}
	seen := make(map[string]struct{}, len(s.Updates))
	previous := ""
	for index, update := range s.Updates {
		if err := update.Validate(); err != nil {
			return fmt.Errorf("update %d: %w", index, err)
		}
		key := update.Key()
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("update %d duplicates package %q", index, update.Name)
		}
		seen[key] = struct{}{}
		if previous != "" && key < previous {
			return fmt.Errorf("update %d is out of order", index)
		}
		previous = key
	}
	return nil
}

// SecurityCount returns the number of updates classified as security updates.
func (s PackageUpdateState) SecurityCount() int {
	count := 0
	for _, update := range s.Updates {
		if update.Security {
			count++
		}
	}
	return count
}

// KernelCount returns the number of kernel updates.
func (s PackageUpdateState) KernelCount() int { return s.countKind(PackageUpdateKindKernel) }

// DriverCount returns the number of driver updates.
func (s PackageUpdateState) DriverCount() int { return s.countKind(PackageUpdateKindDriver) }

// FirmwareCount returns the number of firmware updates.
func (s PackageUpdateState) FirmwareCount() int { return s.countKind(PackageUpdateKindFirmware) }

// RequiresReboot reports whether the host signal or the update set implies a reboot.
//
// A kernel, driver or firmware update is treated as reboot-relevant. The host's own
// reboot-required signal remains authoritative: a distribution that does not create the file
// still reports a kernel update here.
func (s PackageUpdateState) RequiresReboot() bool {
	if s.RebootRequired {
		return true
	}
	return s.KernelCount() > 0 || s.DriverCount() > 0 || s.FirmwareCount() > 0
}

func (s PackageUpdateState) countKind(kind PackageUpdateKind) int {
	count := 0
	for _, update := range s.Updates {
		if update.Kind == kind {
			count++
		}
	}
	return count
}

// NormalizePackageUpdates validates, de-duplicates and sorts an update list.
//
// A duplicate package on the same architecture is a malformed answer, not something to merge:
// the two rows could name different candidate versions, and choosing one would silently decide
// which version is approved. The caller reports the cycle as failed instead.
func NormalizePackageUpdates(updates []PackageUpdate) ([]PackageUpdate, error) {
	normalized := make([]PackageUpdate, 0, len(updates))
	seen := make(map[string]struct{}, len(updates))
	for index, update := range updates {
		update.Name = strings.TrimSpace(update.Name)
		update.Architecture = strings.TrimSpace(update.Architecture)
		update.CurrentVersion = strings.TrimSpace(update.CurrentVersion)
		update.CandidateVersion = strings.TrimSpace(update.CandidateVersion)
		update.Repository = strings.TrimSpace(update.Repository)
		update.SecuritySource = strings.TrimSpace(update.SecuritySource)
		if update.SecuritySource == "" {
			if update.Security {
				update.SecuritySource = "repository"
			} else {
				update.SecuritySource = "none"
			}
		}
		if update.Kind == "" {
			update.Kind = PackageUpdateKindApplication
		}
		if err := update.Validate(); err != nil {
			return nil, fmt.Errorf("update %d: %w", index, err)
		}
		if _, duplicate := seen[update.Key()]; duplicate {
			return nil, fmt.Errorf("update %d duplicates package %q", index, update.Name)
		}
		seen[update.Key()] = struct{}{}
		normalized = append(normalized, update)
	}
	sort.Slice(normalized, func(i, j int) bool {
		return normalized[i].Key() < normalized[j].Key()
	})
	return normalized, nil
}

// Package update bounds. They mirror the collector, the event payload and the plan limits so a
// value accepted by one layer cannot be rejected by the next for a different reason.
const (
	// MaxPackageUpdates bounds one snapshot before the plan's target bound applies.
	MaxPackageUpdates = 2000
	// MaxPackagePlanTargets bounds the packages one plan may carry. The task contract allows
	// 500 targets; one is the node, so at most 499 packages fit.
	MaxPackagePlanTargets = 499
	// maxPackageNameLength bounds one package name.
	maxPackageNameLength = 200
	// maxPackageArchitectureLength bounds one architecture string.
	maxPackageArchitectureLength = 64
	// maxPackageVersionLength bounds one version string.
	maxPackageVersionLength = 256
	// maxPackageRepositoryLength bounds one repository identifier.
	maxPackageRepositoryLength = 256
	// maxPackageDistributionLength bounds one os-release field.
	maxPackageDistributionLength = 64
	// maxPackageDistributionLike bounds the ID_LIKE list.
	maxPackageDistributionLike = 8
	// maxPackageDetailLength bounds a stable detail code.
	maxPackageDetailLength = 64
	// maxPackageDiskPathLength bounds the inspected filesystem path.
	maxPackageDiskPathLength = 1024
	// maxPackageClockSkew is how far in the future an Agent observation may be.
	maxPackageClockSkew = 5 * time.Minute
)

// validatePackageText checks a bounded, printable UTF-8 string.
//
// Package names, versions and repository ids are external text. Control characters are refused
// because they make logs and audit detail ambiguous, and a leading or trailing space is trimmed
// by the caller before validation.
func validatePackageText(field, value string, minLength, maxLength int) error {
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	if len(value) < minLength {
		return fmt.Errorf("%s must be at least %d characters", field, minLength)
	}
	if len(value) > maxLength {
		return fmt.Errorf("%s exceeds %d characters", field, maxLength)
	}
	for _, char := range value {
		if char < 0x20 || char == 0x7f {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}
