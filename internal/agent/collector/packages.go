// Package collector implements the Agent's read-only Linux package-update collector (Issue #24).
//
// The collector never runs a package manager itself: the host adapter owns the fixed argv, the
// timeout and the output bound, and the collector maps its answer onto contract-shaped state. A
// host condition (no supported manager, a lock, a permission refusal, a timeout) is reported as
// an availability state, not as a loop failure, because retrying a permanent condition every
// cadence would make a healthy Agent look broken.
package collector

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/packages"
)

// Package update collection defaults.
const (
	// DefaultPackageLimit bounds one detection cycle.
	DefaultPackageLimit = 500
	// MaxPackageLimit is the hard ceiling a registration can request.
	MaxPackageLimit = domain.MaxPackageUpdates
)

// PackageInventory is one package-update collection cycle.
//
// Updates is meaningful only when State is available. A failed query returns no updates because
// the answer is unknown, not because the host has none; "could not ask" must never be published
// as "no updates".
type PackageInventory struct {
	// State is the observable availability.
	State adapters.CapabilityState
	// Detail is a stable machine reason, never raw command output.
	Detail string
	// CollectedAt is when the Agent ran the collection.
	CollectedAt time.Time
	// Manager is `apt`, `dnf` or `unsupported`.
	Manager string
	// Distribution is the os-release identity.
	Distribution domain.PackageDistribution
	// Supported reports whether the distribution may produce an upgrade plan.
	Supported bool
	// Updates are the available upgrades, sorted by package name and architecture.
	Updates []domain.PackageUpdate
	// RebootRequired reports the host's reboot-required signal.
	RebootRequired bool
	// RebootRequiredSource is the signal's evidence.
	RebootRequiredSource string
	// Disk is the free-space evidence.
	Disk domain.PackageDisk
	// MetadataCacheOnly reports that detection used the local metadata cache only.
	MetadataCacheOnly bool
	// Truncated reports that the update list hit the collector's bound.
	Truncated bool
}

// Available reports whether the inventory can be trusted as a complete answer.
func (i PackageInventory) Available() bool {
	return i.State == adapters.CapabilityStateAvailable
}

// Empty reports whether an available collection found no update.
//
// It is deliberately false for a non-available state: a lock, a missing manager and a failed
// query all mean "we could not ask", which is not "there are none".
func (i PackageInventory) Empty() bool {
	return i.Available() && len(i.Updates) == 0
}

// PackageCollector collects the available package updates.
type PackageCollector struct {
	updates adapters.PackageManager
	limit   int
	now     func() time.Time
}

// PackageConfig configures a PackageCollector.
type PackageConfig struct {
	// Updates is the read-only adapter. It is required.
	Updates adapters.PackageManager
	// Limit caps one cycle. Zero uses DefaultPackageLimit; a value above MaxPackageLimit is
	// clamped, because the contract and the plan target bound both cap the useful size.
	Limit int
	// Now supplies the collection instant. A nil function uses the system clock.
	Now func() time.Time
}

// NewPackageCollector validates the configuration.
func NewPackageCollector(config PackageConfig) (*PackageCollector, error) {
	if config.Updates == nil {
		return nil, errors.New("package collector requires an adapter")
	}
	limit := config.Limit
	if limit <= 0 {
		limit = DefaultPackageLimit
	}
	if limit > MaxPackageLimit {
		limit = MaxPackageLimit
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &PackageCollector{updates: config.Updates, limit: limit, now: now}, nil
}

// Collect performs one bounded detection cycle.
//
// It never returns an error for a host condition: the availability state is the result. Only a
// cancelled context is returned as an error, because the caller asked to stop and must not
// receive a fabricated availability report.
func (c *PackageCollector) Collect(ctx context.Context) (PackageInventory, error) {
	now := c.now().UTC()
	if err := ctx.Err(); err != nil {
		return PackageInventory{}, err
	}
	snapshot, err := c.updates.DetectUpdates(ctx, c.limit)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return PackageInventory{}, ctxErr
		}
		manager := strings.TrimSpace(snapshot.Manager)
		if manager == "" {
			manager = "unsupported"
		}
		return PackageInventory{
			State:                adapters.ClassifyCapabilityState(err),
			Detail:               packageDetail(err),
			CollectedAt:          now,
			Manager:              manager,
			Distribution:         domainDistribution(snapshot.Distribution),
			Supported:            snapshot.Supported,
			RebootRequired:       snapshot.RebootRequired,
			RebootRequiredSource: strings.TrimSpace(snapshot.RebootRequiredSource),
			Disk:                 domainDisk(snapshot.Disk),
			MetadataCacheOnly:    snapshot.MetadataCacheOnly,
			Truncated:            snapshot.Truncated,
			Updates:              nil,
		}, nil
	}

	manager := strings.TrimSpace(snapshot.Manager)
	switch manager {
	case "apt", "dnf", "unsupported":
	case "":
		return failedPackageInventory(now, snapshot, "package_manager_unknown"), nil
	default:
		return failedPackageInventory(now, snapshot, "package_manager_unknown"), nil
	}

	updates, normalizeErr := normalizeUpdates(snapshot.Updates, c.limit)
	if normalizeErr != nil {
		// The adapter returned structurally invalid data. That is a host-data result, not a
		// loop failure, so the cycle reports a failed state and keeps the scheduler running.
		//nolint:nilerr // a malformed host answer is reported as the cycle's state
		return failedPackageInventory(now, snapshot, "invalid_package_update"), nil
	}
	truncated := snapshot.Truncated || len(updates) < len(snapshot.Updates)
	detail := "collected"
	if !snapshot.Supported {
		// Detection is allowed on an unknown or experimental distribution; an upgrade plan is
		// not. The state stays available so the observed updates remain readable, while the
		// stable detail tells the Control Plane why no plan may be generated.
		detail = "unsupported_distribution"
	}
	return PackageInventory{
		State:                adapters.CapabilityStateAvailable,
		Detail:               detail,
		CollectedAt:          now,
		Manager:              manager,
		Distribution:         domainDistribution(snapshot.Distribution),
		Supported:            snapshot.Supported,
		Updates:              updates,
		RebootRequired:       snapshot.RebootRequired,
		RebootRequiredSource: strings.TrimSpace(snapshot.RebootRequiredSource),
		Disk:                 domainDisk(snapshot.Disk),
		MetadataCacheOnly:    snapshot.MetadataCacheOnly,
		Truncated:            truncated,
	}, nil
}

// failedPackageInventory reports a cycle whose adapter answer is structurally invalid.
func failedPackageInventory(now time.Time, snapshot adapters.PackageSnapshot, detail string) PackageInventory {
	manager := strings.TrimSpace(snapshot.Manager)
	if manager == "" {
		manager = "unsupported"
	}
	return PackageInventory{
		State:                adapters.CapabilityStateFailed,
		Detail:               detail,
		CollectedAt:          now,
		Manager:              manager,
		Distribution:         domainDistribution(snapshot.Distribution),
		Supported:            snapshot.Supported,
		RebootRequired:       snapshot.RebootRequired,
		RebootRequiredSource: strings.TrimSpace(snapshot.RebootRequiredSource),
		Disk:                 domainDisk(snapshot.Disk),
		MetadataCacheOnly:    snapshot.MetadataCacheOnly,
		Truncated:            snapshot.Truncated,
		Updates:              nil,
	}
}

// KernelCount returns the number of kernel updates.
func (i PackageInventory) KernelCount() int { return i.countKind(domain.PackageUpdateKindKernel) }

// DriverCount returns the number of driver updates.
func (i PackageInventory) DriverCount() int { return i.countKind(domain.PackageUpdateKindDriver) }

// FirmwareCount returns the number of firmware updates.
func (i PackageInventory) FirmwareCount() int { return i.countKind(domain.PackageUpdateKindFirmware) }

// RequiresReboot reports whether the host signal or a reboot-relevant update implies a reboot.
func (i PackageInventory) RequiresReboot() bool {
	if i.RebootRequired {
		return true
	}
	return i.KernelCount() > 0 || i.DriverCount() > 0 || i.FirmwareCount() > 0
}

func (i PackageInventory) countKind(kind domain.PackageUpdateKind) int {
	count := 0
	for _, update := range i.Updates {
		if update.Kind == kind {
			count++
		}
	}
	return count
}

// Resources maps the inventory onto contract Resource records.
//
// Every available update becomes one `package` resource with a stable identity and the package
// name as its display name. A non-available collection contributes nothing: an empty list would
// claim the node has no updates when the truth is that it could not be asked.
func (i PackageInventory) Resources(nodeID domain.NodeID, batchObservedAt time.Time) []domain.Resource {
	if !i.Available() {
		return nil
	}
	observedAt := i.CollectedAt
	if observedAt.IsZero() {
		observedAt = batchObservedAt
	}
	resources := make([]domain.Resource, 0, len(i.Updates))
	for _, update := range i.Updates {
		resources = append(resources, domain.Resource{
			ID:          packages.PackageResourceID(nodeID, update.Name, update.Architecture),
			Kind:        contract.ResourceKindPackage,
			NodeID:      &nodeID,
			DisplayName: update.Name,
			Visibility:  contract.ResourceVisibilityActive,
			Provenance: domain.ResourceProvenance{
				Source:     contract.RelationshipSourceAgentDiscovery,
				ObservedAt: observedAt,
			},
		})
	}
	return resources
}

// normalizeUpdates converts, validates and bounds the adapter's update list.
func normalizeUpdates(raw []adapters.PackageUpdate, limit int) ([]domain.PackageUpdate, error) {
	if len(raw) > MaxPackageLimit {
		return nil, fmt.Errorf("adapter returned %d updates, limit is %d", len(raw), MaxPackageLimit)
	}
	updates := make([]domain.PackageUpdate, 0, len(raw))
	for index, update := range raw {
		kind := domain.PackageUpdateKind(strings.TrimSpace(update.Kind))
		if kind == "" {
			kind = packages.ClassifyPackage(update.Name)
		}
		securitySource := strings.TrimSpace(update.SecuritySource)
		if securitySource == "" {
			if update.Security {
				securitySource = "repository"
			} else {
				securitySource = "none"
			}
		}
		updates = append(updates, domain.PackageUpdate{
			Name:             update.Name,
			Architecture:     update.Architecture,
			CurrentVersion:   update.CurrentVersion,
			CandidateVersion: update.CandidateVersion,
			Repository:       update.Repository,
			Security:         update.Security,
			SecuritySource:   securitySource,
			Kind:             kind,
		})
		if index+1 > limit {
			break
		}
	}
	normalized, err := domain.NormalizePackageUpdates(updates)
	if err != nil {
		return nil, err
	}
	if len(normalized) > limit {
		normalized = normalized[:limit]
	}
	return normalized, nil
}

// domainDistribution converts the adapter's distribution identity.
func domainDistribution(distribution adapters.PackageDistribution) domain.PackageDistribution {
	return domain.PackageDistribution{
		ID:      strings.TrimSpace(distribution.ID),
		Version: strings.TrimSpace(distribution.Version),
		Like:    append([]string(nil), distribution.Like...),
	}
}

// domainDisk converts the adapter's disk evidence.
func domainDisk(disk adapters.PackageDisk) domain.PackageDisk {
	return domain.PackageDisk{
		Known:      disk.Known,
		Path:       strings.TrimSpace(disk.Path),
		FreeBytes:  disk.FreeBytes,
		TotalBytes: disk.TotalBytes,
	}
}

// packageDetail renders a bounded machine reason for a non-available state.
//
// It never carries command output: the reason is a stable code an operator can filter on, and
// the classified error is logged separately by the caller.
func packageDetail(err error) string {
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
		return "package_manager_permission_denied"
	default:
		return "package_query_failed"
	}
}
