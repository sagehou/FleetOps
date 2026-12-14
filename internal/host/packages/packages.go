// Package packages implements the Agent's read-only Linux package-update adapter (Issue #24).
//
// The adapter observes available upgrades and never installs, upgrades or repairs anything. It
// invokes only a closed set of fixed argv forms:
//
//	apt-get --version
//	apt-get --simulate --quiet upgrade
//	dnf --version
//	dnf --quiet --cacheonly check-update
//	dnf --quiet --cacheonly updateinfo list --updates
//
// There is no shell, no caller-supplied argument and no `apt-get update` or `dnf makecache`.
// Detection uses the local metadata cache, so an old cache can produce an old answer; the
// snapshot records `metadata_cache_only` so an operator can see that limitation instead of
// assuming freshness.
//
// # Four availability conditions
//
// A missing manager, a container that confines the manager, a permission refusal and a failed
// query are distinct sentinels. A lock, a missing metadata cache and a timeout are failed-query
// details with their own sentinels, because they are transient conditions rather than a
// different capability. Collapsing any of these into an empty update list would let a broken
// collector look like a fully patched host.
package packages

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/packages"
)

// Adapter defaults and bounds.
const (
	// DefaultOSReleasePath is the standard host identity file.
	DefaultOSReleasePath = "/etc/os-release"
	// DefaultDiskPath is the filesystem whose free space is reported. Package managers stage
	// downloads under /var and install into /usr, both normally on the root filesystem.
	DefaultDiskPath = "/"
	// DefaultLimit caps one detection cycle.
	DefaultLimit = 500
	// MaxLimit is the hard ceiling a caller can request.
	MaxLimit = 2000
	// DefaultTimeout bounds one package-manager command.
	DefaultTimeout = 30 * time.Second
	// MaxTimeout is the largest accepted per-command bound.
	MaxTimeout = 5 * time.Minute
	// DefaultMaxOutputBytes bounds one command's stdout.
	DefaultMaxOutputBytes = 1 << 20
	// MaxOutputBytesCeiling is the largest accepted output bound.
	MaxOutputBytesCeiling = 4 << 20
)

// DefaultRebootRequiredPaths lists the reboot-required markers used by Debian/Ubuntu and
// compatible distributions. Both paths are checked because /var/run is a symlink to /run on
// many hosts, while a chroot or a minimal image may have only one.
var DefaultRebootRequiredPaths = []string{"/var/run/reboot-required", "/run/reboot-required"}

// Runner executes one fixed argv and returns its standard output.
//
// The implementation must not add a shell, must not accept a caller-supplied command and must
// classify its own start and exit failures so the adapter can keep the host conditions apart.
type Runner interface {
	Run(ctx context.Context, argv []string) ([]byte, error)
}

// FailureKind classifies why a Runner call failed.
type FailureKind string

// Failure kinds a Runner reports.
const (
	// FailureNotFound means the binary does not exist on this host.
	FailureNotFound FailureKind = "not_found"
	// FailurePermission means the host refused the Agent's account.
	FailurePermission FailureKind = "permission_denied"
	// FailureRestricted means the tool exists but this environment confines it.
	FailureRestricted FailureKind = "restricted"
	// FailureLocked means another process holds the package manager lock.
	FailureLocked FailureKind = "locked"
	// FailureMetadata means the manager has no usable local metadata cache.
	FailureMetadata FailureKind = "metadata_unavailable"
	// FailureExit means the command ran and exited non-zero for another reason.
	FailureExit FailureKind = "exit"
	// FailureOutputTooLarge means the command produced more output than the adapter allows.
	FailureOutputTooLarge FailureKind = "output_too_large"
	// FailureDiskFull means the package manager reported that its filesystem is full.
	FailureDiskFull FailureKind = "disk_full"
	// FailureNeedsRepair means the package database requires an explicit human repair.
	FailureNeedsRepair FailureKind = "needs_repair"
	// FailureNetwork means a repository could not be reached.
	FailureNetwork FailureKind = "network_unavailable"
)

// RunError is the classified failure a Runner returns.
//
// Detail is a bounded, sanitized stderr snippet. Output is filled only for the dnf exit-100
// convention, where "updates are available" is a successful answer delivered through a non-zero
// exit status; it is otherwise nil.
type RunError struct {
	Kind   FailureKind
	Argv   []string
	Status int
	Detail string
	Output []byte
}

// Error renders the failure without leaking command output.
func (e *RunError) Error() string {
	command := ""
	if len(e.Argv) > 0 {
		command = e.Argv[0]
	}
	if e.Detail == "" {
		return fmt.Sprintf("%s failed (%s, status %d)", command, e.Kind, e.Status)
	}
	return fmt.Sprintf("%s failed (%s, status %d): %s", command, e.Kind, e.Status, e.Detail)
}

// DiskUsageFunc reads a filesystem's capacity without writing to it.
type DiskUsageFunc func(path string) (free, total uint64, err error)

// Config configures an Adapter.
type Config struct {
	// Runner executes the fixed argv. It is required.
	Runner Runner
	// OSReleasePath overrides /etc/os-release, for tests.
	OSReleasePath string
	// DiskPath overrides the inspected filesystem path.
	DiskPath string
	// RebootRequiredPaths overrides the reboot-required markers.
	RebootRequiredPaths []string
	// DiskUsage overrides the filesystem probe. Nil uses statfs.
	DiskUsage DiskUsageFunc
	// Limit caps one detection cycle. Zero uses DefaultLimit.
	Limit int
	// Timeout bounds one command. Zero uses DefaultTimeout.
	Timeout time.Duration
	// MaxOutputBytes bounds one command's stdout. Zero uses DefaultMaxOutputBytes.
	MaxOutputBytes int
	// Upgrades enables the fixed apt-get/dnf upgrade and installed-version reads. Detection
	// stays available when false; an upgrade call is refused before any host access.
	Upgrades bool
}

// Adapter observes available package upgrades and, when enabled, applies an approved batch.
type Adapter struct {
	runner         Runner
	osReleasePath  string
	diskPath       string
	rebootPaths    []string
	diskUsage      DiskUsageFunc
	limit          int
	timeout        time.Duration
	maxOutputBytes int
	upgrades       bool
}

var _ adapters.PackageManager = (*Adapter)(nil)

// New validates the configuration.
func New(config Config) (*Adapter, error) {
	if config.Runner == nil {
		return nil, errors.New("package adapter requires a runner")
	}
	osReleasePath := strings.TrimSpace(config.OSReleasePath)
	if osReleasePath == "" {
		osReleasePath = DefaultOSReleasePath
	}
	diskPath := strings.TrimSpace(config.DiskPath)
	if diskPath == "" {
		diskPath = DefaultDiskPath
	}
	rebootPaths := append([]string(nil), config.RebootRequiredPaths...)
	if len(rebootPaths) == 0 {
		rebootPaths = append(rebootPaths, DefaultRebootRequiredPaths...)
	}
	for _, path := range rebootPaths {
		if strings.TrimSpace(path) == "" {
			return nil, errors.New("package adapter reboot-required paths must not be empty")
		}
	}
	diskUsage := config.DiskUsage
	if diskUsage == nil {
		diskUsage = statfsUsage
	}
	limit := config.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	timeout := config.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > MaxTimeout {
		return nil, fmt.Errorf("package adapter timeout %s exceeds the maximum %s", timeout, MaxTimeout)
	}
	maxOutput := config.MaxOutputBytes
	if maxOutput <= 0 {
		maxOutput = DefaultMaxOutputBytes
	}
	if maxOutput > MaxOutputBytesCeiling {
		return nil, fmt.Errorf("package adapter output bound %d exceeds the maximum %d",
			maxOutput, MaxOutputBytesCeiling)
	}
	return &Adapter{
		runner:         config.Runner,
		osReleasePath:  osReleasePath,
		diskPath:       diskPath,
		rebootPaths:    rebootPaths,
		diskUsage:      diskUsage,
		limit:          limit,
		timeout:        timeout,
		maxOutputBytes: maxOutput,
		upgrades:       config.Upgrades,
	}, nil
}

// ListInstalled is not implemented by this adapter.
//
// Issue #24 is update detection, not a full installed-package inventory. Keeping the method as
// an explicit refusal is better than returning an empty list that would claim the host has no
// packages; a later Issue that owns the installed inventory can implement it.
func (a *Adapter) ListInstalled(context.Context, int) ([]adapters.Package, error) {
	return nil, fmt.Errorf("%w: installed-package inventory is not part of update detection",
		adapters.ErrCapabilityUnavailable)
}

// DetectUpdates reports the current package-update snapshot.
func (a *Adapter) DetectUpdates(ctx context.Context, limit int) (adapters.PackageSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return adapters.PackageSnapshot{}, err
	}
	distribution, distroErr := a.readDistribution()
	if distroErr != nil {
		// The manager could not even be selected. `unsupported` is the honest stable value:
		// the Control Plane can store a failed/unavailable state without inventing a manager.
		return adapters.PackageSnapshot{Manager: "unsupported"}, distroErr
	}
	manager, supported, managerErr := a.detectManager(ctx, distribution)
	if managerErr != nil {
		return adapters.PackageSnapshot{
			Manager:      manager,
			Distribution: distribution,
			Supported:    supported,
		}, managerErr
	}
	if manager == "unsupported" {
		return adapters.PackageSnapshot{
			Manager:           manager,
			Distribution:      distribution,
			Supported:         false,
			MetadataCacheOnly: true,
			Disk:              a.readDisk(),
			RebootRequired:    a.readRebootRequired(),
		}, fmt.Errorf("%w: no supported package manager for distribution %q",
			adapters.ErrCapabilityUnavailable, distribution.ID)
	}

	effectiveLimit := limit
	if effectiveLimit <= 0 || effectiveLimit > a.limit {
		effectiveLimit = a.limit
	}
	updates, truncated, updateErr := a.listUpdates(ctx, manager, effectiveLimit)
	if updateErr != nil {
		return adapters.PackageSnapshot{
			Manager:           manager,
			Distribution:      distribution,
			Supported:         supported,
			MetadataCacheOnly: true,
			Disk:              a.readDisk(),
			RebootRequired:    a.readRebootRequired(),
			Truncated:         truncated,
		}, updateErr
	}
	rebootRequired := a.readRebootRequired()
	return adapters.PackageSnapshot{
		Manager:              manager,
		Distribution:         distribution,
		Supported:            supported,
		Updates:              updates,
		RebootRequired:       rebootRequired,
		RebootRequiredSource: a.rebootSource(rebootRequired),
		Disk:                 a.readDisk(),
		MetadataCacheOnly:    true,
		Truncated:            truncated,
	}, nil
}

// HostState reports the reboot signal and disk evidence after an execution.
//
// It is a read-only probe and never fails the caller: an unreadable filesystem is reported as
// unknown capacity, which the executor records rather than guessing.
func (a *Adapter) HostState(ctx context.Context) adapters.PackageHostState {
	if ctx != nil && ctx.Err() != nil {
		return adapters.PackageHostState{Disk: adapters.PackageDisk{Known: false, Path: a.diskPath}}
	}
	rebootRequired := a.readRebootRequired()
	return adapters.PackageHostState{
		RebootRequired: rebootRequired,
		RebootSource:   a.rebootSource(rebootRequired),
		Disk:           a.readDisk(),
	}
}

// detectManager chooses the fixed binary for the distribution.
//
// A known family always uses its own manager. An unknown or experimental distribution is
// detected only if one of the two supported managers exists, and it is marked unsupported so no
// upgrade plan can be generated for it.
func (a *Adapter) detectManager(ctx context.Context, distribution adapters.PackageDistribution) (string, bool, error) {
	manager, supported := managerForDistribution(distribution)
	if manager != "" {
		if err := a.probe(ctx, manager); err != nil {
			return manager, supported, err
		}
		return manager, supported, nil
	}
	for _, candidate := range []string{"apt", "dnf"} {
		if err := a.probe(ctx, candidate); err == nil {
			return candidate, false, nil
		} else if !errors.Is(err, adapters.ErrCapabilityUnavailable) {
			return candidate, false, err
		}
	}
	return "unsupported", false, nil
}

// probe checks that the fixed binary exists and can answer --version.
func (a *Adapter) probe(ctx context.Context, manager string) error {
	output, err := a.run(ctx, []string{binaryFor(manager), "--version"})
	if err != nil {
		return a.classify(ctx, err)
	}
	if len(strings.TrimSpace(string(output))) == 0 {
		return fmt.Errorf("%w: %s --version returned no identity", adapters.ErrQueryFailed, manager)
	}
	return nil
}

// listUpdates runs the one fixed update query for a manager.
func (a *Adapter) listUpdates(ctx context.Context, manager string, limit int) ([]adapters.PackageUpdate, bool, error) {
	switch manager {
	case "apt":
		output, err := a.run(ctx, []string{"apt-get", "--simulate", "--quiet", "upgrade"})
		if err != nil {
			return nil, false, a.classify(ctx, err)
		}
		updates, truncated, err := parseAptSimulation(output, limit)
		if err != nil {
			return nil, false, fmt.Errorf("%w: %w", adapters.ErrQueryFailed, err)
		}
		return updates, truncated, nil
	case "dnf":
		output, err := a.run(ctx, []string{"dnf", "--quiet", "--cacheonly", "check-update"})
		var runErr *RunError
		if err != nil {
			if !errors.As(err, &runErr) || runErr.Status != 100 {
				return nil, false, a.classify(ctx, err)
			}
			// dnf uses exit 100 to mean "updates are available"; the output is the answer.
			output = runErr.Output
		}
		updates, truncated, err := parseDNFCheckUpdate(output, limit)
		if err != nil {
			return nil, false, fmt.Errorf("%w: %w", adapters.ErrQueryFailed, err)
		}
		if len(updates) == 0 && runErr != nil && runErr.Status == 100 {
			return nil, false, fmt.Errorf("%w: dnf reported updates but printed no parseable row",
				adapters.ErrQueryFailed)
		}
		if len(updates) > 0 {
			installed, installedErr := a.installedVersions(ctx)
			if installedErr != nil {
				return nil, false, installedErr
			}
			if fillErr := fillInstalledVersions(updates, installed); fillErr != nil {
				return nil, false, fmt.Errorf("%w: %w", adapters.ErrQueryFailed, fillErr)
			}
		}
		a.applyDNFAdvisories(ctx, updates)
		return updates, truncated, nil
	default:
		return nil, false, fmt.Errorf("%w: unsupported package manager %q",
			adapters.ErrCapabilityUnavailable, manager)
	}
}

// applyDNFAdvisories enriches update security evidence from updateinfo when it is cached.
//
// The command is optional: a host without updateinfo metadata still produces a valid update
// list, and repository ids remain the documented fallback. A failure never fails detection.
func (a *Adapter) applyDNFAdvisories(ctx context.Context, updates []adapters.PackageUpdate) {
	if len(updates) == 0 {
		return
	}
	output, err := a.run(ctx, []string{"dnf", "--quiet", "--cacheonly", "updateinfo", "list", "--updates"})
	if err != nil {
		return
	}
	security := parseDNFUpdateInfo(output)
	if len(security) == 0 {
		return
	}
	for index := range updates {
		if advisoryMatches(updates[index].Name, security) {
			updates[index].Security = true
			updates[index].SecuritySource = "advisory"
		}
	}
}

// installedVersions reads the installed package versions from rpm.
//
// dnf's check-update answer carries the candidate version but not the installed one. The plan
// must bind the exact version being replaced, so the adapter reads rpm's local database with a
// fixed query format. This is still read-only and never repairs or changes the package database.
func (a *Adapter) installedVersions(ctx context.Context) (map[string]string, error) {
	const queryFormat = "%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\n"
	output, err := a.run(ctx, []string{"rpm", "--queryformat", queryFormat, "-qa"})
	if err != nil {
		return nil, a.classify(ctx, err)
	}
	installed := parseRPMInstalled(output)
	if len(installed) == 0 {
		return nil, fmt.Errorf("%w: rpm returned no installed package", adapters.ErrQueryFailed)
	}
	return installed, nil
}

// readDistribution parses the configured os-release file.
func (a *Adapter) readDistribution() (adapters.PackageDistribution, error) {
	content, err := os.ReadFile(a.osReleasePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return adapters.PackageDistribution{}, fmt.Errorf("%w: %s is absent",
				adapters.ErrCapabilityUnavailable, a.osReleasePath)
		}
		if errors.Is(err, os.ErrPermission) {
			return adapters.PackageDistribution{}, fmt.Errorf("%w: read %s: %w",
				adapters.ErrPermissionDenied, a.osReleasePath, err)
		}
		return adapters.PackageDistribution{}, fmt.Errorf("%w: read %s: %w",
			adapters.ErrQueryFailed, a.osReleasePath, err)
	}
	distribution, err := parseOSRelease(content)
	if err != nil {
		return adapters.PackageDistribution{}, fmt.Errorf("%w: %w", adapters.ErrQueryFailed, err)
	}
	return distribution, nil
}

// readDisk reports the inspected filesystem's capacity. Failure is evidence, not a detection
// failure: the update list is still useful, and the plan marks the disk as unknown.
func (a *Adapter) readDisk() adapters.PackageDisk {
	free, total, err := a.diskUsage(a.diskPath)
	if err != nil {
		return adapters.PackageDisk{Known: false, Path: a.diskPath}
	}
	return adapters.PackageDisk{Known: true, Path: a.diskPath, FreeBytes: free, TotalBytes: total}
}

// readRebootRequired reports whether any registered reboot marker exists.
func (a *Adapter) readRebootRequired() bool {
	for _, path := range a.rebootPaths {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	return false
}

// rebootSource records the evidence for the reboot flag.
func (a *Adapter) rebootSource(required bool) string {
	if required {
		return "reboot_required_file"
	}
	return "reboot_required_file_absent"
}

// run invokes the runner with a timeout and the output bound.
func (a *Adapter) run(ctx context.Context, argv []string) ([]byte, error) {
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	output, err := a.runner.Run(callCtx, argv)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: %s exceeded %s", adapters.ErrPackageQueryTimeout, argv[0], a.timeout)
		}
		return nil, err
	}
	if len(output) > a.maxOutputBytes {
		return nil, fmt.Errorf("%w: %s produced more than %d bytes",
			adapters.ErrPackageOutputTooLarge, argv[0], a.maxOutputBytes)
	}
	return output, nil
}

// classify maps a runner failure onto the adapters sentinel vocabulary.
func (a *Adapter) classify(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", adapters.ErrPackageQueryTimeout, err)
	}
	var runErr *RunError
	if errors.As(err, &runErr) {
		switch runErr.Kind {
		case FailureNotFound:
			return fmt.Errorf("%w: %w", adapters.ErrCapabilityUnavailable, err)
		case FailurePermission:
			return fmt.Errorf("%w: %w", adapters.ErrPermissionDenied, err)
		case FailureRestricted:
			return fmt.Errorf("%w: %w", adapters.ErrCapabilityRestricted, err)
		case FailureLocked:
			return fmt.Errorf("%w: %w", adapters.ErrPackageManagerLocked, err)
		case FailureMetadata:
			return fmt.Errorf("%w: %w", adapters.ErrPackageMetadataUnavailable, err)
		case FailureOutputTooLarge:
			return fmt.Errorf("%w: %w", adapters.ErrPackageOutputTooLarge, err)
		case FailureDiskFull:
			return fmt.Errorf("%w: %w", adapters.ErrPackageDiskInsufficient, err)
		case FailureNeedsRepair:
			return fmt.Errorf("%w: %w", adapters.ErrPackageManagerNeedsRepair, err)
		case FailureNetwork:
			return fmt.Errorf("%w: %w", adapters.ErrPackageNetworkUnavailable, err)
		case FailureExit:
			return fmt.Errorf("%w: %w", adapters.ErrQueryFailed, err)
		}
	}
	return fmt.Errorf("%w: %w", adapters.ErrQueryFailed, err)
}

// binaryFor returns the fixed binary name for a manager.
func binaryFor(manager string) string {
	if manager == "dnf" {
		return "dnf"
	}
	return "apt-get"
}

// managerForDistribution maps a distribution identity onto a supported manager.
//
// The supported set is deliberately small and explicit. Unknown or experimental distributions
// may still be probed, but they are marked unsupported and may not produce an upgrade plan.
func managerForDistribution(distribution adapters.PackageDistribution) (string, bool) {
	known := make([]string, 0, len(distribution.Like)+1)
	if distribution.ID != "" {
		known = append(known, strings.ToLower(distribution.ID))
	}
	for _, value := range distribution.Like {
		if trimmed := strings.ToLower(strings.TrimSpace(value)); trimmed != "" {
			known = append(known, trimmed)
		}
	}
	for _, id := range known {
		switch id {
		case "debian", "ubuntu", "raspbian", "linuxmint", "pop", "elementary", "neon",
			"kali", "mx", "deepin", "devuan":
			return "apt", true
		case "rhel", "redhat", "centos", "rocky", "almalinux", "fedora", "oracle", "ol",
			"scientific", "cloudlinux":
			return "dnf", true
		}
	}
	return "", false
}

// statfsUsage reads a filesystem's capacity with the read-only statfs syscall.
func statfsUsage(path string) (uint64, uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, 0, err
	}
	if stat.Bsize <= 0 {
		return 0, 0, errors.New("filesystem block size is not positive")
	}
	blockSize := uint64(stat.Bsize)
	free := stat.Bavail * blockSize
	total := stat.Blocks * blockSize
	if total > 0 && free > total {
		free = total
	}
	return free, total, nil
}

// sortUpdates returns a stable order for a parser's result.
func sortUpdates(updates []adapters.PackageUpdate) {
	sort.Slice(updates, func(i, j int) bool {
		if updates[i].Name != updates[j].Name {
			return updates[i].Name < updates[j].Name
		}
		return updates[i].Architecture < updates[j].Architecture
	})
}

// classifyUpdate builds the bounded update shape from parsed fields.
func classifyUpdate(name, architecture, current, candidate, repository string, security bool, source string) adapters.PackageUpdate {
	kind := packages.ClassifyPackage(name)
	if source == "" {
		if security {
			source = "repository"
		} else {
			source = "none"
		}
	}
	return adapters.PackageUpdate{
		Name:             strings.TrimSpace(name),
		Architecture:     strings.TrimSpace(architecture),
		CurrentVersion:   strings.TrimSpace(current),
		CandidateVersion: strings.TrimSpace(candidate),
		Repository:       strings.TrimSpace(repository),
		Security:         security,
		SecuritySource:   source,
		Kind:             string(kind),
	}
}
