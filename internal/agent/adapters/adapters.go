// Package adapters defines the typed host-capability interfaces the Agent's
// collectors consume.
//
// The point of this package is testability and least privilege, not abstraction
// for its own sake. Issue #5 requires that no test needs a real host, so every
// capability is an interface with a fake implementation in this package. Issues
// #17 (Docker/Compose discovery), #18 (systemd inventory) and #19 (bounded log
// query) implement the concrete adapters against these interfaces; they do not
// invent a parallel shape.
//
// Two rules are structural:
//
//  1. There is no shell interface. No method takes a command string, an argv
//     slice, or a path that is executed. A capability is a named, typed operation,
//     which is why "the Agent has no arbitrary shell entry point" is a property of
//     the type system here rather than a review checklist item.
//  2. Untrusted output stays untrusted data. A log line, a container label or a
//     systemd description is returned as data with provenance. Nothing in this
//     package parses host output into an instruction, a permission or a policy.
package adapters

import (
	"context"
	"errors"
	"time"
)

// Error kinds a capability reports.
//
// They are stable machine values, never localized, and they exist because the
// difference between them changes what the Agent must do: an unavailable
// capability is a fact to report, a permission denial is a misconfiguration to
// surface, and a failed query is a retryable transient condition.
var (
	// ErrCapabilityUnavailable reports that the host does not provide the
	// capability at all, for example a container without systemd.
	ErrCapabilityUnavailable = errors.New("capability is not available on this host")
	// ErrPermissionDenied reports that the capability exists but the Agent's
	// unprivileged account may not use it.
	ErrPermissionDenied = errors.New("permission denied for capability")
	// ErrCapabilityRestricted reports that the capability exists on the host but this
	// process's environment confines it. A container that ships a systemctl binary without
	// access to the host's service manager is the canonical case: reporting it as
	// "unavailable" would claim the host has no service manager, and an empty unit list
	// would claim the host runs no units.
	ErrCapabilityRestricted = errors.New("capability is restricted in this environment")
	// ErrQueryFailed reports that the capability exists but the query failed.
	ErrQueryFailed = errors.New("capability query failed")
	// ErrUnsupportedVersion reports an incompatible upstream version, for example
	// a Docker Engine API too old for the requested call.
	ErrUnsupportedVersion = errors.New("capability version is not supported")
	// ErrDenied reports a request that the Agent refuses by policy before any host
	// access happens, for example a path outside the registered allowlist.
	ErrDenied = errors.New("request denied by agent policy")
	// ErrPackageManagerLocked reports that another process holds the package manager's lock.
	//
	// A lock is transient and is reported as the `failed` availability state with the stable
	// detail `package_manager_locked`. It is a separate sentinel so the collector can tell a
	// retryable lock from a broken manager without reading command output.
	ErrPackageManagerLocked = errors.New("package manager is locked by another process")
	// ErrPackageMetadataUnavailable reports that the package manager has no usable local
	// metadata cache. Detection must not refresh it, so this is a host condition to report.
	ErrPackageMetadataUnavailable = errors.New("package manager metadata is unavailable")
	// ErrPackageQueryTimeout reports that a fixed package-manager command exceeded the
	// collector's timeout.
	ErrPackageQueryTimeout = errors.New("package manager query timed out")
	// ErrPackageOutputTooLarge reports that a package-manager command produced more output
	// than the collector's bound.
	ErrPackageOutputTooLarge = errors.New("package manager output exceeded its bound")
	// ErrPackageDiskInsufficient reports that the package manager refused or would refuse work
	// because the target filesystem does not have enough free space. It is a definite refusal:
	// nothing may have been applied, and the operator must free space.
	ErrPackageDiskInsufficient = errors.New("package manager filesystem is out of space")
	// ErrPackageManagerNeedsRepair reports a package database that requires an explicit repair
	// (an interrupted dpkg or rpm transaction). The Agent never runs `dpkg --configure -a`,
	// a forced downgrade or a rollback; a human decides.
	ErrPackageManagerNeedsRepair = errors.New("package manager requires an explicit repair")
	// ErrPackageNetworkUnavailable reports that the package manager could not reach its
	// repository. It is a definite failure only when read-back proves no version changed.
	ErrPackageNetworkUnavailable = errors.New("package repository is unreachable")
	// ErrPackageUpgradeTimeout reports that an upgrade command exceeded its bound. The side
	// effect may be partial, so the executor verifies installed versions before deciding.
	ErrPackageUpgradeTimeout = errors.New("package upgrade timed out")
	// ErrPackageUpgradeFailed reports a package manager that ran and exited non-zero without a
	// more specific host condition.
	ErrPackageUpgradeFailed = errors.New("package upgrade failed")
	// ErrPackageUpgradeUnavailable reports that this Agent process was not configured to mutate
	// packages. Detection remains available; the executor refuses before any host call.
	ErrPackageUpgradeUnavailable = errors.New("package upgrades are not enabled on this Agent")
	// ErrTargetNotFound reports that the fixed operation named an object the host no longer
	// reports. It is a definite failure: nothing was changed.
	ErrTargetNotFound = errors.New("operation target was not found")
	// ErrOperationRejected reports a definite refusal from the host, for example an Engine
	// status that says the container cannot be stopped. Nothing is assumed to have happened.
	ErrOperationRejected = errors.New("the host rejected the operation")
	// ErrOperationUncertain reports a failure after the request may have reached the host, for
	// example a timeout or a lost connection. The caller must report `unknown`, never retry.
	ErrOperationUncertain = errors.New("the operation outcome is uncertain")
	// ErrDropinConflict reports that the current drop-in differs from the content the approval
	// expected. Nothing is written.
	ErrDropinConflict = errors.New("the systemd drop-in changed since it was approved")
	// ErrDropinVerification reports that systemd-analyze refused the staged content. Nothing is
	// written to the live path.
	ErrDropinVerification = errors.New("the systemd drop-in failed verification")
	// ErrDropinRolledBack reports a failed apply whose previous version was restored.
	ErrDropinRolledBack = errors.New("the systemd drop-in failed and was rolled back")
	// ErrDropinUncertain reports a failed apply whose final state could not be proven.
	ErrDropinUncertain = errors.New("the systemd drop-in state is uncertain")
)

// Provenance records where a piece of collected data came from.
//
// Source time is preserved separately from the collection instant, because the
// two answer different questions and merging them destroys evidence. A host clock
// can be wrong; the collection instant comes from the Agent's own clock.
type Provenance struct {
	// Source is a stable machine identifier of the producer, for example
	// "docker", "systemd" or "procfs". It is never a localized label.
	Source string
	// CollectedAt is when the Agent read the data.
	CollectedAt time.Time
	// SourceTime is the producer's own timestamp when it provides one.
	SourceTime time.Time
	// ClockSyncState reports the host clock trust state when it is known.
	ClockSyncState ClockSyncState
}

// ClockSyncState reports host clock trust without silently promoting it.
type ClockSyncState string

// Clock sync states. An unknown host clock is reported as unknown, never as
// synchronised.
const (
	// ClockSyncUnknown means the Agent could not determine the host clock state.
	ClockSyncUnknown ClockSyncState = "unknown"
	// ClockSyncSynchronized means the host clock is synchronised.
	ClockSyncSynchronized ClockSyncState = "synchronized"
	// ClockSyncUnsynchronized means the host clock is known to be wrong.
	ClockSyncUnsynchronized ClockSyncState = "unsynchronized"
)

// ContainerRef identifies one container by the daemon's own identifier.
//
// A typed value rather than a string keeps the lifecycle interface free of a raw command or
// path parameter: the adapter validates the identifier before it becomes a URL path segment.
type ContainerRef struct {
	ID string
}

// UnitRef identifies one systemd unit by its validated unit name.
type UnitRef struct {
	Name string
}

// ContainerLifecycle changes one container's state through a fixed Engine endpoint.
//
// There is deliberately no method that takes an Engine path, a CLI argument list or a command
// string. Start, stop and restart are the complete lifecycle vocabulary of this release; the
// read-only DockerRuntime interface remains unchanged, so a discovery collector cannot reach a
// mutation by accident.
type ContainerLifecycle interface {
	StartContainer(ctx context.Context, ref ContainerRef) error
	StopContainer(ctx context.Context, ref ContainerRef) error
	RestartContainer(ctx context.Context, ref ContainerRef) error
}

// UnitLifecycle changes one registered systemd unit's state through fixed argv.
//
// The adapter validates the unit against its registered scope before invoking systemctl. The
// vocabulary is closed: start, stop, restart and the administrative enable/disable/mask/unmask
// verbs plus a daemon-reload. There is no arbitrary `systemctl` verb, property or argument list.
type UnitLifecycle interface {
	StartUnit(ctx context.Context, ref UnitRef) error
	StopUnit(ctx context.Context, ref UnitRef) error
	RestartUnit(ctx context.Context, ref UnitRef) error
	EnableUnit(ctx context.Context, ref UnitRef) error
	DisableUnit(ctx context.Context, ref UnitRef) error
	MaskUnit(ctx context.Context, ref UnitRef) error
	UnmaskUnit(ctx context.Context, ref UnitRef) error
	DaemonReload(ctx context.Context, ref UnitRef) error
}

// DropinSpec is one exact drop-in file an approved plan may install.
//
// It carries a validated file name, the content bytes and the digest the approval bound. There is
// no path: the host adapter derives `<unit>.d/<name>` inside its configured root and refuses a
// symlink or traversal before writing. The content is data, never executed.
type DropinSpec struct {
	Name string
	// Content is the exact file body. The host/helper bounds it and hashes it before writing.
	Content []byte
	// Revision is the approved `sha256:<64 hex>` digest of Content.
	Revision string
	// Before is the expected prior digest, or "absent" when the file did not exist. Empty
	// accepts whatever is currently there and records it; a non-empty value is a conflict check.
	Before string
}

// DropinResult reports what the host observed around one apply.
type DropinResult struct {
	Name string
	// Path is the unit-relative path, for example `nginx.service.d/10-fleetops.conf`. It is never
	// an absolute host path.
	Path string
	// BeforeSHA256 is the digest of the content that was replaced, or "absent".
	BeforeSHA256 string
	// AfterSHA256 is the digest of the installed content.
	AfterSHA256 string
	// Backup reports whether the previous content was preserved as `.bak`.
	Backup bool
	// DaemonReloaded reports whether daemon-reload succeeded after the atomic replace.
	DaemonReloaded bool
}

// DropinState is the read-back of one managed drop-in.
type DropinState struct {
	Name          string
	Path          string
	Content       []byte
	ContentSHA256 string
}

// UnitDropin applies and reads one protected drop-in file.
//
// Apply is transactional: it verifies the content before the final rename, keeps the previous
// version as `.bak`, runs daemon-reload and probes the unit afterwards. A failure after the first
// write restores the previous version. Read is bounded and redacted by its caller before display.
type UnitDropin interface {
	ApplyDropin(ctx context.Context, ref UnitRef, spec DropinSpec) (DropinResult, error)
	ReadDropin(ctx context.Context, ref UnitRef, name string) (DropinState, error)
}

// OSInfo is the operating-system identity of the node.
type OSInfo struct {
	Provenance Provenance
	Name       string
	Version    string
	Kernel     string
	Arch       string
	// Virtualization is a stable machine value, for example "kvm" or "none".
	Virtualization string
	// UptimeSeconds is the reported uptime, or zero when unknown.
	UptimeSeconds int64
}

// OSHost reads static host identity.
//
// Issue #10 consumes it for inventory. It exposes no way to change host
// configuration.
type OSHost interface {
	Info(ctx context.Context) (OSInfo, error)
}

// ContainerState is one container as observed, never modified.
type ContainerState struct {
	// ID is the runtime's stable container identifier.
	ID string
	// Name is the runtime display name.
	Name string
	// Image is the image reference as recorded by the runtime.
	Image string
	// ImageDigest is the resolved image digest, or empty when unknown.
	ImageDigest string
	// Status is the runtime's coarse state, for example "running".
	Status string
	// Health is the health-check state, or empty when the container has none.
	Health string
	// ComposeProject is the Compose project label, or empty.
	ComposeProject string
	// ComposeService is the Compose service label, or empty.
	ComposeService string
	// ComposeWorkingDir is the Compose project working directory label, or empty.
	//
	// It is a reference, not a read: the adapter reports the directory the label names and
	// never enumerates or reads the files inside it, so a Compose file's `.env` neighbour
	// stays unread.
	ComposeWorkingDir string
	// ComposeConfigFiles are the Compose configuration file paths the label names.
	//
	// Reported as references for an operator to inspect on the host. The adapter never
	// opens them, so a secrets file referenced from a Compose file is never read.
	ComposeConfigFiles []string
	// Labels is the bounded Watchtower label subset.
	//
	// It exists so the Watchtower observer (#23) can identify an instance by the labels
	// Watchtower itself writes, including a scoped instance. The adapter copies only keys with
	// the `com.centurylinklabs.watchtower` prefix, so an arbitrary container label (which could
	// contain a secret) has no path into inventory. An empty map means the container carried
	// none of those labels.
	Labels map[string]string
	// Ports lists published port mappings as "host:container/proto" strings.
	Ports []string
	// Limits is the configured resource ceiling, never the current usage.
	Limits ResourceLimits
	// Mounts is mount metadata: type, name and destination, never contents.
	Mounts []MountRef
}

// ResourceLimits is a container's configured ceiling.
//
// These are limits, not usage samples: a limit is stable configuration and belongs in
// inventory, while usage is a metric sample owned by #10. Zero means "not limited", which is
// why an unset field is reported as zero rather than as an absent pointer.
type ResourceLimits struct {
	// MemoryBytes is the memory limit in bytes. Zero means unlimited.
	MemoryBytes int64
	// NanoCPUs is the CPU quota in units of 1e-9 CPU. Zero means unlimited.
	NanoCPUs int64
	// CPUShares is the relative CPU weight. Zero means the daemon default.
	CPUShares int64
	// PidsLimit is the process limit. Nil means unlimited.
	PidsLimit *int64
}

// MountRef is one mount as metadata.
//
// Source is deliberately absent. A bind mount's source is a host filesystem path, and
// reporting it would disclose the host's directory layout without being needed to identify
// the mount: Destination plus Name is enough to build a `mounts` relationship, and the
// adapter never reads what is behind the path either way.
type MountRef struct {
	// Type is the mount type, for example "bind", "volume" or "tmpfs".
	Type string
	// Name is the volume name for a named volume, or empty for a bind mount.
	Name string
	// Destination is the path inside the container.
	Destination string
	// ReadOnly reports that the mount is mounted read-only.
	ReadOnly bool
}

// Docker availability uses the shared adapters.CapabilityState taxonomy rather than a
// Docker-specific enum: every host collector answers the same question, "could this capability
// be observed", and two vocabularies would drift the moment a third collector arrives.
//
// The wire values the Control Plane stores are narrower than these states. The Docker
// collector maps unavailable -> not_installed, failed -> query_failed, and the rest unchanged,
// so the six contract values stay reachable while the Agent keeps one taxonomy.

// DockerCapability is one Engine availability observation.
//
// It is the value the Agent reports so the Control Plane can state the availability itself
// instead of inferring it from an empty container list. The identity fields are filled when
// the daemon answered, and are empty otherwise, because a version nobody read is not a fact.
type DockerCapability struct {
	State CapabilityState
	// ServerVersion is the Engine's own version, for example "27.3.1".
	ServerVersion string
	// APIVersion is the Engine API version the daemon reports.
	APIVersion string
	// OSType and Architecture describe the engine host, not the Agent's own platform.
	OSType       string
	Architecture string
}

// DockerRuntime observes Docker Engine state.
//
// The interface is read-only by construction: there is deliberately no Start,
// Stop, Restart or Exec method, because container lifecycle is a controlled
// operation that goes through the plan/approval pipeline (#21), never a collector.
// Issue #17 implements it; the collector in #10 consumes it.
type DockerRuntime interface {
	// Version reports the Engine API version the adapter negotiated.
	Version(ctx context.Context) (string, error)
	// ListContainers returns the observed containers.
	ListContainers(ctx context.Context) ([]ContainerState, error)
	// Capability reports the Engine's availability and identity.
	//
	// It never fails the caller: an unreachable Engine is reported as a state, because "the
	// host has no containers" and "the Agent could not read the host" are different facts.
	Capability(ctx context.Context) DockerCapability
}

// UnitState is one systemd unit as observed, never modified.
type UnitState struct {
	// Name is the unit name, for example "nginx.service".
	Name string
	// Kind is a stable machine value: "service" or "timer".
	Kind string
	// ActiveState is the systemd ActiveState, for example "active".
	ActiveState string
	// SubState is the systemd SubState, for example "running".
	SubState string
	// LoadState is the systemd LoadState, for example "loaded".
	LoadState string
	// UnitFileState is the enablement state, for example "enabled".
	UnitFileState string
	// LastTrigger is the last activation instant, when the unit reports one.
	LastTrigger time.Time
	// NextTrigger is the next scheduled activation, when the unit reports one.
	NextTrigger time.Time
}

// SystemdUnits observes systemd units.
//
// Read-only by construction: there is no Start, Stop or Restart, and no method
// accepts arbitrary unit text. Issue #18 implements it. A caller must supply the
// pattern scope, so a scan is bounded by registration rather than by whatever
// happens to be on the host.
type SystemdUnits interface {
	// ListUnits returns units matching the registered scope patterns.
	ListUnits(ctx context.Context, scope UnitScope) ([]UnitState, error)
}

// CapabilityState is the observable availability of one host capability.
//
// It exists because "no units were returned" answers a different question from "this host
// cannot be asked". An operator reading a node with no services must be able to tell a host
// that genuinely runs none from a container, an unprivileged account or a broken query, so
// every collector reports one of these four states instead of an empty list.
type CapabilityState string

// Capability states. They are stable machine values, never localized.
const (
	// CapabilityStateAvailable means the capability answered and its result is complete.
	CapabilityStateAvailable CapabilityState = "available"
	// CapabilityStateUnavailable means the host does not provide the capability at all.
	CapabilityStateUnavailable CapabilityState = "unavailable"
	// CapabilityStateRestricted means the capability exists but this environment confines
	// it, for example a container without access to the host's service manager.
	CapabilityStateRestricted CapabilityState = "restricted"
	// CapabilityStatePermissionDenied means the host refused the Agent's account.
	CapabilityStatePermissionDenied CapabilityState = "permission_denied"
	// CapabilityStateFailed means the capability exists but the query failed.
	CapabilityStateFailed CapabilityState = "failed"
	// CapabilityStateUnsupportedVersion means the capability speaks a version this Agent cannot
	// read. It is not produced by ClassifyCapabilityState: an unsupported version is just a
	// failed query to a generic collector, and only a collector that can tell the difference
	// (Docker, which pins an API version) refines it. It exists so that refinement has a name
	// instead of overloading failed.
	CapabilityStateUnsupportedVersion CapabilityState = "unsupported_version"
)

// ClassifyCapabilityState maps a capability error onto its observable state.
//
// A nil error is available. A cancelled context is deliberately reported as failed rather
// than as a host condition: the caller cancelled, and claiming the host is restricted would
// turn a shutdown into a permanent-looking finding. An unrecognised error is failed, because
// the one answer that must never be guessed is "the host has none".
func ClassifyCapabilityState(err error) CapabilityState {
	switch {
	case err == nil:
		return CapabilityStateAvailable
	case errors.Is(err, ErrCapabilityUnavailable):
		return CapabilityStateUnavailable
	case errors.Is(err, ErrCapabilityRestricted):
		return CapabilityStateRestricted
	case errors.Is(err, ErrPermissionDenied):
		return CapabilityStatePermissionDenied
	default:
		return CapabilityStateFailed
	}
}

// UnitScope bounds a systemd query.
//
// A scope is required for every call. An unbounded "list every unit" request is
// not expressible, which keeps collection cost and data exposure predictable.
type UnitScope struct {
	// Patterns are unit name globs from the registration, for example
	// "nginx.*". The adapter treats them as patterns, never as shell text.
	Patterns []string
	// Limit caps the number of returned units.
	Limit int
}

// Package is one installed package as observed.
type Package struct {
	// Name is the package name.
	Name string
	// Version is the installed version string.
	Version string
	// Architecture is the package architecture, or empty when unknown.
	Architecture string
}

// PackageUpdate is one available package upgrade as observed.
type PackageUpdate struct {
	// Name is the package name.
	Name string
	// Architecture is the package architecture, or empty when unknown.
	Architecture string
	// CurrentVersion is the installed version.
	CurrentVersion string
	// CandidateVersion is the version the manager would install.
	CandidateVersion string
	// Repository is the source repository identifier, never a full URL.
	Repository string
	// Security reports that the update is classified as a security update.
	Security bool
	// SecuritySource records the evidence for Security: repository, advisory or none.
	SecuritySource string
	// Kind is the bounded risk-relevant package class.
	Kind string
}

// PackageDistribution is the host distribution identity.
type PackageDistribution struct {
	// ID is the os-release ID, for example `ubuntu`.
	ID string
	// Version is the os-release VERSION_ID, or empty.
	Version string
	// Like is the os-release ID_LIKE list.
	Like []string
}

// PackageDisk is the free-space evidence for the package manager's target filesystem.
type PackageDisk struct {
	// Known reports whether the values were observed.
	Known bool
	// Path is the inspected filesystem path.
	Path string
	// FreeBytes is the available capacity.
	FreeBytes uint64
	// TotalBytes is the total capacity.
	TotalBytes uint64
}

// PackageSnapshot is one read-only package-update observation.
//
// The snapshot is returned even when a host condition prevents a complete answer: Manager,
// Distribution and Supported describe what was detected, while the error tells the collector
// which availability state to report. That split keeps "no supported manager" from being stored
// as "no updates".
type PackageSnapshot struct {
	// Manager is `apt`, `dnf` or `unsupported`.
	Manager string
	// Distribution is the os-release identity.
	Distribution PackageDistribution
	// Supported reports whether the distribution is in the supported set.
	Supported bool
	// Updates are the available upgrades.
	Updates []PackageUpdate
	// RebootRequired reports the host's reboot-required signal.
	RebootRequired bool
	// RebootRequiredSource is the signal's evidence.
	RebootRequiredSource string
	// Disk is the free-space evidence.
	Disk PackageDisk
	// MetadataCacheOnly reports that detection never refreshed the metadata cache.
	MetadataCacheOnly bool
	// Truncated reports that the update list hit the configured bound.
	Truncated bool
}

// PackageHostState is the post-upgrade host evidence the Agent reports.
//
// It is not an availability state: a snapshot already answers whether detection could run. This
// value answers what the host looks like after an execution, so the executor can record the
// reboot decision and the remaining disk capacity without a second detection.
type PackageHostState struct {
	RebootRequired bool
	RebootSource   string
	Disk           PackageDisk
}

// PackageManager observes installed packages and available updates.
//
// Read-only by construction: there is no Install or Upgrade, because a package
// change is an approved operation (#24/#26), not a collection step.
type PackageManager interface {
	// ListInstalled returns installed packages. It is bounded by limit.
	ListInstalled(ctx context.Context, limit int) ([]Package, error)
	// DetectUpdates reports the current package-update snapshot.
	//
	// A returned error is one of the package sentinels, so the collector can tell an absent
	// manager, a restricted environment, a permission problem, a lock and a failed query apart.
	// An empty snapshot with a nil error means the manager answered and no update is available.
	DetectUpdates(ctx context.Context, limit int) (PackageSnapshot, error)
}

// FileKind classifies a file without reading its contents.
type FileKind string

// File kinds the filesystem adapter can report.
const (
	// FileKindRegular is a regular file.
	FileKindRegular FileKind = "regular"
	// FileKindDirectory is a directory.
	FileKindDirectory FileKind = "directory"
	// FileKindSymlink is a symbolic link.
	FileKindSymlink FileKind = "symlink"
	// FileKindOther is a socket, device, FIFO or anything else.
	FileKindOther FileKind = "other"
)

// FileStat is metadata for a path, never its contents.
type FileStat struct {
	// Path is the normalised path that was examined.
	Path string
	Kind FileKind
	Size int64
	// Mode is the permission bits.
	Mode uint32
	// ModTime is the modification instant.
	ModTime time.Time
	// Target is the symlink target when Kind is FileKindSymlink.
	Target string
}

// Filesystem inspects registered paths only.
//
// Every method takes a registered root and a relative path, so an absolute path,
// a traversal segment or a symlink escape is rejected before the host is touched.
// Issue #19 builds bounded log reading on top of this. The adapter never returns
// file contents by itself: reading is a separate, narrower operation there.
type Filesystem interface {
	// Stat returns metadata for path inside root without following a symlink out
	// of the root.
	Stat(ctx context.Context, root, path string) (FileStat, error)
	// Roots reports the registered roots the Agent may inspect.
	Roots(ctx context.Context) ([]string, error)
}

// DiskUsage is one mounted filesystem observation.
//
// Used and Total are raw counters, not percentages: the Control Plane can alert on either,
// and a percentage alone loses the absolute capacity an operator needs. Inode capacity is
// separate because a filesystem can be full of inodes while it still has free bytes.
type DiskUsage struct {
	MountPoint  string
	TotalBytes  uint64
	UsedBytes   uint64
	TotalInodes uint64
	UsedInodes  uint64
}

// NetworkCounters is one network interface's cumulative counters.
//
// The values are counters, not rates. The contract's counter aggregation derives deltas and
// rates at the Control Plane, which keeps an Agent restart from looking like a traffic spike.
type NetworkCounters struct {
	Interface string
	RxBytes   uint64
	TxBytes   uint64
}

// HostMetrics is one sample of the resource metrics Issue #10 collects.
type HostMetrics struct {
	Provenance       Provenance
	CPUPercent       float64
	MemoryUsedBytes  uint64
	MemoryTotalBytes uint64
	Load1            float64
	Load5            float64
	Load15           float64
	UptimeSeconds    int64
	Disks            []DiskUsage
	Networks         []NetworkCounters
}

// MetricsSource samples host resource metrics.
//
// It is read-only by construction: there is no method that changes host state. Issue #10
// implements it against /proc; tests and #53 use a fake so a green test never depends on
// the runner's CPU or disk.
type MetricsSource interface {
	Sample(ctx context.Context) (HostMetrics, error)
}

// Clock is the Agent's view of time.
//
// It is injectable so scheduler tests advance time deterministically instead of
// sleeping. Production uses the system clock.
type Clock interface {
	// Now returns the current instant in UTC.
	Now() time.Time
	// After waits for the duration and then sends the current instant, or closes
	// the channel if ctx is cancelled first.
	After(ctx context.Context, d time.Duration) <-chan time.Time
}

// Host bundles the capability interfaces so a collector receives one value.
//
// Any field may be nil: a missing capability is normal on a host that does not
// provide it, and the collector reports "unavailable" instead of failing the
// whole cycle.
type Host struct {
	OS       OSHost
	Docker   DockerRuntime
	Systemd  SystemdUnits
	Packages PackageManager
	Files    Filesystem
	Metrics  MetricsSource
	// LogSource reads bounded log excerpts. It is a composite the process entrypoint builds
	// from the Docker, journal and file adapters; a missing source makes the log loop idle.
	LogSource LogSource
}

// Available reports which capabilities are present.
func (h Host) Available() map[string]bool {
	return map[string]bool{
		CapabilityOS:       h.OS != nil,
		CapabilityDocker:   h.Docker != nil,
		CapabilitySystemd:  h.Systemd != nil,
		CapabilityPackages: h.Packages != nil,
		CapabilityFiles:    h.Files != nil,
		CapabilityMetrics:  h.Metrics != nil,
		CapabilityLogs:     h.LogSource != nil,
	}
}

// Capability names used in health output and capability reporting.
const (
	// CapabilityOS is operating-system identity reading.
	CapabilityOS = "os"
	// CapabilityDocker is Docker Engine observation.
	CapabilityDocker = "docker"
	// CapabilitySystemd is systemd unit observation.
	CapabilitySystemd = "systemd"
	// CapabilityPackages is installed-package observation.
	CapabilityPackages = "packages"
	// CapabilityFiles is registered-path metadata inspection.
	CapabilityFiles = "files"
	// CapabilityMetrics is host resource-metric sampling.
	CapabilityMetrics = "metrics"
	// CapabilityLogs is bounded on-demand log reading.
	CapabilityLogs = "logs"
)
