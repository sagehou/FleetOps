package composeconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
)

// SnapshotReader reads versioned snapshots from the Agent's local store.
type SnapshotReader interface {
	GetSnapshot(ctx context.Context, nodeID domain.NodeID, project, digest string) (Snapshot, error)
}

// Restorer applies an approved snapshot through one typed adapter.
//
// The production implementation is the #52 restricted privileged helper: it receives one
// operation, the exact files and the approval binding, never a shell command, an argv list or an
// arbitrary path. This package deliberately has no file-write method, so an Agent cannot apply a
// Compose file itself.
//
// The contract is all-or-nothing. A definite refusal before any write returns an error wrapping
// ErrNotApplied. A failure after a write may have landed returns ErrUncertain. A partial
// application must never be reported as clean success.
type Restorer interface {
	Apply(ctx context.Context, request RestoreRequest) (RestoreResult, error)
}

// Rollbacker optionally restores the previous files after a failed health probe.
type Rollbacker interface {
	Rollback(ctx context.Context, request RestoreRequest) error
}

// RestoreFile is one exact file body handed to the typed adapter.
type RestoreFile struct {
	Path    string
	SHA256  string
	Content []byte
}

// RestoreRequest is the complete, typed payload of one restore.
//
// It carries no command and no caller-supplied path outside WorkingDir. The adapter revalidates
// everything; the fields here are the approved plan's facts.
type RestoreRequest struct {
	NodeID         domain.NodeID
	Project        string
	SnapshotDigest string
	WorkingDir     string
	Files          []RestoreFile
	Services       []string
	Containers     []string
	Volumes        []string
	Networks       []string
}

// RestoreResult reports what the typed adapter actually applied.
type RestoreResult struct {
	Applied       bool     `json:"applied"`
	ChangedFiles  []string `json:"changed_files,omitempty"`
	HealthChecked bool     `json:"health_checked,omitempty"`
}

// PlanFile is one file's identity in a restore plan.
type PlanFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// RestorePlan is the dry-run description of one restore.
//
// PlanID and Fingerprint are the same canonical digest. An approval binds them, so a changed
// snapshot, service set, container set or file hash invalidates the approval instead of silently
// applying a different change.
type RestorePlan struct {
	PlanID         string        `json:"plan_id"`
	Fingerprint    string        `json:"fingerprint"`
	NodeID         domain.NodeID `json:"node_id"`
	Project        string        `json:"project"`
	SnapshotDigest string        `json:"snapshot_digest"`
	WorkingDir     string        `json:"working_dir"`
	Files          []PlanFile    `json:"files"`
	Services       []string      `json:"services,omitempty"`
	Containers     []string      `json:"containers,omitempty"`
	Volumes        []string      `json:"volumes,omitempty"`
	Networks       []string      `json:"networks,omitempty"`
	DryRun         bool          `json:"dry_run"`
	CreatedAt      time.Time     `json:"created_at"`
}

// Approval binds one plan and its canonical digest.
type Approval struct {
	PlanID      string
	Fingerprint string
	Approved    bool
}

// HealthProbe checks a project after a restore. It is intentionally narrow: the probe decides
// whether the project came back, and it never changes the configuration.
type HealthProbe func(ctx context.Context, project string, services []string) error

// RestorationConfig configures a Restoration.
type RestorationConfig struct {
	// Store reads the snapshot that a plan is built from. Required.
	Store SnapshotReader
	// Restorer applies an approved plan through the typed helper boundary. Required.
	Restorer Restorer
	// Health probes the project after a successful apply. Optional; a nil probe means the caller
	// has no health surface, and the result reports HealthChecked=false.
	Health HealthProbe
	// Containers lists the Agent's live containers. Optional; when nil the plan uses the
	// snapshotted container names, which still include the collection-time protected check.
	Containers func(ctx context.Context) ([]adapters.ContainerState, error)
	// Projects is the adopted/managed project allowlist. Required for a restore; an empty list
	// refuses every project rather than treating "not listed" as "allowed".
	Projects []string
	// Now supplies plan instants. A nil function uses UTC system time.
	Now func() time.Time
	// Logger receives structured lines without configuration content.
	Logger *slog.Logger
}

// Restoration plans and executes a controlled restore.
type Restoration struct {
	config  RestorationConfig
	allowed map[string]struct{}
	now     func() time.Time
	logger  *slog.Logger
}

// NewRestoration validates a restore service.
func NewRestoration(config RestorationConfig) (*Restoration, error) {
	if config.Store == nil {
		return nil, errors.New("composeconfig: a snapshot store is required")
	}
	if config.Restorer == nil {
		return nil, errors.New("composeconfig: a restorer adapter is required")
	}
	if config.Now == nil {
		config.Now = func() time.Time { return time.Now().UTC() }
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	allowed := make(map[string]struct{}, len(config.Projects))
	for _, project := range config.Projects {
		trimmed := strings.TrimSpace(project)
		if trimmed == "" {
			continue
		}
		if err := ValidateProjectName(trimmed); err != nil {
			return nil, err
		}
		allowed[trimmed] = struct{}{}
	}
	return &Restoration{
		config:  config,
		allowed: allowed,
		now:     config.Now,
		logger:  config.Logger,
	}, nil
}

// Plan builds the dry-run description of a restore.
//
// It reads the snapshot, rechecks its digest and restorability, validates every relative path
// against the recorded project root and refuses a protected project or container before any
// adapter call. It never changes the host.
func (r *Restoration) Plan(ctx context.Context, nodeID domain.NodeID, project, digest string) (RestorePlan, error) {
	if strings.TrimSpace(string(nodeID)) == "" {
		return RestorePlan{}, fmt.Errorf("%w: a node id is required", ErrDenied)
	}
	trimmed := strings.TrimSpace(project)
	if err := ValidateProjectName(trimmed); err != nil {
		return RestorePlan{}, err
	}
	if IsProtectedProject(trimmed) {
		return RestorePlan{}, fmt.Errorf("%w: project %q is on the protected denylist", ErrDenied, trimmed)
	}
	if _, adopted := r.allowed[trimmed]; !adopted {
		return RestorePlan{}, fmt.Errorf("%w: project %q is not adopted", ErrDenied, trimmed)
	}
	snapshot, err := r.loadSnapshot(ctx, nodeID, trimmed, digest)
	if err != nil {
		return RestorePlan{}, err
	}
	if snapshot.Project != trimmed || snapshot.NodeID != nodeID {
		return RestorePlan{}, fmt.Errorf("%w: the snapshot does not belong to the requested project and node", ErrInvalid)
	}
	if err := Restorable(snapshot); err != nil {
		return RestorePlan{}, err
	}
	if _, err := ValidateWorkingDir(snapshot.WorkingDir); err != nil {
		return RestorePlan{}, err
	}
	files := make([]PlanFile, 0, len(snapshot.Files))
	for _, file := range snapshot.Files {
		if _, err := ValidateRestorePath(snapshot.WorkingDir, file.Path); err != nil {
			return RestorePlan{}, err
		}
		files = append(files, PlanFile{Path: file.Path, SHA256: file.SHA256})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	containers, protected, err := r.containers(ctx, snapshot)
	if err != nil {
		return RestorePlan{}, err
	}
	if protected != "" {
		return RestorePlan{}, fmt.Errorf("%w: container %q is on the protected denylist", ErrDenied, protected)
	}
	services := make([]string, 0, len(snapshot.Services))
	volumes := append([]string(nil), snapshot.Volumes...)
	for _, service := range snapshot.Services {
		services = append(services, service.Name)
		for _, mount := range service.Mounts {
			if mount.Type == "volume" && mount.Name != "" {
				volumes = append(volumes, mount.Name)
			}
		}
	}
	plan := RestorePlan{
		NodeID:         nodeID,
		Project:        trimmed,
		SnapshotDigest: snapshot.Digest,
		WorkingDir:     snapshot.WorkingDir,
		Files:          files,
		Services:       sortedUnique(services),
		Containers:     sortedUnique(containers),
		Volumes:        sortedUnique(volumes),
		Networks:       sortedUnique(snapshot.Networks),
		DryRun:         true,
		CreatedAt:      r.now().UTC(),
	}
	fingerprint, err := planFingerprint(plan)
	if err != nil {
		return RestorePlan{}, err
	}
	plan.PlanID = fingerprint
	plan.Fingerprint = fingerprint
	return plan, nil
}

// Execute applies an approved plan through the typed adapter.
//
// The plan is rebuilt from the stored snapshot and compared with the approval before anything is
// applied. A changed snapshot, file hash, service set or container set invalidates the approval.
// The adapter is the only code that writes; this function never touches a host file.
func (r *Restoration) Execute(ctx context.Context, plan RestorePlan, approval Approval) (RestoreResult, error) {
	if !approval.Approved {
		return RestoreResult{}, fmt.Errorf("%w: the restore plan is not approved", ErrDenied)
	}
	if strings.TrimSpace(approval.PlanID) == "" || strings.TrimSpace(approval.Fingerprint) == "" {
		return RestoreResult{}, fmt.Errorf("%w: the approval has no plan binding", ErrDenied)
	}
	if plan.PlanID != approval.PlanID || plan.Fingerprint != approval.Fingerprint {
		return RestoreResult{}, fmt.Errorf("%w: the plan does not match its approval", ErrDenied)
	}
	rebuilt, err := r.Plan(ctx, plan.NodeID, plan.Project, plan.SnapshotDigest)
	if err != nil {
		return RestoreResult{}, err
	}
	if rebuilt.PlanID != approval.PlanID || rebuilt.Fingerprint != approval.Fingerprint {
		return RestoreResult{}, fmt.Errorf("%w: the project configuration changed since the plan was approved", ErrConflict)
	}
	snapshot, err := r.loadSnapshot(ctx, plan.NodeID, plan.Project, plan.SnapshotDigest)
	if err != nil {
		return RestoreResult{}, err
	}
	if err := Restorable(snapshot); err != nil {
		return RestoreResult{}, err
	}
	request := RestoreRequest{
		NodeID:         snapshot.NodeID,
		Project:        snapshot.Project,
		SnapshotDigest: snapshot.Digest,
		WorkingDir:     snapshot.WorkingDir,
		Services:       append([]string(nil), rebuilt.Services...),
		Containers:     append([]string(nil), rebuilt.Containers...),
		Volumes:        append([]string(nil), rebuilt.Volumes...),
		Networks:       append([]string(nil), rebuilt.Networks...),
	}
	for _, file := range snapshot.Files {
		if _, err := ValidateRestorePath(snapshot.WorkingDir, file.Path); err != nil {
			return RestoreResult{}, err
		}
		sum := sha256.Sum256(file.Content)
		if "sha256:"+hex.EncodeToString(sum[:]) != file.SHA256 {
			return RestoreResult{}, fmt.Errorf("%w: file %q no longer matches its hash", ErrInvalid, file.Path)
		}
		request.Files = append(request.Files, RestoreFile{
			Path: file.Path, SHA256: file.SHA256, Content: append([]byte(nil), file.Content...),
		})
	}
	if len(request.Files) == 0 {
		return RestoreResult{}, fmt.Errorf("%w: the snapshot has no restorable files", ErrNotRestorable)
	}

	result, err := r.config.Restorer.Apply(ctx, request)
	if err != nil {
		if errors.Is(err, ErrUncertain) || errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, context.Canceled) {
			return RestoreResult{}, fmt.Errorf("%w: %v", ErrUncertain, err)
		}
		return RestoreResult{}, fmt.Errorf("%w: %v", ErrNotApplied, err)
	}
	if !result.Applied {
		return RestoreResult{}, fmt.Errorf("%w: the adapter did not report an applied change", ErrNotApplied)
	}
	if r.config.Health != nil {
		if probeErr := r.config.Health(ctx, plan.Project, rebuilt.Services); probeErr != nil {
			r.logger.Warn("compose restore health probe failed",
				slog.String("project", plan.Project), slog.String("error", probeErr.Error()))
			return r.rollback(ctx, request, probeErr)
		}
		result.HealthChecked = true
	}
	return result, nil
}

// rollback asks the adapter to restore the previous files after a failed health probe.
func (r *Restoration) rollback(ctx context.Context, request RestoreRequest, cause error) (RestoreResult, error) {
	rollbacker, ok := r.config.Restorer.(Rollbacker)
	if !ok {
		return RestoreResult{}, fmt.Errorf("%w: %v", ErrHealthFailed, cause)
	}
	if err := rollbacker.Rollback(ctx, request); err != nil {
		return RestoreResult{}, fmt.Errorf("%w: health probe failed and rollback failed: %v", ErrUncertain, err)
	}
	return RestoreResult{}, fmt.Errorf("%w: health probe failed and the previous files were restored: %v", ErrRolledBack, cause)
}

// loadSnapshot reads and verifies one snapshot.
func (r *Restoration) loadSnapshot(ctx context.Context, nodeID domain.NodeID, project, digest string) (Snapshot, error) {
	if strings.TrimSpace(digest) == "" {
		return Snapshot{}, fmt.Errorf("%w: a snapshot digest is required", ErrInvalid)
	}
	snapshot, err := r.config.Store.GetSnapshot(ctx, nodeID, project, digest)
	if err != nil {
		return Snapshot{}, fmt.Errorf("%w: read the snapshot: %v", ErrInvalid, err)
	}
	if snapshot.Digest != digest {
		return Snapshot{}, fmt.Errorf("%w: the stored snapshot digest does not match the requested one", ErrInvalid)
	}
	if err := Verify(snapshot); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

// containers returns the live container names and the first protected name, if any.
func (r *Restoration) containers(ctx context.Context, snapshot Snapshot) ([]string, string, error) {
	if r.config.Containers == nil {
		return append([]string(nil), snapshot.Containers...), "", nil
	}
	live, err := r.config.Containers(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("%w: list containers: %v", ErrInvalid, err)
	}
	names := make([]string, 0)
	for _, container := range live {
		if strings.TrimSpace(container.ComposeProject) != snapshot.Project {
			continue
		}
		name := strings.TrimPrefix(strings.TrimSpace(container.Name), "/")
		if name == "" {
			continue
		}
		names = append(names, name)
		if domain.IsProtectedContainerName(name) {
			return names, name, nil
		}
	}
	return names, "", nil
}

// planFingerprint hashes the canonical plan, excluding the creation instant.
func planFingerprint(plan RestorePlan) (string, error) {
	type planInput struct {
		Version        string        `json:"version"`
		NodeID         domain.NodeID `json:"node_id"`
		Project        string        `json:"project"`
		SnapshotDigest string        `json:"snapshot_digest"`
		WorkingDir     string        `json:"working_dir"`
		Files          []PlanFile    `json:"files"`
		Services       []string      `json:"services"`
		Containers     []string      `json:"containers"`
		Volumes        []string      `json:"volumes"`
		Networks       []string      `json:"networks"`
	}
	files := append([]PlanFile(nil), plan.Files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	encoded, err := json.Marshal(planInput{
		Version:        SnapshotVersion,
		NodeID:         plan.NodeID,
		Project:        plan.Project,
		SnapshotDigest: plan.SnapshotDigest,
		WorkingDir:     plan.WorkingDir,
		Files:          files,
		Services:       sortedUnique(plan.Services),
		Containers:     sortedUnique(plan.Containers),
		Volumes:        sortedUnique(plan.Volumes),
		Networks:       sortedUnique(plan.Networks),
	})
	if err != nil {
		return "", fmt.Errorf("composeconfig: encode restore plan: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// RestorePlanFromSnapshot builds the dry-run plan from a safe snapshot projection.
//
// It is the Control Plane's planning half: the projection carries no file bodies and the recorded
// working directory exists on the Agent's host, not on the Control Plane, so this function checks
// the path grammar and the snapshot metadata but does not stat the host. The Agent repeats the
// check with ValidateWorkingDir and ValidateRestorePath before it asks the helper to apply.
func RestorePlanFromSnapshot(snapshot Snapshot, containers []string, createdAt time.Time) (RestorePlan, error) {
	if err := RestorableMetadata(snapshot); err != nil {
		return RestorePlan{}, err
	}
	if _, err := validateWorkingDirSyntax(snapshot.WorkingDir); err != nil {
		return RestorePlan{}, err
	}
	files := make([]PlanFile, 0, len(snapshot.Files))
	for _, file := range snapshot.Files {
		if _, err := validateRestorePathSyntax(snapshot.WorkingDir, file.Path); err != nil {
			return RestorePlan{}, err
		}
		files = append(files, PlanFile{Path: file.Path, SHA256: file.SHA256})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	if containers == nil {
		containers = append([]string(nil), snapshot.Containers...)
	}
	for _, name := range containers {
		if domain.IsProtectedContainerName(name) {
			return RestorePlan{}, fmt.Errorf("%w: container %q is on the protected denylist", ErrDenied, name)
		}
	}
	services := make([]string, 0, len(snapshot.Services))
	volumes := append([]string(nil), snapshot.Volumes...)
	for _, service := range snapshot.Services {
		services = append(services, service.Name)
		for _, mount := range service.Mounts {
			if mount.Type == "volume" && mount.Name != "" {
				volumes = append(volumes, mount.Name)
			}
		}
	}
	plan := RestorePlan{
		NodeID:         snapshot.NodeID,
		Project:        snapshot.Project,
		SnapshotDigest: snapshot.Digest,
		WorkingDir:     snapshot.WorkingDir,
		Files:          files,
		Services:       sortedUnique(services),
		Containers:     sortedUnique(containers),
		Volumes:        sortedUnique(volumes),
		Networks:       sortedUnique(snapshot.Networks),
		DryRun:         true,
		CreatedAt:      createdAt.UTC(),
	}
	fingerprint, err := planFingerprint(plan)
	if err != nil {
		return RestorePlan{}, err
	}
	plan.PlanID = fingerprint
	plan.Fingerprint = fingerprint
	return plan, nil
}
