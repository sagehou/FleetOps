// Package composeconfig owns the controlled Compose configuration snapshot, diff and restore
// workflow (Issue #55).
//
// # What this package is
//
// The node-local Compose files stay the runtime authority. This package reads the small,
// operator-approved subset of an adopted project, fingerprints it with the same canonical rules
// as Issue #22, and keeps versioned snapshots in the Agent's own database. It never becomes a
// second source of truth: a snapshot is evidence of what the node had, and a restore is a
// controlled operation that must be approved before a typed adapter (the #52 privileged helper)
// applies it.
//
// # The sensitive boundary
//
// The `.env` file, Compose secret files, the values of container environment variables, private
// keys and the contents of business mounts are never read, stored, fingerprinted or logged.
// Environment variable *names* are controlled configuration and are collected; their values are
// not. A file that contains an inline environment value or a private-key marker is reported from
// its metadata and hash only: its bytes are never retained, so it can never be restored from a
// snapshot either.
//
// # Relationship with Issue #22
//
// A Compose service snapshot is a drift.Fingerprint of kind compose_service. The field table uses
// the same canonical JSON digest, sorted field names and redaction rules as
// internal/drift, so a snapshot and a drift record describe a change with one vocabulary. The
// project envelope adds only the references the #22 projection does not carry (the config file
// hashes, the env-file and secret names and the network names); its digest is a SHA-256 of the
// sorted service fingerprints and file hashes, never a second fingerprint scheme.
package composeconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/drift"
)

// SnapshotVersion is the schema version carried by every snapshot and diff.
//
// It is part of the snapshot digest, so changing the field set or the normalisation rules needs a
// new version and a documented migration. A stored snapshot with another version is refused
// rather than compared.
const SnapshotVersion = "fleetops.compose-snapshot/v1"

// Bounds keep one hostile or accidental project from becoming an unbounded snapshot.
const (
	// MaxServices is the maximum services one project may carry.
	MaxServices = 256
	// MaxFiles is the maximum Compose files one project may reference.
	MaxFiles = 32
	// MaxFileBytes is the maximum Compose file read. A larger file is reported from its metadata
	// only, exactly like a #22 file that exceeds the hash bound.
	MaxFileBytes int64 = 1 << 20
	// MaxContentBytes is the maximum retained content per Compose file.
	MaxContentBytes = 1 << 20
	// MaxPorts bounds the port list of one service.
	MaxPorts = 256
	// MaxEnvNames bounds the environment-name list of one service.
	MaxEnvNames = 512
	// MaxMounts bounds the mount list of one service.
	MaxMounts = 128
	// MaxNetworks bounds the network-name list of one project.
	MaxNetworks = 64
	// MaxNameLength bounds a project, service or volume name.
	MaxNameLength = 128
)

// Declared errors. They are sentinels so a caller can classify a refusal without reading detail
// text; none carries a configuration value.
var (
	// ErrDenied reports a target or path outside the controlled scope.
	ErrDenied = errors.New("compose config request denied")
	// ErrInvalid reports a malformed or incomplete snapshot.
	ErrInvalid = errors.New("compose config snapshot is invalid")
	// ErrNotRestorable reports a snapshot that cannot be applied safely.
	ErrNotRestorable = errors.New("compose config snapshot cannot be restored")
	// ErrConflict reports a project whose observed state changed while a restore was planned.
	ErrConflict = errors.New("compose project configuration changed")
	// ErrNotApplied reports a restore that definitely did not change the host.
	ErrNotApplied = errors.New("compose config restore was not applied")
	// ErrRolledBack reports a restore whose previous files were put back.
	ErrRolledBack = errors.New("compose config restore was rolled back")
	// ErrUncertain reports a restore whose final host state could not be proven.
	ErrUncertain = errors.New("compose config restore outcome is uncertain")
	// ErrHealthFailed reports a project that failed its post-restore health probe and whose
	// rollback was not available or not requested.
	ErrHealthFailed = errors.New("compose project health probe failed")
)

// Limits is the controlled resource ceiling of one service.
//
// Values are stored as Compose renders them ("512M", "1.5", "100"). The package does not
// normalise an operator's unit into bytes: a lossy conversion would make an unchanged file look
// changed and is not required to compare two snapshots.
type Limits struct {
	Memory     string `json:"memory,omitempty"`
	CPUs       string `json:"cpus,omitempty"`
	PIDs       string `json:"pids,omitempty"`
	CPUShares  string `json:"cpu_shares,omitempty"`
	MemReserve string `json:"mem_reservation,omitempty"`
}

// Mount is one mount as metadata.
//
// The host source path is deliberately absent. A bind mount's source discloses the host's
// directory layout and the package never reads what is behind it; destination, type and (for a
// named volume) the volume name are enough to describe the mount and to build the restore plan.
type Mount struct {
	Type     string `json:"type"`
	Name     string `json:"name,omitempty"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// Service is one controlled service definition.
type Service struct {
	Name        string   `json:"name"`
	Image       string   `json:"image,omitempty"`
	ImageDigest string   `json:"image_digest,omitempty"`
	Ports       []string `json:"ports,omitempty"`
	// EnvNames are the environment variable names. Values are never kept, so a snapshot cannot
	// contain a container environment secret.
	EnvNames   []string `json:"env_names,omitempty"`
	Limits     Limits   `json:"limits,omitempty"`
	Mounts     []Mount  `json:"mounts,omitempty"`
	WorkingDir string   `json:"working_dir,omitempty"`
	Replicas   int      `json:"replicas,omitempty"`
	// Declared lists the service-level keys the file actually declares. A key that is absent is
	// different from a key declared with an empty value, which is why the snapshot carries the
	// names rather than inferring presence from a zero value.
	Declared []string `json:"declared,omitempty"`
	// Uncollected lists declared keys outside the controlled field set. Their values are never
	// read; the names are kept so "declared but not collected" is distinguishable from "absent".
	Uncollected []string `json:"uncollected,omitempty"`
	// Fingerprint is the #22-shaped service fingerprint. Its field values are already normalised
	// and contain no environment value.
	Fingerprint drift.Fingerprint `json:"fingerprint"`

	// Parsed references are local to one file. They are merged into the project envelope by the
	// collector and are never serialized on the service.
	envFiles        []string
	secrets         []string
	networks        []string
	inlineEnvValues bool
}

// SourceFile is one Compose file's metadata and, where safe, its local content.
//
// Content is local only (`json:"-"`): it is kept in the Agent's 0600 database for a controlled
// restore and is never uploaded. A sensitive file has no Content and ContentRetained is false.
type SourceFile struct {
	Path            string `json:"path"`
	SHA256          string `json:"sha256"`
	Size            int64  `json:"size"`
	Sensitive       bool   `json:"sensitive,omitempty"`
	ContentRetained bool   `json:"content_retained,omitempty"`
	Content         []byte `json:"-"`
}

// Snapshot is one versioned observation of one Compose project.
type Snapshot struct {
	Version string        `json:"version"`
	NodeID  domain.NodeID `json:"node_id"`
	Project string        `json:"project"`
	// WorkingDir is the project root the labels reported. It is a reference, not a read: the
	// snapshot records where the authority lives so a restore can be bound to the same directory.
	WorkingDir string    `json:"working_dir"`
	CapturedAt time.Time `json:"captured_at"`
	Digest     string    `json:"digest"`
	Complete   bool      `json:"complete"`
	// Protected reports that the project contains a container on the default protected list.
	// Such a project is observed but never restored.
	Protected  bool         `json:"protected,omitempty"`
	Services   []Service    `json:"services,omitempty"`
	Files      []SourceFile `json:"files,omitempty"`
	EnvFiles   []string     `json:"env_files,omitempty"`
	Secrets    []string     `json:"secrets,omitempty"`
	Networks   []string     `json:"networks,omitempty"`
	Volumes    []string     `json:"volumes,omitempty"`
	Containers []string     `json:"containers,omitempty"`
}

// SnapshotMeta is the bounded history entry returned by a listing.
type SnapshotMeta struct {
	NodeID       domain.NodeID `json:"node_id"`
	Project      string        `json:"project"`
	Digest       string        `json:"digest"`
	CapturedAt   time.Time     `json:"captured_at"`
	Complete     bool          `json:"complete"`
	ServiceCount int           `json:"service_count"`
	FileCount    int           `json:"file_count"`
}

// Meta returns the bounded listing entry of a snapshot.
func (s Snapshot) Meta() SnapshotMeta {
	return SnapshotMeta{
		NodeID:       s.NodeID,
		Project:      s.Project,
		Digest:       s.Digest,
		CapturedAt:   s.CapturedAt,
		Complete:     s.Complete,
		ServiceCount: len(s.Services),
		FileCount:    len(s.Files),
	}
}

// ServiceFingerprint builds the #22-shaped fingerprint of one service.
//
// The field names are stable machine values. The function is total for a bounded service: a
// caller that wants to refuse an oversized project checks the bounds first.
func ServiceFingerprint(project string, service Service) (drift.Fingerprint, error) {
	project = strings.TrimSpace(project)
	name := strings.TrimSpace(service.Name)
	if project == "" || name == "" {
		return drift.Fingerprint{}, errors.New("a project and service name are required")
	}
	fields := map[string]drift.Field{
		"project":      drift.NewField(project, false),
		"service":      drift.NewField(name, false),
		"image":        drift.NewField(service.Image, false),
		"image_digest": drift.NewField(service.ImageDigest, false),
		"ports":        drift.NewField(strings.Join(sortedUnique(service.Ports), ","), false),
		"env_names":    drift.NewField(strings.Join(sortedUnique(service.EnvNames), ","), false),
		"limits":       drift.NewField(renderLimits(service.Limits), false),
		"mounts":       drift.NewField(renderMounts(service.Mounts), false),
		"working_dir":  drift.NewField(strings.TrimSpace(service.WorkingDir), false),
		"replicas":     drift.NewField(strconv.Itoa(service.Replicas), false),
		"declared":     drift.NewField(strings.Join(sortedUnique(service.Declared), ","), false),
		"uncollected":  drift.NewField(strings.Join(sortedUnique(service.Uncollected), ","), false),
	}
	fingerprint, err := drift.Compute(drift.KindComposeService, project+"/"+name, fields)
	if err != nil {
		return drift.Fingerprint{}, err
	}
	fingerprint.DisplayName = project + "/" + name
	return fingerprint, nil
}

// computeFingerprints fills each service fingerprint and then the project digest.
func computeFingerprints(snapshot *Snapshot) error {
	if snapshot == nil {
		return errors.New("a snapshot is required")
	}
	if len(snapshot.Services) > MaxServices {
		return fmt.Errorf("%w: %d services exceeds the %d limit", ErrInvalid, len(snapshot.Services), MaxServices)
	}
	services := make([]Service, len(snapshot.Services))
	for index, service := range snapshot.Services {
		if err := ValidateServiceName(service.Name); err != nil {
			return err
		}
		if len(service.Ports) > MaxPorts || len(service.EnvNames) > MaxEnvNames ||
			len(service.Mounts) > MaxMounts {
			return fmt.Errorf("%w: service %q exceeds a controlled list bound", ErrInvalid, service.Name)
		}
		fingerprint, err := ServiceFingerprint(snapshot.Project, service)
		if err != nil {
			return err
		}
		service.Fingerprint = fingerprint
		service.Ports = sortedUnique(service.Ports)
		service.EnvNames = sortedUnique(service.EnvNames)
		service.Mounts = normaliseMounts(service.Mounts)
		service.Declared = sortedUnique(service.Declared)
		service.Uncollected = sortedUnique(service.Uncollected)
		services[index] = service
	}
	sort.Slice(services, func(i, j int) bool { return services[i].Name < services[j].Name })
	snapshot.Services = services
	snapshot.EnvFiles = sortedUnique(snapshot.EnvFiles)
	snapshot.Secrets = sortedUnique(snapshot.Secrets)
	snapshot.Networks = sortedUnique(snapshot.Networks)
	snapshot.Volumes = sortedUnique(snapshot.Volumes)
	snapshot.Containers = sortedUnique(snapshot.Containers)
	sort.Slice(snapshot.Files, func(i, j int) bool { return snapshot.Files[i].Path < snapshot.Files[j].Path })
	digest, err := ComputeDigest(*snapshot)
	if err != nil {
		return err
	}
	snapshot.Digest = digest
	return nil
}

// digestInput is the canonical shape hashed into Snapshot.Digest.
//
// Struct field order and sorted slices remove map iteration order and observation timestamps.
// Neither content bytes nor display names participate: the content is covered by each file's
// SHA-256 and the display name is metadata.
type digestInput struct {
	Version    string          `json:"version"`
	Project    string          `json:"project"`
	WorkingDir string          `json:"working_dir"`
	Complete   bool            `json:"complete"`
	Files      []digestFile    `json:"files"`
	Services   []digestService `json:"services"`
	EnvFiles   []string        `json:"env_files"`
	Secrets    []string        `json:"secrets"`
	Networks   []string        `json:"networks"`
	Volumes    []string        `json:"volumes"`
	Containers []string        `json:"containers"`
}

type digestFile struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	Sensitive bool   `json:"sensitive"`
}

type digestService struct {
	Key    string `json:"key"`
	Digest string `json:"digest"`
}

// ComputeDigest hashes the canonical representation of a snapshot.
func ComputeDigest(snapshot Snapshot) (string, error) {
	if strings.TrimSpace(snapshot.Project) == "" {
		return "", fmt.Errorf("%w: a project name is required", ErrInvalid)
	}
	if err := ValidateProjectName(snapshot.Project); err != nil {
		return "", err
	}
	files := make([]digestFile, 0, len(snapshot.Files))
	for _, file := range snapshot.Files {
		files = append(files, digestFile{Path: file.Path, SHA256: file.SHA256, Sensitive: file.Sensitive})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	services, err := serviceDigests(snapshot)
	if err != nil {
		return "", err
	}
	input := digestInput{
		Version:    SnapshotVersion,
		Project:    snapshot.Project,
		WorkingDir: snapshot.WorkingDir,
		Complete:   snapshot.Complete,
		Files:      files,
		Services:   services,
		EnvFiles:   sortedUnique(snapshot.EnvFiles),
		Secrets:    sortedUnique(snapshot.Secrets),
		Networks:   sortedUnique(snapshot.Networks),
		Volumes:    sortedUnique(snapshot.Volumes),
		Containers: sortedUnique(snapshot.Containers),
	}
	encoded, err := json.Marshal(input)
	if err != nil {
		return "", fmt.Errorf("encode snapshot digest input: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// serviceDigests extracts the sorted service key/digest pairs.
func serviceDigests(snapshot Snapshot) ([]digestService, error) {
	services := make([]digestService, 0, len(snapshot.Services))
	for _, service := range snapshot.Services {
		if service.Fingerprint.Digest == "" {
			return nil, fmt.Errorf("%w: service %q has no fingerprint", ErrInvalid, service.Name)
		}
		services = append(services, digestService{Key: service.Fingerprint.Key, Digest: service.Fingerprint.Digest})
	}
	sort.Slice(services, func(i, j int) bool { return services[i].Key < services[j].Key })
	return services, nil
}

// Verify checks a stored snapshot's identity and digest.
//
// It recomputes each service fingerprint and the project digest. A snapshot stored by another
// version, a changed field table or an edited row is refused rather than compared.
func Verify(snapshot Snapshot) error {
	if snapshot.Version != SnapshotVersion {
		return fmt.Errorf("%w: unsupported snapshot version %q", ErrInvalid, snapshot.Version)
	}
	if snapshot.NodeID == "" {
		return fmt.Errorf("%w: a node id is required", ErrInvalid)
	}
	if err := ValidateProjectName(snapshot.Project); err != nil {
		return err
	}
	if _, err := validateWorkingDirSyntax(snapshot.WorkingDir); err != nil {
		return err
	}
	if len(snapshot.Services) > MaxServices {
		return fmt.Errorf("%w: too many services", ErrInvalid)
	}
	files := make([]SourceFile, len(snapshot.Files))
	copy(files, snapshot.Files)
	snapshot.Files = files
	for index, service := range snapshot.Services {
		if err := ValidateServiceName(service.Name); err != nil {
			return err
		}
		if service.Fingerprint.Digest == "" {
			return fmt.Errorf("%w: service %q has no fingerprint", ErrInvalid, service.Name)
		}
		recomputed, err := ServiceFingerprint(snapshot.Project, service)
		if err != nil {
			return err
		}
		if recomputed.Digest != service.Fingerprint.Digest {
			return fmt.Errorf("%w: service %q fingerprint does not match its fields", ErrInvalid, service.Name)
		}
		snapshot.Services[index] = service
	}
	digest, err := ComputeDigest(snapshot)
	if err != nil {
		return err
	}
	if snapshot.Digest != digest {
		return fmt.Errorf("%w: snapshot digest does not match its content", ErrInvalid)
	}
	for _, file := range snapshot.Files {
		// The Control Plane projection never carries content: its file hashes are still covered
		// by the project digest, but there is no body here to verify. The Agent store does carry
		// the body, so a mismatch is caught before a restore plan is built.
		if !file.ContentRetained || len(file.Content) == 0 {
			continue
		}
		sum := sha256.Sum256(file.Content)
		if "sha256:"+hex.EncodeToString(sum[:]) != file.SHA256 {
			return fmt.Errorf("%w: file %q content does not match its hash", ErrInvalid, file.Path)
		}
	}
	return nil
}

// SafeJSON encodes the uploadable projection of a snapshot.
//
// SourceFile.Content is excluded by its JSON tag, so a caller cannot accidentally upload a
// Compose file body through this function.
func SafeJSON(snapshot Snapshot) ([]byte, error) {
	return json.Marshal(snapshot)
}

// ParseSnapshot decodes and verifies a stored snapshot.
func ParseSnapshot(raw []byte) (Snapshot, error) {
	if len(raw) == 0 {
		return Snapshot{}, fmt.Errorf("%w: empty snapshot document", ErrInvalid)
	}
	var snapshot Snapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return Snapshot{}, fmt.Errorf("%w: decode snapshot: %w", ErrInvalid, err)
	}
	if err := Verify(snapshot); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

// ValidateProjectName enforces the Compose project-name grammar.
//
// The grammar is the one Compose itself accepts: lower-case letters, digits, underscores and
// hyphens, starting with a letter or digit. The bound keeps a project name from becoming an
// unbounded key.
func ValidateProjectName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > 63 {
		return fmt.Errorf("%w: a project name of 1-63 characters is required", ErrInvalid)
	}
	if trimmed[0] == '-' || trimmed[0] == '_' {
		return fmt.Errorf("%w: a project name must start with a letter or digit", ErrInvalid)
	}
	for _, character := range trimmed {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= '0' && character <= '9':
		case character == '_' || character == '-':
		default:
			return fmt.Errorf("%w: a project name may contain only lower-case letters, digits, underscores and hyphens", ErrInvalid)
		}
	}
	return nil
}

// ValidateServiceName enforces a bounded Compose service name.
func ValidateServiceName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > MaxNameLength {
		return fmt.Errorf("%w: a service name of 1-%d characters is required", ErrInvalid, MaxNameLength)
	}
	for _, character := range trimmed {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '.' || character == '_' || character == '-':
		default:
			return fmt.Errorf("%w: service name %q contains an unsupported character", ErrInvalid, trimmed)
		}
	}
	return nil
}

// IsProtectedProject reports whether the default denylist refuses a project.
//
// The list is deliberately small and family-based. A Compose project that runs FleetOps itself,
// Kubernetes' system containers or the host's own Compose-managed plumbing is never snapshotted
// or restored by default. An empty name is refused because the Agent cannot prove it is not the
// protected target it failed to read.
func IsProtectedProject(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return true
	}
	lower := strings.ToLower(trimmed)
	protected := map[string]struct{}{
		"fleetops": {}, "fleetops-agent": {}, "fleetops-controlplane": {},
		"systemd": {}, "kube-system": {},
	}
	if _, found := protected[lower]; found {
		return true
	}
	prefixes := []string{"fleetops-", "kube-", "systemd-", "docker-"}
	for _, prefix := range prefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// sortedUnique returns the sorted, trimmed, non-empty unique values.
func sortedUnique(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" || !utf8.ValidString(trimmed) {
			continue
		}
		if _, duplicate := seen[trimmed]; duplicate {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}

// normaliseMounts sorts and de-duplicates the mount metadata list.
func normaliseMounts(mounts []Mount) []Mount {
	out := make([]Mount, 0, len(mounts))
	seen := make(map[string]struct{}, len(mounts))
	for _, mount := range mounts {
		mount.Type = strings.ToLower(strings.TrimSpace(mount.Type))
		mount.Name = strings.TrimSpace(mount.Name)
		mount.Target = strings.TrimSpace(mount.Target)
		if mount.Target == "" {
			continue
		}
		key := mount.Type + "\x00" + mount.Name + "\x00" + mount.Target
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, mount)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Target < out[j].Target
	})
	return out
}

// renderLimits renders a stable, machine-readable limit set.
func renderLimits(limits Limits) string {
	return strings.Join([]string{
		"memory=" + limits.Memory,
		"cpus=" + limits.CPUs,
		"pids=" + limits.PIDs,
		"cpu_shares=" + limits.CPUShares,
		"mem_reservation=" + limits.MemReserve,
	}, " ")
}

// renderMounts renders mount metadata without a host source path or any content.
func renderMounts(mounts []Mount) string {
	rendered := make([]string, 0, len(mounts))
	for _, mount := range normaliseMounts(mounts) {
		mode := "rw"
		if mount.ReadOnly {
			mode = "ro"
		}
		rendered = append(rendered, mount.Type+":"+mount.Name+":"+mount.Target+":"+mode)
	}
	sort.Strings(rendered)
	return strings.Join(rendered, "|")
}

// Restorable reports whether a snapshot may be used for a controlled restore.
//
// A complete snapshot is not enough: a sensitive file has no retained body, a protected project
// is never written, and every retained body must still match the file hash. The function returns a
// stable reason wrapped in ErrNotRestorable so a caller can explain the refusal without exposing
// any content.
func Restorable(snapshot Snapshot) error {
	if err := RestorableMetadata(snapshot); err != nil {
		return err
	}
	for _, file := range snapshot.Files {
		if len(file.Content) == 0 {
			return fmt.Errorf("%w: file %q has no retained body", ErrNotRestorable, file.Path)
		}
		sum := sha256.Sum256(file.Content)
		if "sha256:"+hex.EncodeToString(sum[:]) != file.SHA256 {
			return fmt.Errorf("%w: file %q no longer matches its hash", ErrNotRestorable, file.Path)
		}
	}
	return nil
}

// RestorableMetadata is Restorable without the local file bodies.
//
// The Control Plane reads the safe projection, which deliberately never carries a body. It can
// still decide whether a snapshot is a candidate for a restore plan: the flags and hashes are
// present, and the Agent rechecks the bodies before it asks the helper to apply anything.
func RestorableMetadata(snapshot Snapshot) error {
	if err := Verify(snapshot); err != nil {
		return fmt.Errorf("%w: %w", ErrNotRestorable, err)
	}
	if !snapshot.Complete {
		return fmt.Errorf("%w: the snapshot is incomplete", ErrNotRestorable)
	}
	if snapshot.Protected {
		return fmt.Errorf("%w: the project is on the protected denylist", ErrNotRestorable)
	}
	if IsProtectedProject(snapshot.Project) {
		return fmt.Errorf("%w: the project is on the protected denylist", ErrNotRestorable)
	}
	if len(snapshot.Files) == 0 {
		return fmt.Errorf("%w: the snapshot has no source files", ErrNotRestorable)
	}
	for _, file := range snapshot.Files {
		if file.Sensitive {
			return fmt.Errorf("%w: file %q is sensitive and has no retained body", ErrNotRestorable, file.Path)
		}
		if !file.ContentRetained || file.SHA256 == "" {
			return fmt.Errorf("%w: file %q has no retained body", ErrNotRestorable, file.Path)
		}
	}
	return nil
}
