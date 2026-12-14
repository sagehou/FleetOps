package composeconfig

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/files"
	"github.com/sagehou/FleetOps/internal/domain"
)

// SnapshotWriter persists a completed snapshot.
//
// The Agent's state store satisfies it. A nil writer is allowed for a read-only collection (a
// test or a one-off diagnostic); the collector then returns the snapshot without retaining it.
type SnapshotWriter interface {
	SaveSnapshot(ctx context.Context, snapshot Snapshot) error
}

// SnapshotLister returns the bounded version history of one project.
type SnapshotLister interface {
	ListSnapshots(ctx context.Context, nodeID domain.NodeID, project string, limit int) ([]SnapshotMeta, error)
}

// SnapshotStore is the complete Agent-local snapshot surface.
//
// It is deliberately separate from the Control Plane repository: the Compose file bodies stay on
// the node and the Control Plane receives only the safe projection.
type SnapshotStore interface {
	SnapshotWriter
	SnapshotReader
	SnapshotLister
}

// CollectorConfig configures a Collector.
type CollectorConfig struct {
	// NodeID is the enrolled Agent's node. Required.
	NodeID domain.NodeID
	// Projects is the adopted/managed project allowlist. An empty list collects nothing: the
	// Agent must not read a project an operator has not adopted.
	Projects []string
	// Containers lists the Agent's current containers. Required: the Compose labels are the only
	// discovery source for a project's working directory and config-file references.
	Containers func(ctx context.Context) ([]adapters.ContainerState, error)
	// Store persists snapshots. Optional.
	Store SnapshotWriter
	// Now supplies the capture instant. A nil function uses UTC system time.
	Now func() time.Time
	// MaxFileBytes bounds one Compose file. Zero uses MaxFileBytes.
	MaxFileBytes int64
	// MaxContentBytes bounds the content retained per file. Zero uses MaxContentBytes.
	MaxContentBytes int
	// Logger receives structured lines without configuration content. Nil discards.
	Logger *slog.Logger
}

// Collector reads adopted Compose projects and produces versioned snapshots.
type Collector struct {
	config  CollectorConfig
	allowed map[string]struct{}
	now     func() time.Time
	logger  *slog.Logger
}

// NewCollector validates a collector.
func NewCollector(config CollectorConfig) (*Collector, error) {
	if strings.TrimSpace(string(config.NodeID)) == "" {
		return nil, errors.New("composeconfig: a node id is required")
	}
	if config.Containers == nil {
		return nil, errors.New("composeconfig: a container source is required")
	}
	if config.MaxFileBytes <= 0 {
		config.MaxFileBytes = MaxFileBytes
	}
	if config.MaxContentBytes <= 0 {
		config.MaxContentBytes = MaxContentBytes
	}
	if config.MaxContentBytes > int(config.MaxFileBytes) {
		return nil, errors.New("composeconfig: the content limit must not exceed the file limit")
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
	return &Collector{
		config:  config,
		allowed: allowed,
		now:     config.Now,
		logger:  config.Logger,
	}, nil
}

// Collect observes every adopted project that is currently present on the node.
func (c *Collector) Collect(ctx context.Context) ([]Snapshot, error) {
	containers, err := c.config.Containers(ctx)
	if err != nil {
		return nil, fmt.Errorf("composeconfig: list containers: %w", err)
	}
	projects := make(map[string][]adapters.ContainerState)
	for _, container := range containers {
		project := strings.TrimSpace(container.ComposeProject)
		if project == "" {
			continue
		}
		if _, adopted := c.allowed[project]; !adopted {
			continue
		}
		projects[project] = append(projects[project], container)
	}
	names := make([]string, 0, len(projects))
	for project := range projects {
		names = append(names, project)
	}
	sort.Strings(names)
	snapshots := make([]Snapshot, 0, len(names))
	for _, project := range names {
		snapshot, collectErr := c.collectProject(ctx, project, projects[project])
		if collectErr != nil {
			c.logger.Warn("compose snapshot skipped",
				slog.String("project", project), slog.String("reason", collectErr.Error()))
			continue
		}
		snapshots = append(snapshots, snapshot)
	}
	return snapshots, nil
}

// CollectProject observes one adopted project.
func (c *Collector) CollectProject(ctx context.Context, project string) (Snapshot, error) {
	trimmed := strings.TrimSpace(project)
	if _, adopted := c.allowed[trimmed]; !adopted {
		return Snapshot{}, fmt.Errorf("%w: project is not adopted", ErrDenied)
	}
	containers, err := c.config.Containers(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf("composeconfig: list containers: %w", err)
	}
	group := make([]adapters.ContainerState, 0, len(containers))
	for _, container := range containers {
		if strings.TrimSpace(container.ComposeProject) == trimmed {
			group = append(group, container)
		}
	}
	if len(group) == 0 {
		return Snapshot{}, fmt.Errorf("%w: project is not currently observed", ErrInvalid)
	}
	return c.collectProject(ctx, trimmed, group)
}

// collectProject builds one snapshot from a project's containers.
func (c *Collector) collectProject(ctx context.Context, project string,
	containers []adapters.ContainerState) (Snapshot, error) {
	if err := ValidateProjectName(project); err != nil {
		return Snapshot{}, err
	}
	if IsProtectedProject(project) {
		return Snapshot{}, fmt.Errorf("%w: project is on the protected denylist", ErrDenied)
	}
	workingDir, configFiles, err := projectReferences(containers)
	if err != nil {
		return Snapshot{}, err
	}
	root, err := ValidateWorkingDir(workingDir)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot := Snapshot{
		Version:    SnapshotVersion,
		NodeID:     c.config.NodeID,
		Project:    project,
		WorkingDir: root,
		CapturedAt: c.now().UTC(),
		Complete:   true,
	}
	merged := newParseAccumulator()
	seenFiles := make(map[string]struct{}, len(configFiles))
	for _, reference := range configFiles {
		if err := ctx.Err(); err != nil {
			return Snapshot{}, err
		}
		relative, absolute, refErr := ValidateConfigRef(root, reference)
		if refErr != nil {
			c.logger.Warn("compose config file refused",
				slog.String("project", project), slog.String("reason", refErr.Error()))
			snapshot.Complete = false
			continue
		}
		if _, duplicate := seenFiles[relative]; duplicate {
			continue
		}
		seenFiles[relative] = struct{}{}
		file, fileErr := c.readFile(root, relative, absolute)
		snapshot.Files = append(snapshot.Files, file.source)
		if fileErr != nil {
			c.logger.Warn("compose config file not read",
				slog.String("project", project), slog.String("file", relative), slog.String("reason", fileErr.Error()))
			snapshot.Complete = false
			continue
		}
		if file.parsed == nil {
			// A sensitive or oversized file is metadata only. It still contributes no content
			// and no parsed services, and the snapshot is not restorable.
			snapshot.Complete = false
			continue
		}
		merged.merge(*file.parsed)
		if file.source.Sensitive || file.parsed.Incomplete {
			snapshot.Complete = false
		}
	}
	snapshot.EnvFiles = sortedUnique(merged.envFiles)
	snapshot.Secrets = sortedUnique(merged.secrets)
	snapshot.Networks = sortedUnique(merged.networks)
	snapshot.Volumes = sortedUnique(merged.volumes)
	overlayContainers(&snapshot, containers)
	for _, container := range containers {
		name := strings.TrimPrefix(strings.TrimSpace(container.Name), "/")
		if name == "" {
			continue
		}
		snapshot.Containers = append(snapshot.Containers, name)
		if domain.IsProtectedContainerName(name) {
			snapshot.Protected = true
			snapshot.Complete = false
		}
	}
	snapshot.Services = merged.services()
	if len(snapshot.Services) == 0 {
		// A project with containers but no readable service definition is an unreadable project,
		// not a project with no services.
		snapshot.Complete = false
	}
	if err := computeFingerprints(&snapshot); err != nil {
		return Snapshot{}, err
	}
	if c.config.Store != nil {
		if err := c.config.Store.SaveSnapshot(ctx, snapshot); err != nil {
			return Snapshot{}, fmt.Errorf("composeconfig: persist snapshot: %w", err)
		}
	}
	return snapshot, nil
}

// readFile reads and parses one Compose file, applying the sensitive boundary.
type readResult struct {
	source SourceFile
	parsed *parsedCompose
}

func (c *Collector) readFile(root, relative, absolute string) (readResult, error) {
	info, err := os.Lstat(absolute)
	if err != nil {
		return readResult{source: SourceFile{Path: relative}}, fmt.Errorf("%w: inspect the Compose file: %v", ErrDenied, err)
	}
	sensitivePath := files.IsSensitivePath(absolute)
	if sensitivePath {
		// A sensitive path is never opened. Its name and size are metadata; no hash and no
		// content are collected.
		return readResult{source: SourceFile{
			Path:      relative,
			Size:      info.Size(),
			Sensitive: true,
		}}, nil
	}
	read, err := ReadConfigFile(root, absolute, c.config.MaxFileBytes)
	if err != nil {
		return readResult{source: SourceFile{Path: relative, Size: info.Size()}}, err
	}
	source := SourceFile{
		Path:   relative,
		SHA256: read.SHA256,
		Size:   read.Size,
	}
	if read.Truncated {
		source.Sensitive = true
		return readResult{source: source}, nil
	}
	parsed, err := ParseCompose(read.Content)
	if err != nil {
		source.Sensitive = true
		return readResult{source: source}, err
	}
	if parsed.PrivateKey || parsed.InlineEnvValues {
		// The file contains a value the boundary forbids. The structure is still safe to
		// describe (names only), but the bytes are dropped and restore will refuse them.
		source.Sensitive = true
		return readResult{source: source, parsed: &parsed}, nil
	}
	if len(read.Content) <= c.config.MaxContentBytes {
		source.Content = append([]byte(nil), read.Content...)
		source.ContentRetained = true
	}
	return readResult{source: source, parsed: &parsed}, nil
}

// parseAccumulator merges the controlled projection of several Compose files.
type parseAccumulator struct {
	servicesMap map[string]*Service
	envFiles    []string
	secrets     []string
	networks    []string
	volumes     []string
}

func newParseAccumulator() *parseAccumulator {
	return &parseAccumulator{servicesMap: make(map[string]*Service)}
}

func (a *parseAccumulator) merge(parsed parsedCompose) {
	for name, incoming := range parsed.Services {
		current, found := a.servicesMap[name]
		if !found {
			cloned := *incoming
			cloned.Ports = append([]string(nil), incoming.Ports...)
			cloned.EnvNames = append([]string(nil), incoming.EnvNames...)
			cloned.Mounts = append([]Mount(nil), incoming.Mounts...)
			cloned.Declared = append([]string(nil), incoming.Declared...)
			cloned.Uncollected = append([]string(nil), incoming.Uncollected...)
			cloned.envFiles = append([]string(nil), incoming.envFiles...)
			cloned.secrets = append([]string(nil), incoming.secrets...)
			cloned.networks = append([]string(nil), incoming.networks...)
			a.servicesMap[name] = &cloned
			continue
		}
		mergeService(current, incoming)
	}
	a.envFiles = append(a.envFiles, parsed.EnvFiles...)
	a.secrets = append(a.secrets, parsed.Secrets...)
	a.networks = append(a.networks, parsed.Networks...)
	a.volumes = append(a.volumes, parsed.Volumes...)
}

func (a *parseAccumulator) services() []Service {
	names := make([]string, 0, len(a.servicesMap))
	for name := range a.servicesMap {
		names = append(names, name)
	}
	sort.Strings(names)
	services := make([]Service, 0, len(names))
	for _, name := range names {
		services = append(services, *a.servicesMap[name])
	}
	return services
}

// mergeService applies one override file to a service.
func mergeService(dst, src *Service) {
	if declaredKey(src, "image") {
		dst.Image = src.Image
	}
	if declaredKey(src, "working_dir") {
		dst.WorkingDir = src.WorkingDir
	}
	if declaredKey(src, "mem_limit") || declaredKey(src, "deploy.resources.limits.memory") {
		dst.Limits.Memory = src.Limits.Memory
	}
	if declaredKey(src, "mem_reservation") || declaredKey(src, "deploy.resources.reservations.memory") {
		dst.Limits.MemReserve = src.Limits.MemReserve
	}
	if declaredKey(src, "cpus") || declaredKey(src, "deploy.resources.limits.cpus") ||
		declaredKey(src, "deploy.resources.reservations.cpus") {
		dst.Limits.CPUs = src.Limits.CPUs
	}
	if declaredKey(src, "cpu_shares") {
		dst.Limits.CPUShares = src.Limits.CPUShares
	}
	if declaredKey(src, "pids_limit") || declaredKey(src, "deploy.resources.limits.pids") {
		dst.Limits.PIDs = src.Limits.PIDs
	}
	dst.Ports = appendUnique(dst.Ports, src.Ports...)
	dst.EnvNames = appendUnique(dst.EnvNames, src.EnvNames...)
	dst.Mounts = appendMounts(dst.Mounts, src.Mounts...)
	dst.Declared = appendUnique(dst.Declared, src.Declared...)
	dst.Uncollected = appendUnique(dst.Uncollected, src.Uncollected...)
	dst.envFiles = appendUnique(dst.envFiles, src.envFiles...)
	dst.secrets = appendUnique(dst.secrets, src.secrets...)
	dst.networks = appendUnique(dst.networks, src.networks...)
	dst.inlineEnvValues = dst.inlineEnvValues || src.inlineEnvValues
}

// overlayContainers adds the observed replica count and image digest.
func overlayContainers(snapshot *Snapshot, containers []adapters.ContainerState) {
	byService := make(map[string][]adapters.ContainerState)
	for _, container := range containers {
		service := strings.TrimSpace(container.ComposeService)
		if service == "" {
			continue
		}
		byService[service] = append(byService[service], container)
	}
	for index := range snapshot.Services {
		service := &snapshot.Services[index]
		group := byService[service.Name]
		service.Replicas = len(group)
		var digests, images []string
		for _, container := range group {
			if container.ImageDigest != "" {
				digests = append(digests, container.ImageDigest)
			} else if container.Image != "" {
				images = append(images, container.Image)
			}
		}
		service.ImageDigest = strings.Join(sortedUnique(digests), ",")
		if service.Image == "" {
			service.Image = firstNonEmpty(images)
		}
	}
}

// projectReferences reads the project's working directory and config files from the labels.
func projectReferences(containers []adapters.ContainerState) (string, []string, error) {
	var workingDir string
	var configFiles []string
	for _, container := range containers {
		candidate := strings.TrimSpace(container.ComposeWorkingDir)
		if candidate != "" {
			if workingDir == "" {
				workingDir = candidate
			} else if workingDir != candidate {
				return "", nil, fmt.Errorf("%w: containers report different project working directories", ErrConflict)
			}
		}
		configFiles = append(configFiles, container.ComposeConfigFiles...)
	}
	if workingDir == "" {
		return "", nil, fmt.Errorf("%w: the project has no working directory label", ErrInvalid)
	}
	configFiles = sortedUnique(configFiles)
	if len(configFiles) == 0 {
		return "", nil, fmt.Errorf("%w: the project has no config file reference", ErrInvalid)
	}
	if len(configFiles) > MaxFiles {
		return "", nil, fmt.Errorf("%w: the project references too many config files", ErrInvalid)
	}
	return workingDir, configFiles, nil
}

// declaredKey reports whether a service declared a controlled key.
func declaredKey(service *Service, key string) bool {
	for _, declared := range service.Declared {
		if declared == key {
			return true
		}
	}
	return false
}

// appendUnique appends values not already present.
func appendUnique(target []string, values ...string) []string {
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			continue
		}
		if !containsString(target, value) {
			target = append(target, value)
		}
	}
	return target
}

// appendMounts appends mount metadata not already present.
func appendMounts(target []Mount, values ...Mount) []Mount {
	for _, value := range values {
		key := value.Type + "\x00" + value.Name + "\x00" + value.Target
		duplicate := false
		for _, existing := range target {
			if existing.Type+"\x00"+existing.Name+"\x00"+existing.Target == key {
				duplicate = true
				break
			}
		}
		if !duplicate {
			target = append(target, value)
		}
	}
	return target
}

// firstNonEmpty returns the first trimmed non-empty value.
func firstNonEmpty(values []string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
