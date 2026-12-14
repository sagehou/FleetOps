package docker

import (
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
)

// Compose labels. They are the Engine's documented label vocabulary, not FleetOps values:
// Compose writes them and the adapter reads them, so they are stable wire strings.
const (
	// LabelComposeProject names the Compose project a container belongs to.
	LabelComposeProject = "com.docker.compose.project"
	// LabelComposeService names the Compose service a container implements.
	LabelComposeService = "com.docker.compose.service"
	// LabelComposeProjectWorkingDir is the directory Compose ran in.
	LabelComposeProjectWorkingDir = "com.docker.compose.project.working_dir"
	// LabelComposeConfigFiles is the comma-separated list of Compose files in use.
	LabelComposeConfigFiles = "com.docker.compose.project.config_files"
	// LabelComposeOneoff marks a one-off `docker compose run` container.
	LabelComposeOneoff = "com.docker.compose.oneoff"
	// LabelComposeVersion is the Compose file format version.
	LabelComposeVersion = "com.docker.compose.version"
)

// watchtowerLabelPrefix is the label namespace Watchtower owns. The adapter copies only keys in
// this namespace; every other label stays unread, so a business container's arbitrary label
// (which could contain a credential or a host path) cannot reach inventory through this field.
const watchtowerLabelPrefix = "com.centurylinklabs.watchtower"

// watchtowerLabelLimit bounds the copied label set and value length. Watchtower itself writes a
// handful of small labels; a larger set is not evidence this collector needs.
const (
	watchtowerLabelLimit      = 8
	watchtowerLabelValueLimit = 256
)

// watchtowerLabelPriority is the deterministic order for the labels the observer actually uses.
// Copying a random eight keys from a hostile container could otherwise omit the scope label and
// make identification depend on map iteration order.
var watchtowerLabelPriority = []string{
	watchtowerLabelPrefix,
	watchtowerLabelPrefix + ".scope",
	watchtowerLabelPrefix + ".enable",
	watchtowerLabelPrefix + ".monitor-only",
}

// watchtowerLabels copies the Watchtower label subset from the Engine's label map.
func watchtowerLabels(labels map[string]string) map[string]string {
	if len(labels) == 0 {
		return nil
	}
	out := make(map[string]string)
	copyLabel := func(key string) {
		if len(out) >= watchtowerLabelLimit {
			return
		}
		value, ok := labels[key]
		if !ok || len(value) > watchtowerLabelValueLimit {
			return
		}
		out[key] = value
	}
	for _, key := range watchtowerLabelPriority {
		copyLabel(key)
	}
	for key, value := range labels {
		if len(out) >= watchtowerLabelLimit {
			break
		}
		if key != watchtowerLabelPrefix && !strings.HasPrefix(key, watchtowerLabelPrefix+".") {
			continue
		}
		if _, copied := out[key]; copied || len(value) > watchtowerLabelValueLimit {
			continue
		}
		out[key] = value
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// containerName picks the most useful name for display.
//
// Inspect reports a single leading-slash name; the list endpoint reports all names with the
// slash. Both are stripped so the stored display name is the name an operator types.
func containerName(inspectName string, listNames []string) string {
	if trimmed := strings.TrimPrefix(strings.TrimSpace(inspectName), "/"); trimmed != "" {
		return trimmed
	}
	for _, candidate := range listNames {
		if trimmed := strings.TrimPrefix(strings.TrimSpace(candidate), "/"); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// chooseString returns the first non-empty candidate.
func chooseString(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// imageDigest normalises the digest the daemon reports.
//
// The Engine reports the image identity as "sha256:..." in ImageID. A reference such as
// "nginx:1.27@sha256:..." already carries a digest, and both are normalised to the
// algorithm-qualified form so the Control Plane compares one shape.
func imageDigest(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ""
	}
	// A reference with an explicit digest: keep the part after '@'.
	if _, digest, found := strings.Cut(trimmed, "@"); found {
		return strings.TrimSpace(digest)
	}
	return trimmed
}

// healthState reports the health-check result, or empty when the container has none.
//
// "none" and an absent block both mean no health check was configured, which is different
// from "unknown": reporting the literal "none" would store a state the contract's health
// vocabulary does not declare.
func healthState(health *struct {
	Status string `json:"Status"`
}) string {
	if health == nil {
		return ""
	}
	status := strings.ToLower(strings.TrimSpace(health.Status))
	if status == "" || status == "none" {
		return ""
	}
	return status
}

// portMappings renders published ports as "host:container/proto" strings.
//
// Unpublished ports (no host port) are omitted: they are not externally reachable, and
// listing them would suggest an exposure that does not exist. The output is sorted so two
// collections of an unchanged container produce identical reports, which keeps the
// inventory diff meaningful.
func portMappings(network map[string][]portBinding, summary []portBinding) []string {
	bindings := make([]portBinding, 0, len(summary))
	bindings = append(bindings, summary...)
	for _, list := range network {
		bindings = append(bindings, list...)
	}

	seen := make(map[string]struct{}, len(bindings))
	ports := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if binding.PublicPort <= 0 || binding.PrivatePort <= 0 {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(binding.Type))
		if proto == "" {
			proto = "tcp"
		}
		entry := strconv.Itoa(binding.PublicPort) + ":" + strconv.Itoa(binding.PrivatePort) + "/" + proto
		if _, duplicate := seen[entry]; duplicate {
			continue
		}
		seen[entry] = struct{}{}
		ports = append(ports, entry)
	}
	sort.Strings(ports)
	return ports
}

// splitConfigFiles parses the Compose config-files label into individual references.
//
// Compose joins the list with commas. A path can legally contain a comma, but Compose does
// not escape it, so the split is documented as best-effort: the alternative is to drop the
// label entirely, and a slightly imprecise reference is more useful than none. Empty
// entries are dropped rather than reported as an empty path.
func splitConfigFiles(value string) []string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, ",")
	files := make([]string, 0, len(parts))
	for _, part := range parts {
		if candidate := strings.TrimSpace(part); candidate != "" {
			files = append(files, candidate)
		}
	}
	if len(files) == 0 {
		return nil
	}
	return files
}

// mountMetadata reduces mounts to metadata.
//
// The source path is intentionally dropped (see adapters.MountRef): identifying a mount for
// a graph edge needs the destination and, for a volume, its name. Reporting the host path
// would leak the host's directory layout and is not needed for anything this Issue does.
func mountMetadata(mounts []struct {
	Type        string `json:"Type"`
	Name        string `json:"Name"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	Mode        string `json:"Mode"`
	ReadWrite   bool   `json:"RW"`
}) []adapters.MountRef {
	if len(mounts) == 0 {
		return nil
	}
	refs := make([]adapters.MountRef, 0, len(mounts))
	seen := make(map[string]struct{}, len(mounts))
	for _, mount := range mounts {
		destination := strings.TrimSpace(mount.Destination)
		if destination == "" {
			continue
		}
		key := destination
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		refs = append(refs, adapters.MountRef{
			Type:        strings.ToLower(strings.TrimSpace(mount.Type)),
			Name:        strings.TrimSpace(mount.Name),
			Destination: destination,
			ReadOnly:    !mount.ReadWrite,
		})
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Destination < refs[j].Destination })
	return refs
}

// validContainerID reports whether the daemon-supplied id is a plain identifier.
//
// The id becomes a path segment in the inspect URL, so it is validated as an identifier
// rather than trusted: a daemon (or a proxy in front of it) that returns "../info" must not
// be able to redirect the request to a different endpoint.
func validContainerID(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(trimmed) > 128 {
		return false
	}
	if strings.HasPrefix(trimmed, "-") {
		return false
	}
	if trimmed != path.Clean(trimmed) || trimmed != path.Base(trimmed) {
		return false
	}
	if strings.Contains(trimmed, "/") || strings.Contains(trimmed, "\\") ||
		strings.Contains(trimmed, "..") {
		return false
	}
	for _, char := range trimmed {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '.' || char == '_' || char == '-' || char == ':':
		default:
			return false
		}
	}
	return true
}

// chooseLabels returns the first non-empty label map.
func chooseLabels(candidates ...map[string]string) map[string]string {
	for _, candidate := range candidates {
		if len(candidate) > 0 {
			return candidate
		}
	}
	return nil
}
