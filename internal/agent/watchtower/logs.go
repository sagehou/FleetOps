// Package watchtower observes an existing Watchtower instance without taking over its work.
//
// Issue #23 is observation only. The package reads the container list and a bounded log tail
// through the read-only adapters; it has no method that pulls an image, recreates a container,
// changes a label or calls Watchtower's API. The only output is a structured observation and the
// correlation events the Control Plane projects.
//
// The log parser is deliberately conservative: it recognises the log families Watchtower has
// shipped since 1.5, and a version or format it cannot interpret is reported as unsupported
// instead of being treated as "no updates". That distinction is the point of the Issue.
package watchtower

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	shared "github.com/sagehou/FleetOps/internal/watchtower"
)

// Watchtower-owned labels. The Docker adapter copies only this namespace into
// adapters.ContainerState.Labels, so detection never reads an arbitrary container label.
const (
	// LabelInstance marks a container as Watchtower itself. It is used by deployments that run
	// a fork or an image whose repository name is not `watchtower`.
	LabelInstance = "com.centurylinklabs.watchtower"
	// LabelScope names the Watchtower scope. Watchtower writes it on both the instance and the
	// containers it watches, so the label alone does not identify the instance; an instance is
	// an image match or a container that carries this label together with the Watchtower image.
	LabelScope = "com.centurylinklabs.watchtower.scope"
	// LabelEnable marks a watched container. It is never sufficient on its own: every watched
	// container has it, and treating it as an instance marker would report every workload as
	// Watchtower.
	LabelEnable = "com.centurylinklabs.watchtower.enable"
)

// LogLine is one line of the Watchtower container log.
//
// Timestamp is the Engine's own timestamp when it supplied one. A zero timestamp is preserved;
// the observer uses the collection instant as the event instant only when the source supplied
// nothing, and the payload keeps that fallback visible in scan_at.
type LogLine struct {
	Timestamp time.Time
	Message   string
}

// ParsedUpdate is one completed container update parsed from the log.
type ParsedUpdate struct {
	ContainerName string
	Image         string
	At            time.Time
}

// ParsedFailure is one update failure parsed from the log. It carries no log text.
type ParsedFailure struct {
	ContainerName string
	At            time.Time
	Session       bool
}

// ParsedLogs is the bounded result of parsing one instance's log excerpt.
type ParsedLogs struct {
	Format         string
	Version        string
	VersionKnown   bool
	Supported      bool
	Detail         string
	LastActivityAt time.Time
	LastScanAt     time.Time
	Scans          []shared.ScanSummary
	Updates        []ParsedUpdate
	Failures       []ParsedFailure
	Skipped        int
	IgnoredLines   int
}

// InstanceDetected reports whether a container is a Watchtower instance.
//
// The image repository is the primary signal. The scope label is the secondary signal a scoped
// deployment relies on, but only for a container whose image is a Watchtower image: a watched
// service also carries the scope label, and classifying it as Watchtower would invent an
// instance that does not exist.
func InstanceDetected(container adapters.ContainerState) bool {
	if imageIsWatchtower(container.Image) {
		return true
	}
	if !imageIsWatchtowerFamily(container.Image) {
		return false
	}
	if _, marked := container.Labels[LabelInstance]; marked {
		return true
	}
	// A scoped Watchtower writes the scope label on the instance and on every container it
	// watches. The image-family check above is what keeps a watched service from becoming an
	// instance merely because it carries the same scope.
	_, scoped := container.Labels[LabelScope]
	return scoped
}

// Detect returns the Watchtower containers in observation order.
func Detect(containers []adapters.ContainerState) []adapters.ContainerState {
	out := make([]adapters.ContainerState, 0, len(containers))
	for _, container := range containers {
		if InstanceDetected(container) {
			out = append(out, container)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// imageIsWatchtower reports whether the repository's last path segment is `watchtower`.
func imageIsWatchtower(image string) bool {
	repository := imageRepository(image)
	last := repository
	if index := strings.LastIndex(repository, "/"); index >= 0 {
		last = repository[index+1:]
	}
	return last == "watchtower"
}

// imageIsWatchtowerFamily accepts a fork whose repository starts with `watchtower`, but only
// when the container also carries the explicit instance label.
func imageIsWatchtowerFamily(image string) bool {
	repository := imageRepository(image)
	last := repository
	if index := strings.LastIndex(repository, "/"); index >= 0 {
		last = repository[index+1:]
	}
	return strings.HasPrefix(last, "watchtower")
}

// imageRepository strips the tag and digest from an image reference.
func imageRepository(image string) string {
	trimmed := strings.TrimSpace(image)
	if index := strings.Index(trimmed, "@"); index >= 0 {
		trimmed = trimmed[:index]
	}
	lastSlash := strings.LastIndex(trimmed, "/")
	lastColon := strings.LastIndex(trimmed, ":")
	if lastColon > lastSlash {
		trimmed = trimmed[:lastColon]
	}
	return strings.ToLower(strings.TrimSpace(trimmed))
}

// ImageVersion returns the version encoded in the image tag, if it is a concrete one.
func ImageVersion(image string) (string, bool) {
	trimmed := strings.TrimSpace(image)
	if index := strings.Index(trimmed, "@"); index >= 0 {
		trimmed = trimmed[:index]
	}
	lastSlash := strings.LastIndex(trimmed, "/")
	lastColon := strings.LastIndex(trimmed, ":")
	if lastColon <= lastSlash {
		return "", false
	}
	tag := strings.TrimSpace(trimmed[lastColon+1:])
	if tag == "" || tag == "latest" || tag == "dev" || tag == "edge" || tag == "master" ||
		tag == "main" {
		return "", false
	}
	if _, _, _, ok := parseVersion(tag); !ok {
		return "", false
	}
	return strings.TrimPrefix(tag, "v"), true
}

// NormalizeName returns the container name without Docker's leading slash and quotes.
func NormalizeName(name string) string {
	trimmed := strings.TrimSpace(name)
	trimmed = strings.TrimPrefix(trimmed, "/")
	trimmed = strings.Trim(trimmed, `"'`)
	trimmed = strings.TrimSpace(trimmed)
	// A log line can suffix the stopped container with its id, for example `/web (abc123)`.
	if index := strings.Index(trimmed, " ("); index > 0 {
		trimmed = trimmed[:index]
	}
	return trimmed
}

var (
	versionPattern = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)`)
	bannerPattern  = regexp.MustCompile(`^Watchtower\s+(?:v)?([^\s]+)`)
	countPattern   = regexp.MustCompile(`([A-Za-z]+)=([0-9]+)`)
)

// ParseLogs parses one bounded excerpt.
//
// hintVersion is the version encoded in the image tag, when there is one. A log banner is more
// authoritative because it describes the running process, so it wins when both are present.
func ParseLogs(lines []LogLine, hintVersion string) ParsedLogs {
	result := ParsedLogs{Format: shared.LogFormatUnknown}
	formats := make(map[string]struct{}, 2)
	byContainer := make(map[string]ParsedUpdate)
	failures := make([]ParsedFailure, 0, 2)
	stopped := make(map[string]time.Time)
	for _, line := range lines {
		if line.Timestamp.After(result.LastActivityAt) {
			result.LastActivityAt = line.Timestamp
		}
		level, message, format := parseEnvelope(line.Message)
		if format != "" {
			formats[format] = struct{}{}
		}
		if message == "" {
			if strings.TrimSpace(line.Message) != "" {
				result.IgnoredLines++
			}
			continue
		}
		if level == "" {
			// A line without a level can still be a banner in a TTY stream; the message is
			// parsed, but an unrecognized line is not expected to carry a structured event.
			level = "info"
		}
		lower := strings.ToLower(message)
		switch {
		case strings.HasPrefix(message, "Watchtower "):
			if match := bannerPattern.FindStringSubmatch(message); match != nil {
				version := strings.TrimSpace(match[1])
				if major, minor, patch, ok := parseVersion(version); ok {
					if !result.VersionKnown {
						result.Version = version
						result.VersionKnown = true
					}
					result.Supported = versionWithinRange(major, minor, patch)
				} else {
					// A development or unknown banner is a known-unknown version: the format
					// may be readable, but no semantic compatibility can be claimed.
					result.Version = version
					result.VersionKnown = false
				}
			}
		case strings.HasPrefix(message, "Session done"):
			scan := parseSession(message, line.Timestamp)
			if scan.At.IsZero() {
				scan.At = line.Timestamp
			}
			if !scan.At.IsZero() {
				result.Scans = append(result.Scans, scan)
				if scan.At.After(result.LastScanAt) {
					result.LastScanAt = scan.At
				}
			}
			if scan.Failed > 0 {
				failures = append(failures, ParsedFailure{At: scan.At, Session: true})
			}
		case strings.HasPrefix(message, "Found new "):
			update, ok := parseFoundNew(message, line.Timestamp)
			if !ok {
				result.IgnoredLines++
				continue
			}
			mergeUpdate(byContainer, update)
		case strings.HasPrefix(message, "Stopping "):
			if name := afterVerb(message, "Stopping "); name != "" {
				stopped[name] = line.Timestamp
				mergeUpdate(byContainer, ParsedUpdate{ContainerName: name, At: line.Timestamp})
			}
		case strings.HasPrefix(message, "Creating "), strings.HasPrefix(message, "Started new container "),
			strings.HasPrefix(message, "Starting "):
			if name := updateContainerName(message); name != "" {
				update := byContainer[name]
				update.ContainerName = name
				if update.At.IsZero() {
					update.At = stopped[name]
				}
				if update.At.IsZero() {
					update.At = line.Timestamp
				}
				byContainer[name] = update
			}
		case strings.HasPrefix(message, "Skipping "):
			result.Skipped++
		default:
			if level == "error" || level == "fatal" || level == "panic" ||
				strings.Contains(lower, "error response from daemon") {
				name := failureContainer(message, byContainer)
				failures = append(failures, ParsedFailure{
					ContainerName: name,
					At:            line.Timestamp,
				})
			}
		}
	}

	switch {
	case len(formats) == 0:
		result.Format = shared.LogFormatUnknown
		result.Supported = false
		if len(lines) == 0 {
			result.Detail = shared.DetailLogFormatUnknown
		} else {
			result.Detail = shared.DetailLogFormatChanged
		}
	case len(formats) > 1:
		// Two families in one excerpt means the format changed under us. Refusing to correlate
		// is safer than silently parsing one half of the log with the other half's rules.
		result.Format = shared.LogFormatUnknown
		result.Supported = false
		result.Detail = shared.DetailLogFormatChanged
	default:
		for format := range formats {
			result.Format = format
		}
	}

	if result.Format != shared.LogFormatUnknown {
		if !result.VersionKnown && hintVersion != "" {
			if major, minor, patch, ok := parseVersion(hintVersion); ok {
				result.Version = hintVersion
				result.VersionKnown = true
				result.Supported = versionWithinRange(major, minor, patch)
			}
		}
		switch {
		case !result.VersionKnown:
			result.Supported = false
			result.Detail = shared.DetailLogVersionUnknown
		case result.Supported && result.IgnoredLines > 0:
			// A supported format with an unparsable update line is a format change, not proof
			// that nothing happened.
			result.Detail = shared.DetailLogFormatChanged
		case !result.Supported:
			result.Detail = shared.DetailLogVersionUnsupported
		default:
			result.Detail = shared.DetailWatchtowerFound
		}
	}

	result.Updates = make([]ParsedUpdate, 0, len(byContainer))
	for _, update := range byContainer {
		if update.At.IsZero() {
			update.At = result.LastScanAt
		}
		if update.At.IsZero() {
			update.At = result.LastActivityAt
		}
		result.Updates = append(result.Updates, update)
	}
	sort.Slice(result.Updates, func(i, j int) bool {
		if result.Updates[i].ContainerName != result.Updates[j].ContainerName {
			return result.Updates[i].ContainerName < result.Updates[j].ContainerName
		}
		return result.Updates[i].At.Before(result.Updates[j].At)
	})
	result.Failures = failures
	sort.Slice(result.Failures, func(i, j int) bool {
		if result.Failures[i].ContainerName != result.Failures[j].ContainerName {
			return result.Failures[i].ContainerName < result.Failures[j].ContainerName
		}
		return result.Failures[i].At.Before(result.Failures[j].At)
	})
	return result
}

// parseEnvelope extracts the level, message and recognized format from one line.
func parseEnvelope(line string) (level, message, format string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", "", ""
	}
	if strings.HasPrefix(trimmed, "{") {
		if doc, ok := parseJSONEnvelope(trimmed); ok {
			return doc.level, doc.message, shared.LogFormatJSON
		}
	}
	if level, message, ok := parseLogrusEnvelope(trimmed); ok {
		return level, message, shared.LogFormatLogrusText
	}
	return "", trimmed, ""
}

type jsonEnvelope struct {
	level   string
	message string
}

func parseJSONEnvelope(line string) (jsonEnvelope, bool) {
	// Avoid encoding/json on the hot path for a line that is only partly JSON: a strict
	// decode failure is exactly the "format changed" case the parser must not mistake for
	// a message.
	var doc struct {
		Level string `json:"level"`
		Msg   string `json:"msg"`
	}
	if err := json.Unmarshal([]byte(line), &doc); err != nil {
		return jsonEnvelope{}, false
	}
	if doc.Msg == "" {
		return jsonEnvelope{}, false
	}
	return jsonEnvelope{level: strings.ToLower(strings.TrimSpace(doc.Level)), message: doc.Msg}, true
}

func parseLogrusEnvelope(line string) (string, string, bool) {
	levelIndex := strings.Index(line, "level=")
	msgIndex := strings.Index(line, "msg=")
	if levelIndex < 0 || msgIndex < 0 {
		return "", "", false
	}
	level := strings.TrimSpace(line[levelIndex+len("level="):])
	if index := strings.IndexAny(level, " \t"); index >= 0 {
		level = level[:index]
	}
	level = strings.Trim(level, `"'`)
	message := strings.TrimSpace(line[msgIndex+len("msg="):])
	if strings.HasPrefix(message, `"`) {
		unquoted, trailing, ok := unquoteLogrus(message)
		if !ok {
			return "", "", false
		}
		message = unquoted
		// Watchtower writes the session totals as logrus fields after the quoted message:
		// msg="Session done" Failed=0 Scanned=3 Updated=1. They are part of the event, so
		// append them only for the message that carries counts.
		if trailing != "" && strings.HasPrefix(message, "Session done") {
			message += " " + trailing
		}
	}
	if message == "" {
		return "", "", false
	}
	return strings.ToLower(level), message, true
}

// unquoteLogrus reads a quoted logrus value, including backslash escapes. It returns false when
// the value is unterminated, which is a format change rather than a message.
func unquoteLogrus(value string) (string, string, bool) {
	var builder strings.Builder
	escaped := false
	for index := 1; index < len(value); index++ {
		char := value[index]
		switch {
		case escaped:
			switch char {
			case 'n':
				builder.WriteByte('\n')
			case 'r':
				builder.WriteByte('\r')
			case 't':
				builder.WriteByte('\t')
			default:
				builder.WriteByte(char)
			}
			escaped = false
		case char == '\\':
			escaped = true
		case char == '"':
			return builder.String(), strings.TrimSpace(value[index+1:]), true
		default:
			builder.WriteByte(char)
		}
	}
	return "", "", false
}

func parseSession(message string, at time.Time) shared.ScanSummary {
	scan := shared.ScanSummary{At: at}
	for _, match := range countPattern.FindAllStringSubmatch(message, -1) {
		value, err := strconv.Atoi(match[2])
		if err != nil || value < 0 {
			continue
		}
		switch strings.ToLower(match[1]) {
		case "scanned":
			scan.Scanned = value
		case "updated":
			scan.Updated = value
		case "failed":
			scan.Failed = value
		case "skipped":
			scan.Skipped = value
		}
	}
	return scan
}

func parseFoundNew(message string, at time.Time) (ParsedUpdate, bool) {
	const marker = " image for "
	index := strings.LastIndex(message, marker)
	if index < 0 {
		return ParsedUpdate{}, false
	}
	image := ""
	if index > len("Found new ") {
		image = strings.TrimSpace(message[len("Found new "):index])
	}
	name := NormalizeName(message[index+len(marker):])
	if name == "" {
		return ParsedUpdate{}, false
	}
	if image == "" {
		// A newer Watchtower can move the image out of this line; the container name is still
		// real evidence, but an empty image must not be stored as a value.
		image = ""
	}
	return ParsedUpdate{ContainerName: name, Image: image, At: at}, true
}

func afterVerb(message, verb string) string {
	rest := strings.TrimSpace(strings.TrimPrefix(message, verb))
	if rest == "" {
		return ""
	}
	return NormalizeName(rest)
}

func updateContainerName(message string) string {
	for _, prefix := range []string{"Creating ", "Started new container ", "Starting "} {
		if strings.HasPrefix(message, prefix) {
			return afterVerb(message, prefix)
		}
	}
	return ""
}

func failureContainer(message string, updates map[string]ParsedUpdate) string {
	for _, marker := range []string{"container ", "for "} {
		index := strings.LastIndex(message, marker)
		if index < 0 {
			continue
		}
		candidate := NormalizeName(message[index+len(marker):])
		if candidate == "" {
			continue
		}
		if _, known := updates[candidate]; known {
			return candidate
		}
	}
	return ""
}

func mergeUpdate(updates map[string]ParsedUpdate, update ParsedUpdate) {
	if update.ContainerName == "" {
		return
	}
	existing, found := updates[update.ContainerName]
	if !found {
		updates[update.ContainerName] = update
		return
	}
	if existing.Image == "" {
		existing.Image = update.Image
	}
	if update.Image != "" {
		existing.Image = update.Image
	}
	if existing.At.IsZero() || (!update.At.IsZero() && update.At.Before(existing.At)) {
		existing.At = update.At
	}
	updates[update.ContainerName] = existing
}

// parseVersion reads `major.minor.patch` with an optional leading v and a trailing suffix.
func parseVersion(value string) (major, minor, patch int, ok bool) {
	match := versionPattern.FindStringSubmatch(strings.TrimSpace(value))
	if match == nil {
		return 0, 0, 0, false
	}
	parsed := make([]int, 0, 3)
	for _, part := range match[1:] {
		number, err := strconv.Atoi(part)
		if err != nil {
			return 0, 0, 0, false
		}
		parsed = append(parsed, number)
	}
	return parsed[0], parsed[1], parsed[2], true
}

// versionWithinRange reports the supported Watchtower generation: 1.5.0 <= v < 2.0.0.
func versionWithinRange(major, minor, patch int) bool {
	if major != 1 {
		return false
	}
	if minor > 5 {
		return true
	}
	if minor == 5 {
		return patch >= 0
	}
	return false
}
