// Package drift owns configuration fingerprints, structured configuration diffs and the
// redaction rules that keep secret values out of them.
//
// # Why a fingerprint is more than a hash of a file
//
// A configuration observation has two jobs. It must answer "is this different from what was
// confirmed" without depending on field order or on observation timestamps, and it must be able
// to explain *which* field changed after a restart, when the previous value is no longer in
// memory. The package therefore stores one hash per field next to a canonical digest. The field
// hash lets a later comparison name the field; the digest is the stable identity of the whole
// configuration. Neither stores a secret value, and a sensitive field is rendered as a
// placeholder in every diff and event payload.
//
// # What is deliberately absent
//
// The package has no host access, no database and no clock of its own. The Agent collects typed
// observations and the Control Plane stores the events this package produces; both use the same
// canonicalisation rules, so a change detected on the node is described with the same field
// names after it reaches the server.
package drift

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Version is the fingerprint schema version carried by every fingerprint and event payload.
//
// It is part of the digest input, so changing the field set or the normalisation rules requires a
// new version. A stored fingerprint with another version is not compared: "different" is not a
// safe answer when the two values were computed by different rules.
const Version = "fleetops.config-fingerprint/v1"

// Redacted is the only value a sensitive field ever exposes.
//
// The literal is deliberately stable and machine-readable. A translator or a renderer may show
// it to an operator, but no code may replace it with the original value.
const Redacted = "<redacted>"

// Bounds keep one hostile or accidental configuration from becoming an unbounded event.
const (
	// MaxFields is the maximum number of fields one fingerprint may carry.
	MaxFields = 128
	// MaxFieldValueBytes is the maximum stored value length. The digest covers the full value;
	// only the display value is truncated, so a change past the limit is still detected.
	MaxFieldValueBytes = 8 << 10
	// MaxDiffLines is the default number of content lines one diff may carry.
	MaxDiffLines = 200
	// MaxDiffBytes is the default encoded size of the content portion of one diff.
	MaxDiffBytes = 16 << 10
	// MaxContentBytes is the maximum previous file content kept for a content diff.
	MaxContentBytes = 1 << 20
	// maxDisplayValue bounds one value rendered inside a field change.
	maxDisplayValue = 256
	// maxLineBytes bounds one rendered content-diff line.
	maxLineBytes = 512
)

// Kind is the kind of configuration being fingerprinted.
type Kind string

// Declared fingerprint kinds. They are machine identifiers and are never localized.
const (
	// KindDockerContainer is one container's observed configuration.
	KindDockerContainer Kind = "docker_container"
	// KindComposeService is one Compose service's observed configuration, aggregated from the
	// containers that belong to it.
	KindComposeService Kind = "compose_service"
	// KindSystemdUnit is one systemd unit's controlled properties.
	KindSystemdUnit Kind = "systemd_unit"
	// KindAgentConfig is the Agent's effective local configuration.
	KindAgentConfig Kind = "agent_config"
	// KindFile is one registered file's metadata, content hash and (where allowed) text diff.
	KindFile Kind = "file"
)

// Kinds lists every declared fingerprint kind in a stable order.
func Kinds() []Kind {
	return []Kind{KindDockerContainer, KindComposeService, KindSystemdUnit, KindAgentConfig, KindFile}
}

// Valid reports whether the value is a declared kind.
func (k Kind) Valid() bool {
	switch k {
	case KindDockerContainer, KindComposeService, KindSystemdUnit, KindAgentConfig, KindFile:
		return true
	default:
		return false
	}
}

// ParseKind validates a stored or reported kind.
func ParseKind(value string) (Kind, error) {
	kind := Kind(value)
	if !kind.Valid() {
		return "", fmt.Errorf("undeclared configuration kind %q", value)
	}
	return kind, nil
}

// ChangeType is the shape of one configuration change.
type ChangeType string

// Declared change types. `permission_changed` is distinct from `modified` so an operator can
// tell a content edit from a chmod without reading the field list.
const (
	ChangeAdded      ChangeType = "added"
	ChangeRemoved    ChangeType = "removed"
	ChangeModified   ChangeType = "modified"
	ChangePermission ChangeType = "permission_changed"
	ChangeRecovered  ChangeType = "recovered"
)

// Valid reports whether the value is a declared change type.
func (c ChangeType) Valid() bool {
	switch c {
	case ChangeAdded, ChangeRemoved, ChangeModified, ChangePermission, ChangeRecovered:
		return true
	default:
		return false
	}
}

// Classification separates an expected rollout from an unplanned edit.
type Classification string

// Declared classifications. An expected change is adopted immediately and recorded at `info`
// severity; an unplanned change is debounced and remains the active drift until it is reverted or
// confirmed.
const (
	ClassificationExpected  Classification = "expected_change"
	ClassificationUnplanned Classification = "unplanned_change"
)

// Valid reports whether the value is a declared classification.
func (c Classification) Valid() bool {
	return c == ClassificationExpected || c == ClassificationUnplanned
}

// Field is one named configuration value.
//
// Value is safe to render: for a sensitive field it is always Redacted. Hash covers the full raw
// value and is what a later comparison uses, so a secret can be detected without being stored.
type Field struct {
	Value     string `json:"value"`
	Sensitive bool   `json:"sensitive,omitempty"`
	Hash      string `json:"hash,omitempty"`
}

// NewField builds a field and hashes its raw value.
func NewField(value string, sensitive bool) Field {
	return Field{Value: value, Sensitive: sensitive, Hash: hashValue(value)}
}

// Fingerprint is one configuration observation.
type Fingerprint struct {
	Version string `json:"version"`
	Kind    Kind   `json:"kind"`
	// Key is the stable resource key within the kind: a container id, a project/service pair, a
	// unit name, an Agent configuration name or a registered path.
	Key string `json:"key"`
	// ResourceID is the stable Resource Graph identity when one exists. It is empty for Agent
	// configuration and for files, which are not graph resources in this Issue.
	ResourceID string `json:"resource_id,omitempty"`
	// DisplayName is a bounded human-readable label. It is metadata and does not participate in
	// change detection beyond being part of the canonical digest.
	DisplayName string `json:"display_name,omitempty"`
	// Digest is the canonical hash of the version, kind, key and field hashes.
	Digest string `json:"digest"`
	// Fields holds the display values and per-field hashes.
	Fields map[string]Field `json:"fields"`
	// Sensitive marks a fingerprint whose content must never be read or rendered. Sensitive
	// files are hashed only.
	Sensitive bool `json:"sensitive,omitempty"`
	// Content is the bounded previous text kept for a content diff. It is only ever set for a
	// non-sensitive file whose registration allows a diff. It is stored in the Agent's 0600
	// database and never uploaded.
	Content []byte `json:"content,omitempty"`
	// ContentDiffAllowed reports that a content diff was permitted for this fingerprint.
	ContentDiffAllowed bool `json:"content_diff_allowed,omitempty"`
	// ContentTruncated reports that the file exceeded the content-diff limit.
	ContentTruncated bool `json:"content_truncated,omitempty"`
}

// StorageKey is the unique key of a fingerprint across kinds.
//
// Kind and key are joined with a NUL byte, which neither may contain. A bare path and a unit name
// therefore cannot collide even though both are strings.
func StorageKey(kind Kind, key string) string {
	return string(kind) + "\x00" + key
}

// KeyOf returns the storage key of a fingerprint.
func (f Fingerprint) KeyOf() string { return StorageKey(f.Kind, f.Key) }

// Compute builds a fingerprint from named fields.
//
// Field values are hashed in full, including sensitive values. The stored Value of a sensitive
// field is Redacted before the fingerprint leaves this function, so a caller cannot accidentally
// log or upload the original.
func Compute(kind Kind, key string, fields map[string]Field) (Fingerprint, error) {
	return compute(kind, key, "", "", false, fields, nil, false, false)
}

// ComputeFile builds a file fingerprint with its bounded content and redaction flags.
//
// The content hash is expected to be supplied as the `sha256` field by the file collector; it is
// part of the canonical digest like every other field.
func ComputeFile(key, resourceID, displayName string, sensitive bool, fields map[string]Field,
	content []byte, contentAllowed, contentTruncated bool) (Fingerprint, error) {
	return compute(KindFile, key, resourceID, displayName, sensitive, fields, content,
		contentAllowed, contentTruncated)
}

// compute is the single constructor behind Compute and ComputeFile.
func compute(kind Kind, key, resourceID, displayName string, sensitive bool,
	fields map[string]Field, content []byte, contentAllowed, contentTruncated bool) (Fingerprint, error) {
	if !kind.Valid() {
		return Fingerprint{}, fmt.Errorf("undeclared configuration kind %q", kind)
	}
	key = strings.TrimSpace(key)
	if key == "" || len(key) > 512 || containsControl(key) {
		return Fingerprint{}, errors.New("a configuration key of 1-512 printable characters is required")
	}
	if len(resourceID) > 128 {
		return Fingerprint{}, errors.New("resource id exceeds 128 characters")
	}
	if len(displayName) > 256 {
		displayName = truncateRunes(displayName, 256)
	}

	normalised, err := normaliseFields(fields)
	if err != nil {
		return Fingerprint{}, err
	}

	fingerprint := Fingerprint{
		Version:            Version,
		Kind:               kind,
		Key:                key,
		ResourceID:         resourceID,
		DisplayName:        displayName,
		Fields:             normalised,
		Sensitive:          sensitive,
		ContentDiffAllowed: contentAllowed && !sensitive && len(content) > 0,
		ContentTruncated:   contentTruncated,
	}
	if contentAllowed && !sensitive && len(content) > 0 {
		fingerprint.Content = append([]byte(nil), content...)
	}
	fingerprint.Digest = canonicalDigest(fingerprint)
	return fingerprint, nil
}

// normaliseFields validates and normalises the field table.
func normaliseFields(fields map[string]Field) (map[string]Field, error) {
	if len(fields) > MaxFields {
		return nil, fmt.Errorf("configuration has %d fields, limit is %d", len(fields), MaxFields)
	}
	normalised := make(map[string]Field, len(fields))
	for name, field := range fields {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" || len(trimmed) > 128 || strings.ContainsRune(trimmed, 0) {
			return nil, fmt.Errorf("invalid configuration field name %q", name)
		}
		if _, duplicate := normalised[trimmed]; duplicate {
			return nil, fmt.Errorf("configuration field %q is reported twice", trimmed)
		}
		fullValue := field.Value
		display := fullValue
		if len(display) > MaxFieldValueBytes {
			display = display[:MaxFieldValueBytes]
		}
		if field.Sensitive {
			display = Redacted
		}
		normalised[trimmed] = Field{
			Value:     display,
			Sensitive: field.Sensitive,
			Hash:      hashValue(fullValue),
		}
	}
	return normalised, nil
}

// canonicalDigest hashes a canonical representation of the fingerprint.
//
// Map iteration order is removed by sorting field names. Timestamps and observation instants are
// absent by construction: they describe when a value was read, not what the value is.
func canonicalDigest(fingerprint Fingerprint) string {
	var builder strings.Builder
	builder.WriteString(`{"version":`)
	writeJSONString(&builder, fingerprint.Version)
	builder.WriteString(`,"kind":`)
	writeJSONString(&builder, string(fingerprint.Kind))
	builder.WriteString(`,"key":`)
	writeJSONString(&builder, fingerprint.Key)
	builder.WriteString(`,"sensitive":`)
	if fingerprint.Sensitive {
		builder.WriteString("true")
	} else {
		builder.WriteString("false")
	}
	builder.WriteString(`,"fields":{`)
	names := make([]string, 0, len(fingerprint.Fields))
	for name := range fingerprint.Fields {
		names = append(names, name)
	}
	sort.Strings(names)
	for index, name := range names {
		if index > 0 {
			builder.WriteString(",")
		}
		writeJSONString(&builder, name)
		builder.WriteString(`:{"hash":`)
		writeJSONString(&builder, fingerprint.Fields[name].Hash)
		builder.WriteString(`,"sensitive":`)
		if fingerprint.Fields[name].Sensitive {
			builder.WriteString("true")
		} else {
			builder.WriteString("false")
		}
		builder.WriteString("}")
	}
	builder.WriteString("}}")
	return "sha256:" + hashValue(builder.String())
}

// hashValue returns the lowercase SHA-256 of value.
func hashValue(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// writeJSONString appends a JSON string literal.
func writeJSONString(builder *strings.Builder, value string) {
	encoded, err := json.Marshal(value)
	if err != nil {
		// A string cannot fail to marshal; keep the function total without panicking.
		builder.WriteString(`""`)
		return
	}
	builder.Write(encoded)
}

// FieldChange is one changed field.
//
// Before and After are display values: a safe value is shown (bounded) and a sensitive value is
// Redacted. The Sensitive flag lets a renderer label the pair without having to guess from the
// placeholder.
type FieldChange struct {
	Field     string     `json:"field"`
	Change    ChangeType `json:"change"`
	Before    string     `json:"before,omitempty"`
	After     string     `json:"after,omitempty"`
	Sensitive bool       `json:"sensitive,omitempty"`
	// beforeHash and afterHash participate in the change digest but are never serialized.
	// Without them two different secret values would render as the same "<redacted>" pair and
	// the debouncer would treat a new secret as a repeat of the old one.
	beforeHash string
	afterHash  string
}

// ContentLine is one line of a content diff.
type ContentLine struct {
	Number int    `json:"number"`
	Text   string `json:"text"`
}

// ContentDiff is a structured line diff. It is never a raw string diff: a renderer reads the
// added and removed lists directly.
type ContentDiff struct {
	Added     []ContentLine `json:"added,omitempty"`
	Removed   []ContentLine `json:"removed,omitempty"`
	Truncated bool          `json:"truncated,omitempty"`
}

// Change is one structured configuration change.
type Change struct {
	Kind           Kind
	Key            string
	ResourceID     string
	DisplayName    string
	Type           ChangeType
	Classification Classification
	Fields         []FieldChange
	Content        *ContentDiff
	// DiffDigest identifies this exact change. It is stable across repeated observations and
	// across a restart, which is what lets the debouncer recognise the same drift instead of
	// starting a new episode.
	DiffDigest string
	Truncated  bool
}

// Compare builds the structured change between a previous and a current fingerprint.
//
// A nil previous means the resource was added; a nil current means it was removed. An unchanged
// pair returns false. The classification defaults to unplanned; the engine sets expected changes.
func Compare(previous, current *Fingerprint) (Change, bool) {
	return CompareWithLimits(previous, current, MaxDiffLines, MaxDiffBytes)
}

// CompareWithLimits is Compare with caller-supplied content-diff bounds.
func CompareWithLimits(previous, current *Fingerprint, maxLines, maxBytes int) (Change, bool) {
	switch {
	case previous == nil && current == nil:
		return Change{}, false
	case previous == nil:
		change := buildChange(*current, ChangeAdded, nil, current, maxLines, maxBytes)
		return change, true
	case current == nil:
		change := buildChange(*previous, ChangeRemoved, previous, nil, maxLines, maxBytes)
		return change, true
	}
	if sameFingerprint(*previous, *current) {
		return Change{}, false
	}
	change := buildChange(*current, ChangeModified, previous, current, maxLines, maxBytes)
	if change.Type == ChangeModified && onlyPermissionFields(change.Fields) {
		change.Type = ChangePermission
	}
	change.DiffDigest = changeDigest(change)
	return change, true
}

// buildChange fills a change for one side or both.
func buildChange(identity Fingerprint, changeType ChangeType, previous, current *Fingerprint,
	maxLines, maxBytes int) Change {
	change := Change{
		Kind:           identity.Kind,
		Key:            identity.Key,
		ResourceID:     identity.ResourceID,
		DisplayName:    identity.DisplayName,
		Type:           changeType,
		Classification: ClassificationUnplanned,
	}
	fields := fieldNames(previous, current)
	for _, name := range fields {
		beforeField, hasBefore := fieldOf(previous, name)
		afterField, hasAfter := fieldOf(current, name)
		if changeType == ChangeModified && hasBefore && hasAfter &&
			beforeField.Hash == afterField.Hash {
			continue
		}
		fieldChange := FieldChange{
			Field:     name,
			Change:    changeType,
			Sensitive: (hasBefore && beforeField.Sensitive) || (hasAfter && afterField.Sensitive),
		}
		if hasBefore {
			if changeType == ChangeRemoved {
				fieldChange.Change = ChangeRemoved
			}
			fieldChange.Before = displayValue(beforeField)
			fieldChange.beforeHash = beforeField.Hash
		}
		if hasAfter {
			if changeType == ChangeAdded {
				fieldChange.Change = ChangeAdded
			}
			fieldChange.After = displayValue(afterField)
			fieldChange.afterHash = afterField.Hash
		}
		if changeType == ChangeModified {
			switch {
			case !hasBefore:
				fieldChange.Change = ChangeAdded
			case !hasAfter:
				fieldChange.Change = ChangeRemoved
			}
		}
		change.Fields = append(change.Fields, fieldChange)
	}

	if changeType == ChangeModified && previous != nil && current != nil &&
		previous.ContentDiffAllowed && current.ContentDiffAllowed && !previous.Sensitive && !current.Sensitive {
		change.Content = DiffContent(previous.Content, current.Content, maxLines, maxBytes)
		change.Truncated = change.Content != nil && change.Content.Truncated
	}
	change.DiffDigest = changeDigest(change)
	return change
}

// sameFingerprint reports whether two observations describe the same configuration.
func sameFingerprint(previous, current Fingerprint) bool {
	if previous.Version != current.Version || previous.Kind != current.Kind ||
		previous.Key != current.Key || previous.Digest != current.Digest ||
		previous.Sensitive != current.Sensitive {
		return false
	}
	if len(previous.Fields) != len(current.Fields) {
		return false
	}
	for name, field := range previous.Fields {
		other, found := current.Fields[name]
		if !found || field.Hash != other.Hash || field.Sensitive != other.Sensitive {
			return false
		}
	}
	return true
}

// fieldNames returns the sorted union of both field tables.
func fieldNames(previous, current *Fingerprint) []string {
	names := make(map[string]struct{})
	if previous != nil {
		for name := range previous.Fields {
			names[name] = struct{}{}
		}
	}
	if current != nil {
		for name := range current.Fields {
			names[name] = struct{}{}
		}
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	return ordered
}

// fieldOf returns one field from a fingerprint, if present.
func fieldOf(fingerprint *Fingerprint, name string) (Field, bool) {
	if fingerprint == nil {
		return Field{}, false
	}
	field, found := fingerprint.Fields[name]
	return field, found
}

// displayValue renders a field value for a diff.
func displayValue(field Field) string {
	if field.Sensitive {
		return Redacted
	}
	if len(field.Value) > maxDisplayValue {
		return truncateRunes(field.Value, maxDisplayValue)
	}
	return field.Value
}

// onlyPermissionFields reports whether a change is only ownership or mode.
func onlyPermissionFields(fields []FieldChange) bool {
	if len(fields) == 0 {
		return false
	}
	for _, field := range fields {
		switch field.Field {
		case "uid", "gid", "mode":
		default:
			return false
		}
	}
	return true
}

// changeDigest hashes a change without any wall-clock value, so a retry or a restart recognises
// the same drift.
func changeDigest(change Change) string {
	var builder strings.Builder
	builder.WriteString(`{"version":`)
	writeJSONString(&builder, Version)
	builder.WriteString(`,"kind":`)
	writeJSONString(&builder, string(change.Kind))
	builder.WriteString(`,"key":`)
	writeJSONString(&builder, change.Key)
	builder.WriteString(`,"type":`)
	writeJSONString(&builder, string(change.Type))
	builder.WriteString(`,"classification":`)
	writeJSONString(&builder, string(change.Classification))
	builder.WriteString(`,"fields":[`)
	for index, field := range change.Fields {
		if index > 0 {
			builder.WriteString(",")
		}
		builder.WriteString(`{"name":`)
		writeJSONString(&builder, field.Field)
		builder.WriteString(`,"change":`)
		writeJSONString(&builder, string(field.Change))
		builder.WriteString(`,"before":`)
		writeJSONString(&builder, field.Before)
		builder.WriteString(`,"after":`)
		writeJSONString(&builder, field.After)
		builder.WriteString(`,"sensitive":`)
		if field.Sensitive {
			builder.WriteString("true")
		} else {
			builder.WriteString("false")
		}
		builder.WriteString(`,"before_hash":`)
		writeJSONString(&builder, field.beforeHash)
		builder.WriteString(`,"after_hash":`)
		writeJSONString(&builder, field.afterHash)
		builder.WriteString("}")
	}
	builder.WriteString(`],"content":`)
	if change.Content == nil {
		builder.WriteString("null")
	} else {
		contentJSON, err := json.Marshal(change.Content)
		if err != nil {
			builder.WriteString("null")
		} else {
			builder.Write(contentJSON)
		}
	}
	builder.WriteString("}")
	return "sha256:" + hashValue(builder.String())
}

// DiffContent returns a bounded, redacted line diff.
//
// It trims the common prefix and suffix first, which makes a single edit readable without a
// general-purpose diff algorithm and without an O(n*m) allocation. The changed middle is then
// reported as removed and added lines. The function is total: a nil result means there is no
// visible difference or the content was not available.
func DiffContent(before, after []byte, maxLines, maxBytes int) *ContentDiff {
	if maxLines <= 0 {
		maxLines = MaxDiffLines
	}
	if maxBytes <= 0 {
		maxBytes = MaxDiffBytes
	}
	beforeLines, beforeTruncated := splitLines(before)
	afterLines, afterTruncated := splitLines(after)
	if equalStrings(beforeLines, afterLines) {
		return nil
	}
	// The diff is computed on the raw lines so a changed secret is still a changed line, then
	// every emitted line is redacted. Redacting before the comparison would make two different
	// secrets look identical and hide the fact that the line changed.
	redactedBefore := redactLines(append([]string(nil), beforeLines...))
	redactedAfter := redactLines(append([]string(nil), afterLines...))

	prefix := 0
	for prefix < len(beforeLines) && prefix < len(afterLines) &&
		beforeLines[prefix] == afterLines[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(beforeLines)-prefix && suffix < len(afterLines)-prefix &&
		beforeLines[len(beforeLines)-1-suffix] == afterLines[len(afterLines)-1-suffix] {
		suffix++
	}

	removed := make([]ContentLine, 0, len(beforeLines)-prefix-suffix)
	added := make([]ContentLine, 0, len(afterLines)-prefix-suffix)
	usedBytes := 0
	usedLines := 0
	truncated := beforeTruncated || afterTruncated

	appendLine := func(target *[]ContentLine, number int, text string) bool {
		if usedLines >= maxLines || usedBytes+len(text) > maxBytes {
			truncated = true
			return false
		}
		usedLines++
		usedBytes += len(text)
		*target = append(*target, ContentLine{Number: number, Text: text})
		return true
	}

	for index := prefix; index < len(beforeLines)-suffix; index++ {
		if !appendLine(&removed, index+1, redactedBefore[index]) {
			break
		}
	}
	for index := prefix; index < len(afterLines)-suffix; index++ {
		if !appendLine(&added, index+1, redactedAfter[index]) {
			break
		}
	}
	if len(removed) == 0 && len(added) == 0 {
		return nil
	}
	return &ContentDiff{Added: added, Removed: removed, Truncated: truncated}
}

// splitLines splits content into at most 4000 lines and reports truncation.
func splitLines(content []byte) ([]string, bool) {
	if len(content) == 0 {
		return nil, false
	}
	text := strings.ReplaceAll(string(content), "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")
	lines := strings.Split(text, "\n")
	const limit = 4000
	if len(lines) > limit {
		return lines[:limit], true
	}
	return lines, false
}

// equalStrings reports whether two line slices are equal.
func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// Redaction patterns. Each one keeps the field name and replaces the value, so a diff remains
// explainable without containing the secret.
var (
	privateKeyLine = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	jsonSecret     = regexp.MustCompile(`(?i)("[A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|auth)[A-Za-z0-9_.-]*"\s*:\s*)"[^"]*"`)
	assignmentLine = regexp.MustCompile(`(?i)^(\s*(?:export\s+)?[A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|credential|auth)[A-Za-z0-9_.-]*\s*[:=]\s*)\S.*$`)
	// A shadow/passwd row is a credential table even when the line has no `=` and no
	// secret-looking key: `root:$6$...` and `alice:hunter2` are whole-line secrets. The
	// character after the colon must not be `/`, so a URL scheme is left to urlUserInfo
	// instead of being collapsed to `https:<redacted>`.
	credentialTableLine = regexp.MustCompile(`^(\s*[A-Za-z0-9_.-]+):[^:/\s].*$`)
	urlUserInfo         = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]+@`)
	bearerHeader        = regexp.MustCompile(`(?i)(authorization\s*:\s*(?:bearer|basic)\s+)\S+`)
	jwtValue            = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
)

// redactLines applies line redaction and removes a complete private-key block.
//
// The distinction matters: a diff that redacts only the BEGIN marker would still upload every
// base64 line of the key body.
func redactLines(lines []string) []string {
	if len(lines) == 0 {
		return lines
	}
	inPrivateKey := false
	for index, line := range lines {
		upper := strings.ToUpper(line)
		switch {
		case strings.Contains(upper, "-----BEGIN") && strings.Contains(upper, "PRIVATE KEY-----"):
			inPrivateKey = true
			lines[index] = Redacted
		case inPrivateKey:
			lines[index] = Redacted
			if strings.Contains(upper, "-----END") {
				inPrivateKey = false
			}
		default:
			lines[index] = RedactLine(line)
		}
	}
	return lines
}

// RedactLine removes secret values from one line while keeping the rest readable.
//
// It is deliberately conservative: it redacts a whole private-key marker line and every value
// assigned to a secret-looking key, and it never tries to preserve "most" of a token.
func RedactLine(line string) string {
	redacted := line
	if privateKeyLine.MatchString(redacted) {
		return Redacted
	}
	redacted = jsonSecret.ReplaceAllString(redacted, `$1"`+Redacted+`"`)
	redacted = urlUserInfo.ReplaceAllString(redacted, `$1`+Redacted+`@`)
	redacted = bearerHeader.ReplaceAllString(redacted, `$1`+Redacted)
	redacted = jwtValue.ReplaceAllString(redacted, Redacted)
	if assignmentLine.MatchString(redacted) {
		redacted = assignmentLine.ReplaceAllString(redacted, `$1`+Redacted)
	}
	if credentialTableLine.MatchString(redacted) {
		redacted = credentialTableLine.ReplaceAllString(redacted, `$1:`+Redacted)
	}
	if len(redacted) > maxLineBytes {
		return truncateRunes(redacted, maxLineBytes)
	}
	return redacted
}

// containsControl reports whether a value contains a control character.
//
// Keys travel in a pagination cursor, so a separator or newline inside one would make a page
// boundary ambiguous. Refusing it at construction is cheaper than escaping it in every reader.
func containsControl(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}

// truncateRunes shortens a string on a rune boundary.
func truncateRunes(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

// Payload is the event payload for one detected or cleared drift.
//
// It is a closed shape: the Control Plane parses and validates it rather than treating an event
// payload as free-form text. Field values are already redacted by Compare.
type Payload struct {
	Version         string         `json:"fingerprint_version"`
	ChangeType      ChangeType     `json:"change_type"`
	Classification  Classification `json:"classification"`
	ResourceKind    Kind           `json:"resource_kind"`
	ResourceKey     string         `json:"resource_key"`
	ResourceID      string         `json:"resource_id,omitempty"`
	DisplayName     string         `json:"display_name,omitempty"`
	DiffDigest      string         `json:"diff_digest"`
	Fields          []FieldChange  `json:"fields"`
	Content         *ContentDiff   `json:"content,omitempty"`
	OccurrenceCount int            `json:"occurrence_count"`
	WindowSeconds   int            `json:"window_seconds"`
	Truncated       bool           `json:"truncated,omitempty"`
}

// Payload renders the change as an event payload.
func (c Change) Payload(occurrence int, window time.Duration) Payload {
	if occurrence < 1 {
		occurrence = 1
	}
	seconds := int(window / time.Second)
	if seconds < 0 {
		seconds = 0
	}
	return Payload{
		Version:         Version,
		ChangeType:      c.Type,
		Classification:  c.Classification,
		ResourceKind:    c.Kind,
		ResourceKey:     c.Key,
		ResourceID:      c.ResourceID,
		DisplayName:     c.DisplayName,
		DiffDigest:      c.DiffDigest,
		Fields:          append([]FieldChange(nil), c.Fields...),
		Content:         c.Content,
		OccurrenceCount: occurrence,
		WindowSeconds:   seconds,
		Truncated:       c.Truncated,
	}
}

// ParsePayload validates and converts an event payload.
//
// It is the Control Plane's single shape check for drift events. Unknown versions are refused
// instead of guessed, because a newer Agent's fields may mean something different.
func ParsePayload(raw map[string]any) (Payload, error) {
	if len(raw) == 0 {
		return Payload{}, errors.New("drift payload is empty")
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return Payload{}, fmt.Errorf("encode drift payload: %w", err)
	}
	var payload Payload
	if err := json.Unmarshal(encoded, &payload); err != nil {
		return Payload{}, fmt.Errorf("decode drift payload: %w", err)
	}
	if payload.Version != Version {
		return Payload{}, fmt.Errorf("unsupported fingerprint version %q", payload.Version)
	}
	if !payload.ChangeType.Valid() {
		return Payload{}, fmt.Errorf("undeclared change type %q", payload.ChangeType)
	}
	if !payload.Classification.Valid() {
		return Payload{}, fmt.Errorf("undeclared change classification %q", payload.Classification)
	}
	if !payload.ResourceKind.Valid() {
		return Payload{}, fmt.Errorf("undeclared resource kind %q", payload.ResourceKind)
	}
	if payload.ResourceKey == "" || len(payload.ResourceKey) > 512 ||
		containsControl(payload.ResourceKey) {
		return Payload{}, errors.New("a resource key of 1-512 printable characters is required")
	}
	if len(payload.ResourceID) > 128 || utf8.RuneCountInString(payload.DisplayName) > 256 {
		return Payload{}, errors.New("a drift identity field exceeds its length")
	}
	if payload.DiffDigest == "" || len(payload.DiffDigest) > 128 {
		return Payload{}, errors.New("a diff digest of 1-128 characters is required")
	}
	if len(payload.Fields) > MaxFields {
		return Payload{}, fmt.Errorf("drift has %d fields, limit is %d", len(payload.Fields), MaxFields)
	}
	for index, field := range payload.Fields {
		if field.Field == "" || len(field.Field) > 128 {
			return Payload{}, fmt.Errorf("field %d has an invalid name", index)
		}
		if !field.Change.Valid() || field.Change == ChangeRecovered {
			return Payload{}, fmt.Errorf("field %d has an invalid change type", index)
		}
		if len(field.Before) > MaxFieldValueBytes || len(field.After) > MaxFieldValueBytes {
			return Payload{}, fmt.Errorf("field %d exceeds the value limit", index)
		}
		if field.Sensitive &&
			((field.Before != "" && field.Before != Redacted) ||
				(field.After != "" && field.After != Redacted)) {
			return Payload{}, fmt.Errorf("field %d carries a sensitive value", index)
		}
	}
	if payload.Content != nil {
		if len(payload.Content.Added)+len(payload.Content.Removed) > 4*MaxDiffLines {
			return Payload{}, errors.New("content diff exceeds the line limit")
		}
		for _, line := range append(append([]ContentLine(nil), payload.Content.Added...),
			payload.Content.Removed...) {
			if line.Number < 0 || len(line.Text) > MaxFieldValueBytes {
				return Payload{}, errors.New("content diff line is invalid")
			}
		}
	}
	if payload.OccurrenceCount < 1 || payload.WindowSeconds < 0 {
		return Payload{}, errors.New("drift counters are invalid")
	}
	return payload, nil
}
