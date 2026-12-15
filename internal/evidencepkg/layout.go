package evidencepkg

import (
	"strconv"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// The fixed internal layout and the entry naming rule.
//
// Every package carries README.txt and manifest.json at the root and groups evidence into the
// six standard directories the export baseline names. Logs, command output and resource snapshots
// are grouped one level deeper by Node identity, so a reader can find everything about one node
// without reading the manifest first.
//
// Entry names never carry the source path. The baseline requires stable-ID/UTC/type filenames, and
// a caller-supplied path is exactly the kind of user-controlled text that must not decide where a
// file lands: a path can collide with a reserved name, hide a traversal attempt or encode host
// details. Every entry is therefore renamed to
//
//	<directory>/[<node>/]<stable-id>-<UTC timestamp>-<type><extension>
//
// and the original name travels in the manifest instead, reduced according to the redaction
// profile.
const (
	// ReadmeName is the root-level human-readable summary.
	ReadmeName = "README.txt"
	// ManifestName is the root-level machine-readable manifest.
	ManifestName = "manifest.json"
	// entryTimestampLayout is the UTC rendering inside an entry name.
	entryTimestampLayout = "20060102T150405Z"
	// maxStableIDLength bounds the identifier part of an entry name.
	maxStableIDLength = 48
)

// standardDirectories are the only directories a packaged entry may live in.
var standardDirectories = []string{"metadata", "timeline", "commands", "logs", "resources", "audit"}

// nodeGroupedDirectories are the directories grouped by Node identity.
var nodeGroupedDirectories = map[string]struct{}{
	"logs":      {},
	"commands":  {},
	"resources": {},
}

// entryType is the stable type token and extension for one detected media type.
type entryType struct {
	token     string
	extension string
}

// entryTypes maps a detected media type to the filename type it gets.
//
// The mapping is closed on purpose: an entry name is generated from a known type, never from the
// caller's extension, so a renamed executable cannot choose the extension it is stored under.
var entryTypes = map[string]entryType{
	"text/plain":               {token: "text", extension: ".txt"},
	"text/csv":                 {token: "csv", extension: ".csv"},
	"application/json":         {token: "json", extension: ".json"},
	"application/pdf":          {token: "pdf", extension: ".pdf"},
	"image/png":                {token: "png", extension: ".png"},
	"image/jpeg":               {token: "jpg", extension: ".jpg"},
	"application/gzip":         {token: "gz", extension: ".gz"},
	"application/zip":          {token: "zip", extension: ".zip"},
	"application/x-tar":        {token: "tar", extension: ".tar"},
	"application/octet-stream": {token: "bin", extension: ".bin"},
}

// defaultEntryType is the type an unrecognised detected type gets.
var defaultEntryType = entryType{token: "bin", extension: ".bin"}

// StandardDirectories returns the fixed package layout in documentation order.
func StandardDirectories() []string {
	return append([]string(nil), standardDirectories...)
}

// isStandardDirectory reports whether a name is one of the fixed directories.
func isStandardDirectory(name string) bool {
	for _, directory := range standardDirectories {
		if directory == name {
			return true
		}
	}
	return false
}

// entryTypeFor returns the filename type for a detected media type.
func entryTypeFor(detectedType string) entryType {
	if entry, known := entryTypes[detectedType]; known {
		return entry
	}
	return defaultEntryType
}

// entryName builds one packaged entry name from stable facts only.
//
// `stableID` is the identifier the #45 record already gives the item (a resource id, an attachment
// id or a node id). When the record carries none, the source file name is used as a last resort —
// reduced to a bounded lowercase identifier, so it is a single safe segment rather than a path.
// The node segment comes from the record's Node identity or from a source path that is already
// grouped by node; a grouped directory without either is refused rather than guessed.
func entryName(sourcePath string, nodeID *domain.NodeID, stableID string,
	modified time.Time, detectedType string) (string, error) {
	if err := domain.ValidateAttachmentPath(sourcePath); err != nil {
		return "", refuse(ReasonLayout, "entry %q: %v", sourcePath, err)
	}
	segments := strings.Split(sourcePath, "/")
	directory := segments[0]
	if !isStandardDirectory(directory) {
		return "", refuse(ReasonLayout,
			"entry %q is not inside one of the standard evidence directories", sourcePath)
	}
	if _, grouped := nodeGroupedDirectories[directory]; grouped {
		node := ""
		switch {
		case nodeID != nil && strings.TrimSpace(*nodeID) != "":
			node = *nodeID
		case len(segments) >= 3:
			node = segments[1]
		default:
			return "", refuse(ReasonLayout,
				"entry %q must be grouped under a node identity, for example %s/<node>/<file>",
				sourcePath, directory)
		}
		if err := domain.ValidateAttachmentPath(node); err != nil {
			return "", refuse(ReasonLayout, "node identity %q: %v", node, err)
		}
		name := directory + "/" + node + "/" + entryBase(stableID, segments[len(segments)-1],
			modified, detectedType)
		return name, nil
	}
	return directory + "/" + entryBase(stableID, segments[len(segments)-1], modified, detectedType), nil
}

// entryBase builds the stable file name below a directory.
func entryBase(stableID, sourceName string, modified time.Time, detectedType string) string {
	identifier := sanitizeID(stableID)
	if identifier == "" {
		identifier = sanitizeID(stripExtension(sourceName))
	}
	if identifier == "" {
		identifier = "entry"
	}
	kind := entryTypeFor(detectedType)
	return identifier + "-" + modified.UTC().Format(entryTimestampLayout) + "-" +
		kind.token + kind.extension
}

// sanitizeID reduces an identifier to a bounded lowercase name segment.
//
// Everything outside `[a-z0-9-]` becomes a dash, runs collapse and the result is trimmed, so the
// value can never contain a separator, a dot segment or a character that needs escaping. An empty
// result means "no usable identifier", which the caller replaces.
func sanitizeID(value string) string {
	var builder strings.Builder
	dash := false
	for _, character := range strings.ToLower(strings.TrimSpace(value)) {
		switch {
		case character >= 'a' && character <= 'z', character >= '0' && character <= '9':
			if dash && builder.Len() > 0 {
				builder.WriteByte('-')
			}
			dash = false
			builder.WriteRune(character)
		default:
			dash = true
		}
		if builder.Len() >= maxStableIDLength {
			break
		}
	}
	return strings.Trim(builder.String(), "-")
}

// stripExtension returns a file name without its extension.
func stripExtension(name string) string {
	if dot := strings.LastIndex(name, "."); dot > 0 {
		return name[:dot]
	}
	return name
}

// uniqueEntryName returns a name no earlier entry has used.
//
// Two documents can share a stable identifier and a collection instant, for example two text files
// from one resource. The suffix is assigned after a deterministic source-path ordering, so the same
// input always produces the same archive.
func uniqueEntryName(candidate string, used map[string]struct{}) string {
	if _, taken := used[candidate]; !taken {
		used[candidate] = struct{}{}
		return candidate
	}
	base, extension := splitExtension(candidate)
	for suffix := 2; ; suffix++ {
		name := base + "-" + strconv.Itoa(suffix) + extension
		if _, taken := used[name]; !taken {
			used[name] = struct{}{}
			return name
		}
	}
}

// splitExtension separates a name from its extension.
func splitExtension(name string) (string, string) {
	dot := strings.LastIndex(name, ".")
	slash := strings.LastIndex(name, "/")
	if dot <= slash || dot < 0 {
		return name, ""
	}
	return name[:dot], name[dot:]
}
