package evidencepkg

import (
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
)

// The fixed internal layout of an evidence package.
//
// Every package carries README.txt and manifest.json at the root and groups evidence into the
// six standard directories the export baseline names. Logs, command output and resource
// snapshots are grouped one level deeper by Node identity, so a reader can find everything about
// one node without reading the manifest first.
const (
	// ReadmeName is the root-level human-readable summary.
	ReadmeName = "README.txt"
	// ManifestName is the root-level machine-readable manifest.
	ManifestName = "manifest.json"
)

// standardDirectories are the only directories a packaged entry may live in.
var standardDirectories = []string{"metadata", "timeline", "commands", "logs", "resources", "audit"}

// nodeGroupedDirectories are the directories grouped by Node identity.
var nodeGroupedDirectories = map[string]struct{}{
	"logs":      {},
	"commands":  {},
	"resources": {},
}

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

// entryPath turns a validated source path into its packaged path.
//
// The source path is preserved rather than renamed: the #45 redaction run recorded the derived
// copy under this name, and a silent rename would break the correspondence between the run
// record and the package. What this function enforces is the layout: the entry must be inside a
// standard directory, and a log, command or resource entry must be grouped under the node it
// belongs to. When the caller supplies a Node identity and the path is a flat `<dir>/<file>`, the
// node segment is inserted; a path that names a different node is refused rather than rewritten,
// because guessing which of the two identities is right would be a silent correction.
func entryPath(name string, nodeID *domain.NodeID) (string, error) {
	if name == ReadmeName || name == ManifestName {
		return "", refuse(ReasonLayout, "%q is reserved for the packager", name)
	}
	if err := domain.ValidateAttachmentPath(name); err != nil {
		return "", refuse(ReasonLayout, "entry %q: %v", name, err)
	}
	segments := strings.Split(name, "/")
	directory := segments[0]
	if !isStandardDirectory(directory) {
		return "", refuse(ReasonLayout,
			"entry %q is not inside one of the standard evidence directories", name)
	}
	if _, grouped := nodeGroupedDirectories[directory]; !grouped {
		if len(segments) < 2 {
			return "", refuse(ReasonLayout, "entry %q names a directory, not a file", name)
		}
		return name, nil
	}
	if nodeID == nil || strings.TrimSpace(*nodeID) == "" {
		if len(segments) < 3 {
			return "", refuse(ReasonLayout,
				"entry %q must be grouped under a node identity, for example %s/<node>/<file>",
				name, directory)
		}
		return name, nil
	}
	node := *nodeID
	if err := domain.ValidateAttachmentPath(node); err != nil {
		return "", refuse(ReasonLayout, "node identity %q: %v", node, err)
	}
	switch {
	case len(segments) == 2:
		return directory + "/" + node + "/" + segments[1], nil
	case segments[1] == node:
		return name, nil
	default:
		return "", refuse(ReasonLayout,
			"entry %q names node %q but the document belongs to node %q",
			name, segments[1], node)
	}
}
