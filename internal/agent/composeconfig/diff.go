package composeconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/sagehou/FleetOps/internal/drift"
)

// MaxDiffChanges bounds one structured diff.
const MaxDiffChanges = 512

// ServiceChange is one added, removed or modified service.
type ServiceChange struct {
	Service    string              `json:"service"`
	Change     drift.ChangeType    `json:"change"`
	DiffDigest string              `json:"diff_digest"`
	Fields     []drift.FieldChange `json:"fields,omitempty"`
}

// FileChange is one added, removed or modified source file.
//
// The body never appears. A sensitive file changes only by hash, which is exactly the evidence an
// operator needs and the only value the boundary allows.
type FileChange struct {
	Path         string           `json:"path"`
	Change       drift.ChangeType `json:"change"`
	BeforeSHA256 string           `json:"before_sha256,omitempty"`
	AfterSHA256  string           `json:"after_sha256,omitempty"`
	Sensitive    bool             `json:"sensitive,omitempty"`
}

// Diff is the reproducible, redacted change between two snapshots.
type Diff struct {
	Version    string          `json:"version"`
	Project    string          `json:"project"`
	FromDigest string          `json:"from_digest"`
	ToDigest   string          `json:"to_digest"`
	Digest     string          `json:"digest"`
	Services   []ServiceChange `json:"services,omitempty"`
	Files      []FileChange    `json:"files,omitempty"`
	Truncated  bool            `json:"truncated,omitempty"`
}

// diffDigestInput is the canonical shape hashed into Diff.Digest.
type diffDigestInput struct {
	Version    string          `json:"version"`
	Project    string          `json:"project"`
	FromDigest string          `json:"from_digest"`
	ToDigest   string          `json:"to_digest"`
	Services   []ServiceChange `json:"services"`
	Files      []FileChange    `json:"files"`
}

// CompareSnapshots builds the structured diff between two snapshots.
//
// The output is reproducible: it carries no capture instant, the service list is sorted and each
// service's field changes are ordered by drift.Compare. The encryption-free redaction is the #22
// rule: a sensitive field is a placeholder, and a file change carries hashes only.
func CompareSnapshots(from, to *Snapshot) (Diff, bool, error) {
	if from == nil || to == nil {
		return Diff{}, false, fmt.Errorf("%w: two snapshots are required", ErrInvalid)
	}
	if err := Verify(*from); err != nil {
		return Diff{}, false, err
	}
	if err := Verify(*to); err != nil {
		return Diff{}, false, err
	}
	if from.Project != to.Project || from.NodeID != to.NodeID || from.Version != to.Version {
		return Diff{}, false, fmt.Errorf("%w: the snapshots describe different projects", ErrInvalid)
	}
	diff := Diff{
		Version:    SnapshotVersion,
		Project:    from.Project,
		FromDigest: from.Digest,
		ToDigest:   to.Digest,
	}
	fromServices := make(map[string]Service, len(from.Services))
	for _, service := range from.Services {
		fromServices[service.Name] = service
	}
	toServices := make(map[string]Service, len(to.Services))
	for _, service := range to.Services {
		toServices[service.Name] = service
	}
	names := make([]string, 0, len(fromServices)+len(toServices))
	for name := range fromServices {
		names = append(names, name)
	}
	for name := range toServices {
		if _, seen := fromServices[name]; !seen {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		before, hasBefore := fromServices[name]
		after, hasAfter := toServices[name]
		var previous, current *drift.Fingerprint
		if hasBefore {
			beforeFingerprint := before.Fingerprint
			previous = &beforeFingerprint
		}
		if hasAfter {
			afterFingerprint := after.Fingerprint
			current = &afterFingerprint
		}
		change, changed := drift.Compare(previous, current)
		if !changed {
			continue
		}
		diff.Services = append(diff.Services, ServiceChange{
			Service:    name,
			Change:     change.Type,
			DiffDigest: change.DiffDigest,
			Fields:     append([]drift.FieldChange(nil), change.Fields...),
		})
	}
	diff.Files = compareFiles(from.Files, to.Files)
	if len(diff.Services)+len(diff.Files) > MaxDiffChanges {
		diff.Truncated = true
		remaining := MaxDiffChanges
		if len(diff.Services) > 0 {
			take := len(diff.Services)
			if take > remaining {
				take = remaining
			}
			diff.Services = diff.Services[:take]
			remaining -= take
		}
		if remaining <= 0 {
			diff.Files = nil
		} else if len(diff.Files) > remaining {
			diff.Files = diff.Files[:remaining]
		}
	}
	digest, err := computeDiffDigest(diff)
	if err != nil {
		return Diff{}, false, err
	}
	diff.Digest = digest
	return diff, len(diff.Services) > 0 || len(diff.Files) > 0, nil
}

// compareFiles matches source files by relative path.
func compareFiles(before, after []SourceFile) []FileChange {
	beforeByPath := make(map[string]SourceFile, len(before))
	for _, file := range before {
		beforeByPath[file.Path] = file
	}
	afterByPath := make(map[string]SourceFile, len(after))
	for _, file := range after {
		afterByPath[file.Path] = file
	}
	paths := make([]string, 0, len(beforeByPath)+len(afterByPath))
	for path := range beforeByPath {
		paths = append(paths, path)
	}
	for path := range afterByPath {
		if _, seen := beforeByPath[path]; !seen {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	changes := make([]FileChange, 0, len(paths))
	for _, path := range paths {
		old, hasOld := beforeByPath[path]
		newer, hasNew := afterByPath[path]
		switch {
		case !hasOld && hasNew:
			changes = append(changes, FileChange{
				Path: path, Change: drift.ChangeAdded, AfterSHA256: newer.SHA256, Sensitive: newer.Sensitive,
			})
		case hasOld && !hasNew:
			changes = append(changes, FileChange{
				Path: path, Change: drift.ChangeRemoved, BeforeSHA256: old.SHA256, Sensitive: old.Sensitive,
			})
		case old.SHA256 != newer.SHA256 || old.Sensitive != newer.Sensitive:
			changes = append(changes, FileChange{
				Path: path, Change: drift.ChangeModified,
				BeforeSHA256: old.SHA256, AfterSHA256: newer.SHA256,
				Sensitive: old.Sensitive || newer.Sensitive,
			})
		}
	}
	return changes
}

// computeDiffDigest hashes the canonical representation of a diff.
func computeDiffDigest(diff Diff) (string, error) {
	encoded, err := json.Marshal(diffDigestInput{
		Version:    diff.Version,
		Project:    diff.Project,
		FromDigest: diff.FromDigest,
		ToDigest:   diff.ToDigest,
		Services:   diff.Services,
		Files:      diff.Files,
	})
	if err != nil {
		return "", fmt.Errorf("composeconfig: encode diff digest input: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// SafeJSON encodes a diff for transport.
func (d Diff) SafeJSON() ([]byte, error) {
	return json.Marshal(d)
}
