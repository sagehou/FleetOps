package mcpclient

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrUnparseableConfig reports a configuration file this package will not rewrite. Refusing is
// deliberate: a client file with a syntax error, or one written in a syntax this build does not
// implement, must be repaired by its owner before FleetOps touches it.
var ErrUnparseableConfig = errors.New("mcpclient: the existing configuration cannot be parsed")

// ErrUnexpectedContainer reports a file whose MCP-server container has the wrong shape.
var ErrUnexpectedContainer = errors.New("mcpclient: the MCP server container has an unexpected shape")

// Document is one configuration file after a merge or removal.
type Document struct {
	// Path is the file the document belongs to.
	Path string
	// Format is the profile syntax.
	Format Format
	// Content is the complete new file. It is written by the manager, not by this type.
	Content []byte
	// Replaced reports that the file already carried a FleetOps entry.
	Replaced bool
	// Removed reports that RemoveEntry deleted the entry.
	Removed bool
}

// managedHeader prefixes every FleetOps table so a reader can tell who wrote it.
const managedHeader = "# Managed by FleetOps. Only this table is rewritten; other MCP servers are preserved."

// MergeEntry merges one generated entry into existing configuration.
//
// Only the FleetOps entry is replaced. Every other MCP server, comment and top-level key is
// preserved byte-for-byte for the TOML syntax and value-for-value for the JSON syntax, which is the
// property that makes the operation safe on a file the operator already uses.
func MergeEntry(profile Profile, alias string, existing []byte, artifact Artifact) (Document, error) {
	if artifact.Profile != profile.ID {
		return Document{}, errors.New("mcpclient: the artifact was generated for another profile")
	}
	if artifact.Alias != alias {
		return Document{}, errors.New("mcpclient: the artifact was generated for another alias")
	}
	if strings.Contains(artifact.Snippet, "\x00") {
		return Document{}, errors.New("mcpclient: the generated entry contains a NUL byte")
	}
	switch profile.Format {
	case FormatJSON:
		return mergeJSON(profile, alias, existing, artifact)
	case FormatTOML:
		return mergeTOML(profile, alias, existing, artifact)
	default:
		return Document{}, fmt.Errorf("mcpclient: the profile format %q is not supported", string(profile.Format))
	}
}

// RemoveEntry deletes the FleetOps entry from an existing document and leaves everything else in
// place. Removing an entry that is not present is not an error: the caller asked for a state, not
// for a specific edit.
func RemoveEntry(profile Profile, alias string, existing []byte) (Document, error) {
	switch profile.Format {
	case FormatJSON:
		return removeJSON(profile, alias, existing)
	case FormatTOML:
		return removeTOML(profile, alias, existing)
	default:
		return Document{}, fmt.Errorf("mcpclient: the profile format %q is not supported", string(profile.Format))
	}
}

// ExtractEntry returns a canonical digest of the FleetOps entry currently in content.
//
// The manager compares it with the digest recorded at install time to detect a user edit. A
// missing entry returns an empty digest and false.
func ExtractEntry(profile Profile, alias string, content []byte) (string, bool) {
	switch profile.Format {
	case FormatJSON:
		var document map[string]any
		if err := json.Unmarshal(content, &document); err != nil {
			return "", false
		}
		container, ok := document[profile.EntryContainer].(map[string]any)
		if !ok {
			return "", false
		}
		entry, ok := container[alias]
		if !ok {
			return "", false
		}
		encoded, err := json.Marshal(entry)
		if err != nil {
			return "", false
		}
		return digestBytes(encoded), true
	case FormatTOML:
		section, found := tomlSection(content, profile.EntryContainer+"."+alias)
		if !found {
			return "", false
		}
		return digestBytes([]byte(section)), true
	default:
		return "", false
	}
}

// mergeJSON merges into a JSON object document.
func mergeJSON(profile Profile, alias string, existing []byte, artifact Artifact) (Document, error) {
	document := make(map[string]any)
	trimmed := strings.TrimSpace(string(existing))
	if trimmed != "" {
		if err := json.Unmarshal(existing, &document); err != nil || document == nil {
			return Document{}, fmt.Errorf("%w: the JSON document is not an object", ErrUnparseableConfig)
		}
	}
	container := make(map[string]any)
	switch raw := document[profile.EntryContainer].(type) {
	case nil:
	case map[string]any:
		container = raw
	default:
		return Document{}, fmt.Errorf("%w: %q is not an object", ErrUnexpectedContainer, profile.EntryContainer)
	}
	_, replaced := container[alias]
	container[alias] = artifact.Entry
	document[profile.EntryContainer] = container
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return Document{}, errors.New("mcpclient: the merged document could not be encoded")
	}
	return Document{
		Path:     artifact.Path,
		Format:   profile.Format,
		Content:  append(encoded, '\n'),
		Replaced: replaced,
	}, nil
}

// removeJSON deletes one key from the container.
func removeJSON(profile Profile, alias string, existing []byte) (Document, error) {
	document := make(map[string]any)
	if strings.TrimSpace(string(existing)) != "" {
		if err := json.Unmarshal(existing, &document); err != nil || document == nil {
			return Document{}, fmt.Errorf("%w: the JSON document is not an object", ErrUnparseableConfig)
		}
	}
	container, ok := document[profile.EntryContainer].(map[string]any)
	if !ok {
		return Document{Format: profile.Format, Content: existing}, nil
	}
	if _, present := container[alias]; !present {
		return Document{Format: profile.Format, Content: existing}, nil
	}
	delete(container, alias)
	document[profile.EntryContainer] = container
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return Document{}, errors.New("mcpclient: the document could not be encoded")
	}
	return Document{Format: profile.Format, Content: append(encoded, '\n'), Removed: true}, nil
}

// mergeTOML replaces the owned table, including its sub-tables, and appends the generated one.
func mergeTOML(profile Profile, alias string, existing []byte, artifact Artifact) (Document, error) {
	table := profile.EntryContainer + "." + alias
	kept, replaced := stripTOMLTable(existing, table)
	var builder strings.Builder
	builder.WriteString(strings.TrimLeft(string(kept), "\n"))
	if builder.Len() > 0 {
		if !strings.HasSuffix(builder.String(), "\n") {
			builder.WriteString("\n")
		}
		builder.WriteString("\n")
	}
	builder.WriteString(artifact.Snippet)
	return Document{
		Path:     artifact.Path,
		Format:   profile.Format,
		Content:  []byte(builder.String()),
		Replaced: replaced,
	}, nil
}

// removeTOML deletes the owned table and its sub-tables.
func removeTOML(profile Profile, alias string, existing []byte) (Document, error) {
	table := profile.EntryContainer + "." + alias
	kept, removed := stripTOMLTable(existing, table)
	if !removed {
		return Document{Format: profile.Format, Content: existing}, nil
	}
	return Document{Format: profile.Format, Content: kept, Removed: true}, nil
}

// stripTOMLTable removes every section named table or table.<suffix>, plus the managed header that
// precedes the first removed section. Everything else is copied unchanged.
func stripTOMLTable(content []byte, table string) ([]byte, bool) {
	lines := strings.Split(string(content), "\n")
	kept := make([]string, 0, len(lines))
	removed := false
	skipping := false
	for _, line := range lines {
		name, isSection := tomlSectionName(line)
		if isSection {
			skipping = name == table || strings.HasPrefix(name, table+".")
			if skipping {
				removed = true
				// Drop the managed header that belongs to this table.
				if length := len(kept); length > 0 && strings.TrimSpace(kept[length-1]) == managedHeader {
					kept = kept[:length-1]
				}
				continue
			}
		}
		if skipping {
			continue
		}
		kept = append(kept, line)
	}
	// Normalize the trailing newlines the removed block left behind.
	result := strings.Join(kept, "\n")
	result = strings.TrimRight(result, "\n")
	if result != "" {
		result += "\n"
	}
	return []byte(result), removed
}

// tomlSectionName returns the table name of one section header line.
func tomlSectionName(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "[[") {
		return "", false
	}
	end := strings.Index(trimmed, "]")
	if end < 0 {
		return "", false
	}
	return strings.TrimSpace(trimmed[1:end]), true
}

// tomlSection returns the section named table together with every sub-table, as text.
func tomlSection(content []byte, table string) (string, bool) {
	lines := strings.Split(string(content), "\n")
	var collected strings.Builder
	found := false
	collecting := false
	for _, line := range lines {
		name, isSection := tomlSectionName(line)
		if isSection {
			collecting = name == table || strings.HasPrefix(name, table+".")
			if collecting {
				found = true
			}
		}
		if collecting {
			collected.WriteString(line)
			collected.WriteString("\n")
		}
	}
	return strings.TrimRight(collected.String(), "\n"), found
}

// digestBytes returns a short sha256 digest of one canonical entry.
func digestBytes(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:16])
}
