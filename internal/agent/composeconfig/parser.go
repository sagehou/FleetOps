package composeconfig

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// parsedCompose is the controlled projection of one Compose file.
//
// It contains names and structure only. Environment values, secret file paths and mount sources
// are deliberately absent: a caller cannot accidentally retain what was never put here.
type parsedCompose struct {
	Services map[string]*Service
	EnvFiles []string
	Secrets  []string
	Networks []string
	Volumes  []string
	// InlineEnvValues reports that at least one environment entry carried an inline value.
	// Such a file is metadata-only: retaining it would retain a value the boundary forbids.
	InlineEnvValues bool
	// PrivateKey reports a complete private-key marker in the file.
	PrivateKey bool
	// Incomplete reports a declared item the controlled parser could not read. The collector
	// marks the snapshot incomplete, so an unreadable field is never mistaken for an empty one.
	Incomplete bool
}

// composeLine is one non-empty, comment-stripped line with its indentation.
type composeLine struct {
	indent int
	text   string
}

// composeFrame is one key on the indentation stack.
type composeFrame struct {
	indent      int
	key         string
	path        string
	uncollected bool
}

// ParseCompose reads the controlled subset of a Compose file.
//
// The parser is intentionally not a general YAML implementation. It reads the keys FleetOps
// controls (services, image, ports, environment names, limits, mount metadata, working directory,
// env-file/secret/network/volume names) and records every other declared key as "uncollected"
// rather than reading its value. That is the boundary: an unknown field is reported as unknown,
// never guessed at and never treated as empty.
func ParseCompose(content []byte) (parsedCompose, error) {
	if len(content) == 0 {
		return parsedCompose{}, fmt.Errorf("%w: the Compose file is empty", ErrInvalid)
	}
	if int64(len(content)) > MaxFileBytes {
		return parsedCompose{}, fmt.Errorf("%w: the Compose file exceeds %d bytes", ErrInvalid, MaxFileBytes)
	}
	if !utf8.Valid(content) {
		return parsedCompose{}, fmt.Errorf("%w: the Compose file is not valid UTF-8", ErrInvalid)
	}
	for _, character := range content {
		if character == 0 {
			return parsedCompose{}, fmt.Errorf("%w: the Compose file contains a NUL byte", ErrInvalid)
		}
	}
	lines, err := scanComposeLines(content)
	if err != nil {
		return parsedCompose{}, err
	}
	project := parsedCompose{
		Services:   make(map[string]*Service),
		PrivateKey: hasPrivateKeyMarker(content),
	}
	servicesIndex, servicesIndent := findKeyAtIndent(lines, 0, "services")
	if servicesIndex < 0 {
		return parsedCompose{}, fmt.Errorf("%w: the Compose file has no services section", ErrInvalid)
	}
	servicesEnd := blockEnd(lines, servicesIndex, servicesIndent)
	serviceIndent := -1
	for index := servicesIndex + 1; index < servicesEnd; index++ {
		line := lines[index]
		if line.indent <= servicesIndent || isListItem(line.text) {
			continue
		}
		serviceIndent = line.indent
		break
	}
	if serviceIndent < 0 {
		return project, nil
	}

	current := ""
	var block []composeLine
	flush := func() {
		if current == "" {
			return
		}
		service, warnings := parseService(current, block)
		project.Services[current] = service
		if len(warnings) > 0 {
			project.Incomplete = true
		}
	}
	for index := servicesIndex + 1; index < servicesEnd; index++ {
		line := lines[index]
		if line.indent == serviceIndent && !isListItem(line.text) {
			key, value, ok := splitKeyValue(line.text)
			if !ok || strings.TrimSpace(value) != "" {
				project.Incomplete = true
				continue
			}
			name := strings.TrimSpace(key)
			if err := ValidateServiceName(name); err != nil {
				project.Incomplete = true
				continue
			}
			flush()
			current = name
			block = nil
			continue
		}
		if current == "" {
			project.Incomplete = true
			continue
		}
		block = append(block, line)
	}
	flush()

	for _, service := range project.Services {
		project.EnvFiles = append(project.EnvFiles, service.envFiles...)
		project.Secrets = append(project.Secrets, service.secrets...)
		project.Networks = append(project.Networks, service.networks...)
		if service.inlineEnvValues {
			project.InlineEnvValues = true
		}
	}
	project.Secrets = append(project.Secrets, parseTopLevelNames(lines, "secrets")...)
	project.Networks = append(project.Networks, parseTopLevelNames(lines, "networks")...)
	project.Volumes = append(project.Volumes, parseTopLevelNames(lines, "volumes")...)
	project.EnvFiles = sortedUnique(project.EnvFiles)
	project.Secrets = sortedUnique(project.Secrets)
	project.Networks = sortedUnique(project.Networks)
	project.Volumes = sortedUnique(project.Volumes)
	return project, nil
}

// parseService builds one service from its block lines.
func parseService(name string, lines []composeLine) (*Service, []string) {
	service := &Service{Name: name}
	declared := make(map[string]struct{})
	uncollected := make(map[string]struct{})
	var stack []composeFrame
	var warnings []string
	parsedInline := false

	markDeclared := func(path string, collected bool) {
		if path == "" {
			return
		}
		declared[path] = struct{}{}
		if !collected {
			uncollected[path] = struct{}{}
		}
	}
	addEnv := func(spec string) {
		key, value, hasValue := splitEnvSpec(spec)
		if !validateEnvName(key) {
			warnings = append(warnings, "environment name")
			return
		}
		if !containsString(service.EnvNames, key) {
			service.EnvNames = append(service.EnvNames, key)
		}
		if hasValue && strings.TrimSpace(value) != "" {
			// The value is observed only to decide whether the file can be retained. It is
			// never stored.
			parsedInline = true
		}
	}

	for _, line := range lines {
		if isListItem(line.text) {
			item := strings.TrimSpace(strings.TrimPrefix(line.text, "-"))
			top := topKey(stack)
			switch top {
			case "ports":
				if validatePort(item) {
					service.Ports = append(service.Ports, unquote(item))
				} else {
					warnings = append(warnings, "port")
				}
			case "environment":
				addEnv(item)
			case "volumes":
				mount, ok := parseMount(item)
				if !ok {
					warnings = append(warnings, "mount")
					continue
				}
				service.Mounts = append(service.Mounts, mount)
			case "env_file":
				if ref, ok := validateReference(item); ok {
					// The reference is retained as a name; the file is never opened.
					service.envFiles = append(service.envFiles, ref)
				} else {
					warnings = append(warnings, "env_file")
				}
			case "secrets":
				if name, ok := validateKeyName(item); ok {
					service.secrets = append(service.secrets, name)
				} else {
					warnings = append(warnings, "secret")
				}
			case "networks":
				if name, ok := validateKeyName(item); ok {
					service.networks = append(service.networks, name)
				} else {
					warnings = append(warnings, "network")
				}
			default:
				if len(stack) > 0 {
					markDeclared(stackPath(stack), false)
				}
			}
			continue
		}
		key, value, ok := splitKeyValue(line.text)
		if !ok {
			warnings = append(warnings, "line")
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			warnings = append(warnings, "empty key")
			continue
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= line.indent {
			stack = stack[:len(stack)-1]
		}
		parent := stackPath(stack)
		for _, frame := range stack {
			if frame.uncollected {
				markDeclared(parent+"."+key, false)
				key = ""
				break
			}
		}
		if key == "" {
			continue
		}
		switch {
		case parent == "":
			switch key {
			case "image":
				service.Image = unquote(value)
				markDeclared(key, true)
			case "working_dir":
				service.WorkingDir = unquote(value)
				markDeclared(key, true)
			case "ports":
				markDeclared(key, true)
				if handled := handleInlineList(value, func(item string) {
					if validatePort(item) {
						service.Ports = append(service.Ports, unquote(item))
					} else {
						warnings = append(warnings, "port")
					}
				}); !handled {
					stack = append(stack, composeFrame{indent: line.indent, key: key, path: key})
				}
			case "environment":
				markDeclared(key, true)
				if handled := handleInlineMapOrList(value, addEnv); !handled {
					stack = append(stack, composeFrame{indent: line.indent, key: key, path: key})
				}
			case "volumes":
				markDeclared(key, true)
				if handled := handleInlineList(value, func(item string) {
					if mount, ok := parseMount(item); ok {
						service.Mounts = append(service.Mounts, mount)
					} else {
						warnings = append(warnings, "mount")
					}
				}); !handled {
					stack = append(stack, composeFrame{indent: line.indent, key: key, path: key})
				}
			case "env_file":
				markDeclared(key, true)
				if handled := handleInlineList(value, func(item string) {
					if ref, ok := validateReference(item); ok {
						service.envFiles = append(service.envFiles, ref)
					} else {
						warnings = append(warnings, "env_file")
					}
				}); !handled {
					stack = append(stack, composeFrame{indent: line.indent, key: key, path: key})
				}
			case "secrets":
				markDeclared(key, true)
				if handled := handleInlineList(value, func(item string) {
					if name, ok := validateKeyName(item); ok {
						service.secrets = append(service.secrets, name)
					} else {
						warnings = append(warnings, "secret")
					}
				}); !handled {
					stack = append(stack, composeFrame{indent: line.indent, key: key, path: key})
				}
			case "networks":
				markDeclared(key, true)
				if handled := handleInlineList(value, func(item string) {
					if name, ok := validateKeyName(item); ok {
						service.networks = append(service.networks, name)
					} else {
						warnings = append(warnings, "network")
					}
				}); !handled {
					stack = append(stack, composeFrame{indent: line.indent, key: key, path: key})
				}
			case "mem_limit":
				service.Limits.Memory = unquote(value)
				markDeclared(key, true)
			case "mem_reservation":
				service.Limits.MemReserve = unquote(value)
				markDeclared(key, true)
			case "cpus":
				service.Limits.CPUs = unquote(value)
				markDeclared(key, true)
			case "cpu_shares":
				service.Limits.CPUShares = unquote(value)
				markDeclared(key, true)
			case "pids_limit":
				service.Limits.PIDs = unquote(value)
				markDeclared(key, true)
			case "deploy":
				markDeclared(key, true)
				stack = append(stack, composeFrame{indent: line.indent, key: key, path: key})
			default:
				markDeclared(key, false)
				stack = append(stack, composeFrame{indent: line.indent, key: key, path: key, uncollected: true})
			}
		case parent == "deploy":
			switch key {
			case "resources":
				markDeclared(parent+"."+key, true)
				stack = append(stack, composeFrame{indent: line.indent, key: key, path: parent + "." + key})
			default:
				markDeclared(parent+"."+key, false)
				stack = append(stack, composeFrame{indent: line.indent, key: key, path: parent + "." + key, uncollected: true})
			}
		case parent == "deploy.resources":
			if key == "limits" || key == "reservations" {
				markDeclared(parent+"."+key, true)
				stack = append(stack, composeFrame{indent: line.indent, key: key, path: parent + "." + key})
			} else {
				markDeclared(parent+"."+key, false)
				stack = append(stack, composeFrame{indent: line.indent, key: key, path: parent + "." + key, uncollected: true})
			}
		case parent == "deploy.resources.limits":
			switch key {
			case "cpus":
				service.Limits.CPUs = unquote(value)
				markDeclared(parent+"."+key, true)
			case "memory":
				service.Limits.Memory = unquote(value)
				markDeclared(parent+"."+key, true)
			case "pids":
				service.Limits.PIDs = unquote(value)
				markDeclared(parent+"."+key, true)
			default:
				markDeclared(parent+"."+key, false)
			}
		case parent == "deploy.resources.reservations":
			switch key {
			case "cpus":
				service.Limits.CPUs = unquote(value)
				markDeclared(parent+"."+key, true)
			case "memory":
				service.Limits.MemReserve = unquote(value)
				markDeclared(parent+"."+key, true)
			default:
				markDeclared(parent+"."+key, false)
			}
		case parent == "environment":
			addEnv(key + ":" + value)
		case parent == "ports":
			if validatePort(key) {
				service.Ports = append(service.Ports, key)
			} else {
				warnings = append(warnings, "port")
			}
		case parent == "volumes":
			if mount, ok := parseMount(key + ":" + value); ok {
				service.Mounts = append(service.Mounts, mount)
			} else {
				warnings = append(warnings, "mount")
			}
		case parent == "env_file":
			if ref, ok := validateReference(key); ok {
				service.envFiles = append(service.envFiles, ref)
			} else {
				warnings = append(warnings, "env_file")
			}
		case parent == "secrets":
			if name, ok := validateKeyName(key); ok {
				service.secrets = append(service.secrets, name)
			} else {
				warnings = append(warnings, "secret")
			}
		case parent == "networks":
			if name, ok := validateKeyName(key); ok {
				service.networks = append(service.networks, name)
			} else {
				warnings = append(warnings, "network")
			}
		default:
			markDeclared(parent+"."+key, false)
		}
	}
	service.Declared = setKeys(declared)
	service.Uncollected = setKeys(uncollected)
	if parsedInline {
		// A file with an inline value is metadata-only. The collector reads this flag from a
		// dedicated field below rather than exposing the value.
		service.inlineEnvValues = true
	}
	return service, warnings
}

// scanComposeLines splits content into indented, comment-stripped lines.
func scanComposeLines(content []byte) ([]composeLine, error) {
	normalised := strings.ReplaceAll(string(content), "\r\n", "\n")
	rawLines := strings.Split(normalised, "\n")
	lines := make([]composeLine, 0, len(rawLines))
	for _, raw := range rawLines {
		line := strings.TrimRight(raw, "\r")
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		if indent < len(line) && line[indent] == '\t' {
			return nil, fmt.Errorf("%w: tab indentation is outside the controlled Compose subset", ErrInvalid)
		}
		text := strings.TrimSpace(stripComment(line[indent:]))
		if text == "" {
			continue
		}
		lines = append(lines, composeLine{indent: indent, text: text})
	}
	return lines, nil
}

// stripComment removes a YAML comment that starts outside a quoted string.
func stripComment(text string) string {
	var single, double bool
	for index := 0; index < len(text); index++ {
		switch text[index] {
		case '\'':
			if !double {
				single = !single
			}
		case '"':
			if !single {
				double = !double
			}
		case '#':
			if single || double {
				continue
			}
			if index == 0 || text[index-1] == ' ' || text[index-1] == '\t' {
				return text[:index]
			}
		}
	}
	return text
}

// isListItem reports whether a line is a YAML sequence item.
func isListItem(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

// splitKeyValue splits "key: value" at the first colon outside quotes.
func splitKeyValue(text string) (string, string, bool) {
	var single, double bool
	for index := 0; index < len(text); index++ {
		character := text[index]
		switch character {
		case '\'':
			if !double {
				single = !single
			}
		case '"':
			if !single {
				double = !double
			}
		case ':':
			if single || double {
				continue
			}
			if index+1 < len(text) && text[index+1] == '/' {
				// A URL scheme in a scalar value, not a key separator.
				continue
			}
			return strings.TrimSpace(text[:index]), strings.TrimSpace(text[index+1:]), true
		}
	}
	return "", "", false
}

// handleInlineList calls fn for each item of a flow list or for a scalar.
//
// It returns false when the value is empty and the caller must treat the key as a block.
func handleInlineList(value string, fn func(string)) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}
	items := splitFlow(trimmed)
	for _, item := range items {
		if candidate := strings.TrimSpace(unquote(item)); candidate != "" {
			fn(candidate)
		}
	}
	return true
}

// handleInlineMapOrList accepts the flow-list environment form and the "KEY=VALUE" scalar form.
//
// A map environment block has an empty value, so the caller pushes it and reads its child keys.
func handleInlineMapOrList(value string, fn func(string)) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		for _, item := range splitFlow(trimmed) {
			fn(strings.TrimSpace(unquote(item)))
		}
		return true
	}
	fn(trimmed)
	return true
}

// splitFlow splits a flow list such as ["a", "b"] without a YAML library.
func splitFlow(value string) []string {
	trimmed := strings.TrimSpace(value)
	if !strings.HasPrefix(trimmed, "[") || !strings.HasSuffix(trimmed, "]") {
		return []string{trimmed}
	}
	inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	if inner == "" {
		return nil
	}
	var items []string
	var current strings.Builder
	var single, double bool
	for index := 0; index < len(inner); index++ {
		character := inner[index]
		switch character {
		case '\'':
			if !double {
				single = !single
			}
			current.WriteByte(character)
		case '"':
			if !single {
				double = !double
			}
			current.WriteByte(character)
		case ',':
			if single || double {
				current.WriteByte(character)
				continue
			}
			items = append(items, current.String())
			current.Reset()
		default:
			current.WriteByte(character)
		}
	}
	if current.Len() > 0 {
		items = append(items, current.String())
	}
	return items
}

// unquote removes one matching pair of single or double quotes.
func unquote(value string) string {
	trimmed := strings.TrimSpace(value)
	if len(trimmed) >= 2 {
		if (trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') ||
			(trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'') {
			return strings.TrimSpace(trimmed[1 : len(trimmed)-1])
		}
	}
	return trimmed
}

// splitEnvSpec splits "KEY=VALUE" or "KEY: VALUE" and reports whether a value was present.
func splitEnvSpec(spec string) (string, string, bool) {
	trimmed := strings.TrimSpace(spec)
	if index := strings.IndexByte(trimmed, '='); index >= 0 {
		return strings.TrimSpace(trimmed[:index]), trimmed[index+1:], true
	}
	if index := strings.IndexByte(trimmed, ':'); index >= 0 {
		return strings.TrimSpace(trimmed[:index]), trimmed[index+1:], true
	}
	return trimmed, "", false
}

// parseMount extracts mount metadata without retaining a bind source.
func parseMount(spec string) (Mount, bool) {
	trimmed := unquote(spec)
	if trimmed == "" {
		return Mount{}, false
	}
	parts := strings.Split(trimmed, ":")
	if len(parts) == 1 {
		target := strings.TrimSpace(parts[0])
		if !validateContainerPath(target) {
			return Mount{}, false
		}
		return Mount{Type: "volume", Target: target}, true
	}
	if len(parts) > 3 {
		// A Windows drive path or a malformed specification. The controlled subset refuses it
		// rather than guessing where the source ends.
		return Mount{}, false
	}
	source := strings.TrimSpace(parts[0])
	target := strings.TrimSpace(parts[1])
	if !validateContainerPath(target) {
		return Mount{}, false
	}
	readOnly := false
	if len(parts) == 3 {
		for _, mode := range strings.Split(parts[2], ",") {
			if strings.TrimSpace(mode) == "ro" {
				readOnly = true
			}
		}
	}
	if source == "" {
		return Mount{Type: "volume", Target: target, ReadOnly: readOnly}, true
	}
	if strings.HasPrefix(source, "/") || strings.HasPrefix(source, ".") ||
		strings.HasPrefix(source, "~") || strings.Contains(source, "/") {
		// A bind source is a host path. It is dropped; only the destination and mode remain.
		return Mount{Type: "bind", Target: target, ReadOnly: readOnly}, true
	}
	if _, ok := validateKeyName(source); !ok {
		return Mount{}, false
	}
	return Mount{Type: "volume", Name: source, Target: target, ReadOnly: readOnly}, true
}

// validateContainerPath accepts an absolute destination without traversal.
func validateContainerPath(path string) bool {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || len(trimmed) > 512 {
		return false
	}
	if strings.ContainsRune(trimmed, 0) {
		return false
	}
	for _, part := range strings.Split(trimmed, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// validatePort accepts the bounded string and long forms of a Compose port.
func validatePort(value string) bool {
	trimmed := unquote(value)
	if trimmed == "" || len(trimmed) > 128 {
		return false
	}
	for _, character := range trimmed {
		switch {
		case character >= '0' && character <= '9':
		case character == ':' || character == '/' || character == '.' || character == '-':
		case character == 't' || character == 'c' || character == 'p' || character == 'u' || character == 'd':
		default:
			return false
		}
	}
	return true
}

// validateEnvName accepts a POSIX-style environment variable name.
func validateEnvName(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > MaxNameLength {
		return false
	}
	for index, character := range trimmed {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '_':
		case character == '.' || character == '-' || character == ':':
			if index == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// validateKeyName accepts a bounded Compose object name.
func validateKeyName(value string) (string, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(trimmed) > MaxNameLength {
		return "", false
	}
	for _, character := range trimmed {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '.' || character == '_' || character == '-':
		default:
			return "", false
		}
	}
	return trimmed, true
}

// validateReference accepts a relative Compose file reference without traversal.
func validateReference(value string) (string, bool) {
	trimmed := unquote(value)
	if trimmed == "" || len(trimmed) > 512 || strings.ContainsRune(trimmed, 0) {
		return "", false
	}
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "~") {
		return "", false
	}
	parts := strings.Split(trimmed, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
		for _, character := range part {
			switch {
			case character >= 'a' && character <= 'z':
			case character >= 'A' && character <= 'Z':
			case character >= '0' && character <= '9':
			case character == '.' || character == '_' || character == '-':
			default:
				return "", false
			}
		}
	}
	return trimmed, true
}

// findKeyAtIndent returns the index of a key at the requested indentation.
func findKeyAtIndent(lines []composeLine, indent int, key string) (int, int) {
	for index, line := range lines {
		if line.indent != indent {
			continue
		}
		candidate, _, ok := splitKeyValue(line.text)
		if ok && strings.TrimSpace(candidate) == key {
			return index, indent
		}
	}
	return -1, -1
}

// blockEnd returns the first index after start at or below the parent indentation.
func blockEnd(lines []composeLine, start, indent int) int {
	for index := start + 1; index < len(lines); index++ {
		if lines[index].indent <= indent {
			return index
		}
	}
	return len(lines)
}

// stackPath returns the full dotted path of the stack top.
//
// Each frame stores its complete path, so a nested control such as deploy.resources.limits is not
// re-joined into a duplicated prefix when a child key is read.
func stackPath(stack []composeFrame) string {
	if len(stack) == 0 {
		return ""
	}
	return stack[len(stack)-1].path
}

// topKey returns the key of the stack top.
func topKey(stack []composeFrame) string {
	if len(stack) == 0 {
		return ""
	}
	return stack[len(stack)-1].key
}

// setKeys returns the sorted keys of a set.
func setKeys(values map[string]struct{}) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// containsString reports whether a slice contains a value.
func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

// hasPrivateKeyMarker reports a complete private-key marker.
var privateKeyMarker = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)

func hasPrivateKeyMarker(content []byte) bool {
	return privateKeyMarker.Match(content)
}

// parseTopLevelNames reads a top-level map's keys without reading any value.
//
// Only the first indentation level is a name. A nested key (a secret's file path, a volume's
// driver option) is outside the controlled projection and is never read.
func parseTopLevelNames(lines []composeLine, key string) []string {
	index, indent := findKeyAtIndent(lines, 0, key)
	if index < 0 {
		return nil
	}
	end := blockEnd(lines, index, indent)
	entryIndent := -1
	for cursor := index + 1; cursor < end; cursor++ {
		if lines[cursor].indent > indent {
			entryIndent = lines[cursor].indent
			break
		}
	}
	if entryIndent < 0 {
		return nil
	}
	names := make([]string, 0)
	for cursor := index + 1; cursor < end; cursor++ {
		line := lines[cursor]
		if line.indent != entryIndent {
			continue
		}
		if isListItem(line.text) {
			item := strings.TrimSpace(strings.TrimPrefix(line.text, "-"))
			if name, ok := validateKeyName(strings.TrimSpace(strings.SplitN(item, ":", 2)[0])); ok {
				names = append(names, name)
			}
			continue
		}
		name, _, ok := splitKeyValue(line.text)
		if !ok {
			continue
		}
		if candidate, valid := validateKeyName(strings.TrimSpace(name)); valid {
			names = append(names, candidate)
		}
	}
	return sortedUnique(names)
}
