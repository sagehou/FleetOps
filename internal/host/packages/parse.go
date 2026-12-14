package packages

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/packages"
)

// parseOSRelease reads the small, documented subset of os-release the manager choice needs.
//
// Only ID, VERSION_ID and ID_LIKE are kept. The file is external text and may contain arbitrary
// values, so every retained value is trimmed and bounded; the full file is never logged or
// forwarded.
func parseOSRelease(content []byte) (adapters.PackageDistribution, error) {
	values := make(map[string]string, 3)
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		switch key {
		case "ID", "VERSION_ID", "ID_LIKE":
			values[key] = unquoteOSReleaseValue(strings.TrimSpace(value))
		}
	}
	distribution := adapters.PackageDistribution{
		ID:      strings.ToLower(strings.TrimSpace(values["ID"])),
		Version: strings.TrimSpace(values["VERSION_ID"]),
	}
	if distribution.ID == "" {
		return distribution, errors.New("os-release has no ID")
	}
	if len(distribution.ID) > 64 {
		return distribution, errors.New("os-release ID exceeds 64 characters")
	}
	if len(distribution.Version) > 64 {
		return distribution, errors.New("os-release VERSION_ID exceeds 64 characters")
	}
	like := make([]string, 0, 4)
	seen := make(map[string]struct{}, 4)
	for _, value := range strings.Fields(values["ID_LIKE"]) {
		trimmed := strings.ToLower(strings.TrimSpace(value))
		if trimmed == "" {
			continue
		}
		if len(trimmed) > 64 {
			return distribution, errors.New("os-release ID_LIKE entry exceeds 64 characters")
		}
		if _, duplicate := seen[trimmed]; duplicate {
			continue
		}
		seen[trimmed] = struct{}{}
		like = append(like, trimmed)
	}
	if len(like) > 8 {
		return distribution, errors.New("os-release ID_LIKE has more than 8 entries")
	}
	sort.Strings(like)
	distribution.Like = like
	return distribution, nil
}

// unquoteOSReleaseValue removes one layer of shell-style quoting.
//
// os-release permits single- or double-quoted values. The adapter does not interpret escapes:
// the retained identity is a package-manager selector, not a shell fragment.
func unquoteOSReleaseValue(value string) string {
	if len(value) >= 2 {
		first := value[0]
		last := value[len(value)-1]
		if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			return value[1 : len(value)-1]
		}
	}
	return value
}

// parseAptSimulation parses `apt-get --simulate --quiet upgrade` output.
//
// The parser keeps only `Inst` rows that carry an installed version. New packages and `Conf`
// rows are not updates. A row that looks like an update but cannot be parsed fails the cycle:
// silently dropping it could let a kernel update disappear from the plan while the rest of the
// list still looks complete.
func parseAptSimulation(output []byte, limit int) ([]adapters.PackageUpdate, bool, error) {
	updates := make([]adapters.PackageUpdate, 0, 32)
	seen := make(map[string]struct{}, 32)
	for _, raw := range strings.Split(string(output), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "E:") {
			// apt can print an error and still exit zero for a simulation. The row would
			// otherwise look like a complete "nothing to upgrade" answer.
			return nil, false, fmt.Errorf("apt simulation reported an error: %q", line)
		}
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		body := strings.TrimSpace(strings.TrimPrefix(line, "Inst "))
		openCandidate := strings.Index(body, "(")
		if openCandidate < 0 {
			return nil, false, fmt.Errorf("malformed apt Inst row: %q", line)
		}
		openCurrent := strings.Index(body[:openCandidate], "[")
		closeCurrent := strings.Index(body[:openCandidate], "]")
		if openCurrent < 0 || closeCurrent < openCurrent {
			// A package that is not installed has no current version; it is not an update.
			continue
		}
		closeCandidate := strings.LastIndex(body[openCandidate:], ")")
		if closeCandidate < 0 {
			return nil, false, fmt.Errorf("malformed apt Inst row: %q", line)
		}
		closeCandidate += openCandidate
		current := strings.TrimSpace(body[openCurrent+1 : closeCurrent])
		inner := strings.TrimSpace(body[openCandidate+1 : closeCandidate])
		fields := strings.Fields(inner)
		if len(fields) < 1 {
			return nil, false, fmt.Errorf("malformed apt candidate row: %q", line)
		}
		candidate := fields[0]
		architecture := ""
		repositoryFields := fields[1:]
		last := fields[len(fields)-1]
		if strings.HasPrefix(last, "[") && strings.HasSuffix(last, "]") {
			architecture = strings.TrimSpace(last[1 : len(last)-1])
			repositoryFields = fields[1 : len(fields)-1]
		}
		repository := strings.Join(repositoryFields, " ")
		name, nameArchitecture := splitAptPackageName(strings.TrimSpace(body[:openCurrent]))
		if architecture == "" {
			architecture = nameArchitecture
		}
		if name == "" || current == "" || candidate == "" {
			return nil, false, fmt.Errorf("malformed apt update row: %q", line)
		}
		update := classifyUpdate(name, architecture, current, candidate, repository,
			packages.SecurityFromRepository(repository), "")
		key := update.Name + "\x00" + update.Architecture
		if _, duplicate := seen[key]; duplicate {
			return nil, false, fmt.Errorf("duplicate apt update for package %q", update.Name)
		}
		seen[key] = struct{}{}
		updates = append(updates, update)
	}
	sortUpdates(updates)
	if limit > 0 && len(updates) > limit {
		return updates[:limit], true, nil
	}
	return updates, false, nil
}

// splitAptPackageName separates an apt architecture qualifier from a package name.
func splitAptPackageName(field string) (string, string) {
	field = strings.TrimSpace(field)
	if index := strings.LastIndex(field, ":"); index > 0 {
		return field[:index], field[index+1:]
	}
	return field, ""
}

// parseDNFCheckUpdate parses `dnf --cacheonly check-update` output.
//
// dnf prints a header, blank lines and an "Obsoleting Packages" section around the actual rows.
// Only rows whose first field is a known `name.arch` and whose second field looks like a version
// are accepted; every other line is treated as decoration and skipped. dnf does not print the
// installed version, so CurrentVersion is filled from rpm output by fillInstalledVersions.
func parseDNFCheckUpdate(output []byte, limit int) ([]adapters.PackageUpdate, bool, error) {
	updates := make([]adapters.PackageUpdate, 0, 32)
	seen := make(map[string]struct{}, 32)
	for _, raw := range strings.Split(string(output), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "Last metadata expiration") ||
			strings.HasPrefix(line, "Obsoleting Packages") ||
			strings.HasPrefix(line, "Security:") ||
			strings.HasPrefix(line, "Update Information") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		name, architecture, ok := splitNameArchitecture(fields[0])
		if !ok {
			continue
		}
		version := fields[1]
		if !looksLikeVersion(version) {
			continue
		}
		repository := fields[2]
		update := classifyUpdate(name, architecture, "", version, repository,
			packages.SecurityFromRepository(repository), "")
		key := update.Name + "\x00" + update.Architecture
		if _, duplicate := seen[key]; duplicate {
			return nil, false, fmt.Errorf("duplicate dnf update for package %q", update.Name)
		}
		seen[key] = struct{}{}
		updates = append(updates, update)
	}
	sortUpdates(updates)
	if limit > 0 && len(updates) > limit {
		return updates[:limit], true, nil
	}
	return updates, false, nil
}

// parseRPMInstalled parses `rpm -qa --queryformat ...` output into current versions.
//
// The query format is fixed by the adapter: name, [epoch:]version-release and architecture,
// separated by tabs. A row outside that shape is skipped rather than guessed at.
func parseRPMInstalled(output []byte) map[string]string {
	installed := make(map[string]string, 512)
	for _, raw := range strings.Split(string(output), "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			continue
		}
		name := strings.TrimSpace(fields[0])
		evr := strings.TrimSpace(fields[1])
		architecture := strings.TrimSpace(fields[2])
		if name == "" || evr == "" || len(name) > 200 || len(evr) > 256 || len(architecture) > 64 {
			continue
		}
		evr = strings.TrimPrefix(evr, "(none):")
		evr = strings.TrimPrefix(evr, "0:")
		if evr == "" {
			continue
		}
		installed[name+"\x00"+architecture] = evr
	}
	return installed
}

// parseDPKGInstalled parses `dpkg-query --show --showformat ...` output into installed versions.
//
// The fixed format is name, version and architecture separated by tabs. dpkg reports a multiarch
// package with an architecture-qualified name only when the output format asks for
// `${binary:Package}`; the adapter asks for `${Package}` and keeps the explicit architecture
// field, so a name is never split on a colon that could be part of a package name.
func parseDPKGInstalled(output []byte) map[string]string {
	installed := make(map[string]string, 512)
	for _, raw := range strings.Split(string(output), "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			continue
		}
		name := strings.TrimSpace(fields[0])
		version := strings.TrimSpace(fields[1])
		architecture := strings.TrimSpace(fields[2])
		if name == "" || version == "" || len(name) > 200 || len(version) > 256 || len(architecture) > 64 {
			continue
		}
		installed[name+"\x00"+architecture] = version
	}
	return installed
}

// fillInstalledVersions fills the current version for dnf rows.
//
// A candidate without an installed version is a malformed combined answer: the plan must bind the
// exact version being replaced, and guessing an empty value would make the step hash ambiguous.
func fillInstalledVersions(updates []adapters.PackageUpdate, installed map[string]string) error {
	for index := range updates {
		current, found := installed[updates[index].Name+"\x00"+updates[index].Architecture]
		if !found {
			return fmt.Errorf("installed version of %s is missing from rpm output", updates[index].Name)
		}
		updates[index].CurrentVersion = current
	}
	return nil
}

// splitNameArchitecture splits a `name.arch` field using the known architecture suffixes.
func splitNameArchitecture(field string) (string, string, bool) {
	index := strings.LastIndex(field, ".")
	if index <= 0 || index == len(field)-1 {
		return "", "", false
	}
	name := field[:index]
	architecture := field[index+1:]
	switch architecture {
	case "x86_64", "noarch", "aarch64", "i686", "i386", "ppc64le", "s390x", "armv7hl",
		"armv6hl", "src", "x86_64_v2", "x86_64_v3":
		return name, architecture, true
	default:
		return "", "", false
	}
}

// looksLikeVersion accepts a bounded version-like token.
func looksLikeVersion(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	hasDigit := false
	for _, char := range value {
		switch {
		case char >= '0' && char <= '9':
			hasDigit = true
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z':
		case char == '.', char == '-', char == '_', char == '+', char == '~', char == ':':
		default:
			return false
		}
	}
	return hasDigit
}

// parseDNFUpdateInfo returns the NEVRAs of security advisories.
//
// The output shape is `ADVISORY type NEVRA`; only the security type is retained. A host without
// updateinfo metadata produces no output and falls back to the repository classifier.
func parseDNFUpdateInfo(output []byte) []string {
	security := make([]string, 0, 8)
	for _, raw := range strings.Split(string(output), "\n") {
		fields := strings.Fields(strings.TrimSpace(raw))
		if len(fields) < 3 {
			continue
		}
		if !strings.EqualFold(fields[1], "security") {
			continue
		}
		nevra := fields[2]
		if len(nevra) == 0 || len(nevra) > 512 {
			continue
		}
		security = append(security, nevra)
	}
	return security
}

// advisoryMatches reports whether one security advisory covers a package name.
func advisoryMatches(name string, advisories []string) bool {
	if name == "" {
		return false
	}
	for _, advisory := range advisories {
		if strings.HasPrefix(advisory, name+"-") || strings.HasPrefix(advisory, name+".") {
			return true
		}
	}
	return false
}
