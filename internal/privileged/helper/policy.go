package helper

import (
	"fmt"
	"path"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
)

// Target policy.
//
// The helper does not trust the caller's claim about what it is touching. Every target is
// re-checked here against the helper's own configuration and against the built-in safety
// floor, and the container check runs against the name the helper read from the Engine, never
// against a name the caller supplied.
//
// A capability is enabled only when its allowlist is non-empty: a helper installed without an
// explicit grant serves nothing, which is the fail-closed default an operator has to override
// deliberately.

// maxPatternLength bounds one allowlist pattern.
const maxPatternLength = 256

// maxPatterns bounds one allowlist.
const maxPatterns = 64

// targetPolicy is the helper's resolved allow/deny configuration.
type targetPolicy struct {
	allowedUnits      []string
	allowedContainers []string
	deniedUnits       map[string]struct{}
	deniedContainers  map[string]struct{}
}

// newTargetPolicy validates and normalises the configured lists.
func newTargetPolicy(allowedUnits, allowedContainers, deniedUnits, deniedContainers []string) (*targetPolicy, error) {
	units, err := validatePatterns("unit", allowedUnits)
	if err != nil {
		return nil, err
	}
	containers, err := validatePatterns("container", allowedContainers)
	if err != nil {
		return nil, err
	}
	policy := &targetPolicy{
		allowedUnits:      units,
		allowedContainers: containers,
		deniedUnits:       normaliseNames(deniedUnits),
		deniedContainers:  normaliseNames(deniedContainers),
	}
	return policy, nil
}

// enabled reports which target kinds the helper currently serves.
func (p *targetPolicy) enabled() map[protocol.TargetKind]bool {
	return map[protocol.TargetKind]bool{
		protocol.TargetKindContainer:   len(p.allowedContainers) > 0,
		protocol.TargetKindSystemdUnit: len(p.allowedUnits) > 0,
	}
}

// permits reports whether one target may be mutated.
//
// kind is the operation's declared target kind. name is the identity the helper resolved
// itself: a systemd unit name, or the container name the Engine reported for the container
// id the caller named.
func (p *targetPolicy) permits(kind protocol.TargetKind, name string) error {
	switch kind {
	case protocol.TargetKindContainer:
		return p.permitsContainer(name)
	case protocol.TargetKindSystemdUnit:
		return p.permitsUnit(name)
	default:
		return fmt.Errorf("%w: %q", protocol.ErrTargetInvalid, kind)
	}
}

// permitsUnit applies the unit allowlist and the protected-unit floor.
func (p *targetPolicy) permitsUnit(name string) error {
	if len(p.allowedUnits) == 0 {
		return fmt.Errorf("%w: systemd unit operations are not enabled on this helper",
			protocol.ErrCapabilityUnavailable)
	}
	if !matchesAny(p.allowedUnits, name) {
		return fmt.Errorf("%w: unit %q is outside the helper's registered scope",
			protocol.ErrTargetNotAllowed, name)
	}
	if domain.IsProtectedSystemdUnit(name) {
		return fmt.Errorf("%w: unit %q is on the built-in safety denylist",
			protocol.ErrTargetProtected, name)
	}
	if _, denied := p.deniedUnits[name]; denied {
		return fmt.Errorf("%w: unit %q is on the configured denylist",
			protocol.ErrTargetProtected, name)
	}
	return nil
}

// permitsContainer applies the container allowlist and the protected-container floor.
func (p *targetPolicy) permitsContainer(name string) error {
	if len(p.allowedContainers) == 0 {
		return fmt.Errorf("%w: container operations are not enabled on this helper",
			protocol.ErrCapabilityUnavailable)
	}
	if name == "" {
		return fmt.Errorf("%w: the Engine did not report a container name", protocol.ErrTargetInvalid)
	}
	if !matchesAny(p.allowedContainers, name) {
		return fmt.Errorf("%w: container %q is outside the helper's registered scope",
			protocol.ErrTargetNotAllowed, name)
	}
	if domain.IsProtectedContainerName(name) {
		return fmt.Errorf("%w: container %q is on the built-in safety denylist",
			protocol.ErrTargetProtected, name)
	}
	if _, denied := p.deniedContainers[name]; denied {
		return fmt.Errorf("%w: container %q is on the configured denylist",
			protocol.ErrTargetProtected, name)
	}
	return nil
}

// validatePatterns validates one allowlist and drops empties.
func validatePatterns(subject string, patterns []string) ([]string, error) {
	if len(patterns) > maxPatterns {
		return nil, fmt.Errorf("helper: at most %d %s patterns may be registered", maxPatterns, subject)
	}
	validated := make([]string, 0, len(patterns))
	seen := make(map[string]struct{}, len(patterns))
	for _, pattern := range patterns {
		trimmed := strings.TrimSpace(pattern)
		if trimmed == "" {
			continue
		}
		if err := validatePattern(subject, trimmed); err != nil {
			return nil, err
		}
		if _, duplicate := seen[trimmed]; duplicate {
			continue
		}
		seen[trimmed] = struct{}{}
		validated = append(validated, trimmed)
	}
	return validated, nil
}

// validatePattern accepts only a bounded glob with a literal prefix.
//
// The rules make "no catch-all" a property of the parser rather than a review note: `*` and
// `*.service` are refused, a pattern may not start with '-', carry a path separator, a
// traversal segment or whitespace, and it must compile as a path glob.
func validatePattern(subject, pattern string) error {
	if len(pattern) > maxPatternLength {
		return fmt.Errorf("helper: %s pattern exceeds %d characters", subject, maxPatternLength)
	}
	if strings.HasPrefix(pattern, "-") {
		return fmt.Errorf("helper: %s pattern %q must not start with '-'", subject, pattern)
	}
	if !hasLiteralPrefix(pattern) {
		return fmt.Errorf("helper: %s pattern %q must start with a literal prefix", subject, pattern)
	}
	if strings.Contains(pattern, "/") || strings.Contains(pattern, "\\") ||
		strings.Contains(pattern, "..") || strings.ContainsAny(pattern, " \t\n") {
		return fmt.Errorf("helper: %s pattern %q contains an unsupported character", subject, pattern)
	}
	if _, err := path.Match(pattern, pattern); err != nil {
		return fmt.Errorf("helper: %s pattern %q is not a valid glob", subject, pattern)
	}
	return nil
}

// hasLiteralPrefix reports whether the pattern starts with at least one literal character.
func hasLiteralPrefix(pattern string) bool {
	for _, char := range pattern {
		switch char {
		case '*', '?', '[':
			return false
		default:
			return true
		}
	}
	return false
}

// matchesAny reports whether the name matches one registered pattern.
func matchesAny(patterns []string, name string) bool {
	for _, pattern := range patterns {
		if matched, err := path.Match(pattern, name); err == nil && matched {
			return true
		}
	}
	return false
}

// normaliseNames builds a lookup set, dropping empties.
func normaliseNames(names []string) map[string]struct{} {
	set := make(map[string]struct{}, len(names))
	for _, name := range names {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" {
			continue
		}
		set[trimmed] = struct{}{}
	}
	return set
}
