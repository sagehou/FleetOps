// Package systemd implements the Agent's read-only systemd inventory adapter (Issue #18).
//
// The adapter observes Services and Timers inside a registered scope and never changes a
// unit: there is no start, stop, restart, enable or disable, and no method accepts command
// text. Every invocation is a fixed argv whose only variable part is a validated unit-name
// pattern, so "the Agent may read `systemctl show`" cannot become "the Agent may run
// anything".
//
// Three rules shape the implementation:
//
//  1. A query is bounded by registration. The configured patterns are the allowlist; a
//     caller may narrow them but never widen them, and a bare catch-all pattern is
//     rejected at construction. There is no "list every unit" path.
//
//  2. The four host conditions stay distinct. A host without systemd, a container that has
//     the tools but no reachable manager, an unprivileged account and a failed query are
//     reported as four different sentinels. Collapsing them into an empty list would let a
//     broken collector look like a host that runs no services.
//
//  3. Nothing sensitive is read. Only state properties are requested: never a unit
//     Description, Environment, ExecStart command line or a credential path. The output is
//     untrusted data and is parsed into typed state, never executed or interpreted.
package systemd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
)

// Defaults for the adapter.
const (
	// DefaultRuntimeDir is where systemd's PID 1 publishes its runtime state. Its absence is
	// the standard signal that the host is not booted with systemd.
	DefaultRuntimeDir = "/run/systemd/system"
	// DefaultSystemctl is the fixed binary the adapter invokes.
	DefaultSystemctl = "systemctl"
	// DefaultLimit caps one query's result. Collection cost and data exposure both depend on
	// it, so it is small by default and clamped upwards.
	DefaultLimit = 64
	// MaxLimit is the hard ceiling a caller can raise DefaultLimit to.
	MaxLimit = 1024
	// DefaultMaxOutputBytes bounds one command's stdout.
	DefaultMaxOutputBytes = 1 << 20
	// maxPatterns bounds the registered scope itself.
	maxPatterns = 64
	// maxPatternLength bounds one unit-name pattern.
	maxPatternLength = 128
	// maxUnitNameLength bounds one unit name.
	maxUnitNameLength = 256
	// unitsPerShowCall bounds one `show` argv so a large scope cannot exceed the kernel's
	// argument limit.
	unitsPerShowCall = 64
)

// Runner executes one fixed argv and returns its standard output.
//
// It is an interface for one reason: neither CI nor a unit test may depend on a live
// systemd. An implementation receives an argv the adapter already validated; it must not
// add shell interpretation, and it must classify its own failures so the adapter can keep
// the four host conditions apart.
type Runner interface {
	// Run executes argv without a shell and returns stdout.
	Run(ctx context.Context, argv []string) ([]byte, error)
}

// FailureKind classifies why a Runner call failed.
type FailureKind string

// Failure kinds a Runner reports.
const (
	// FailureNotFound means the binary does not exist on this host.
	FailureNotFound FailureKind = "not_found"
	// FailurePermission means the host refused access to the account running the Agent.
	FailurePermission FailureKind = "permission_denied"
	// FailureRestricted means the tool exists but cannot reach a service manager, which is
	// the normal condition inside a container.
	FailureRestricted FailureKind = "restricted"
	// FailureExit means the command ran and exited non-zero for another reason.
	FailureExit FailureKind = "exit"
	// FailureOutputTooLarge means the command produced more output than the adapter allows.
	FailureOutputTooLarge FailureKind = "output_too_large"
)

// RunError is the classified failure a Runner returns.
//
// Detail is a bounded, sanitised stderr snippet: enough to diagnose, never stdout and never
// an unbounded amount of external text.
type RunError struct {
	Kind   FailureKind
	Argv   []string
	Status int
	Detail string
}

// Error renders the failure without leaking command output.
func (e *RunError) Error() string {
	command := ""
	if len(e.Argv) > 0 {
		command = e.Argv[0]
	}
	if e.Detail == "" {
		return fmt.Sprintf("%s failed (%s, status %d)", command, e.Kind, e.Status)
	}
	return fmt.Sprintf("%s failed (%s, status %d): %s", command, e.Kind, e.Status, e.Detail)
}

// Config configures an Adapter.
type Config struct {
	// Runner executes the fixed argv. It is required.
	Runner Runner
	// Patterns is the registered unit-name scope. It must be non-empty: an empty
	// registration would turn every query into an unbounded scan.
	Patterns []string
	// Limit caps how many units one query returns. Zero uses DefaultLimit.
	Limit int
	// RuntimeDir is the directory PID 1 creates when it is systemd. Empty uses
	// DefaultRuntimeDir; a test overrides it to present a container-shaped host.
	RuntimeDir string
	// MaxOutputBytes bounds one command's stdout. Zero uses DefaultMaxOutputBytes.
	MaxOutputBytes int
}

// Adapter observes systemd units inside a registered scope.
type Adapter struct {
	runner         Runner
	patterns       []string
	limit          int
	runtimeDir     string
	maxOutputBytes int
}

var _ adapters.SystemdUnits = (*Adapter)(nil)

// New validates the configuration.
//
// Validation happens here rather than per call so a misconfigured registration fails at
// startup, not on the first collection cycle an operator has already stopped watching.
func New(config Config) (*Adapter, error) {
	if config.Runner == nil {
		return nil, errors.New("systemd adapter requires a runner")
	}
	if len(config.Patterns) == 0 {
		return nil, errors.New("systemd adapter requires at least one registered unit pattern")
	}
	if len(config.Patterns) > maxPatterns {
		return nil, fmt.Errorf("systemd adapter accepts at most %d registered patterns", maxPatterns)
	}
	patterns := make([]string, 0, len(config.Patterns))
	seen := make(map[string]struct{}, len(config.Patterns))
	for _, raw := range config.Patterns {
		pattern := strings.TrimSpace(raw)
		if err := validatePattern(pattern); err != nil {
			return nil, err
		}
		if _, duplicate := seen[pattern]; duplicate {
			continue
		}
		seen[pattern] = struct{}{}
		patterns = append(patterns, pattern)
	}
	if len(patterns) == 0 {
		return nil, errors.New("systemd adapter requires at least one registered unit pattern")
	}
	limit := config.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	maxOutput := config.MaxOutputBytes
	if maxOutput <= 0 {
		maxOutput = DefaultMaxOutputBytes
	}
	runtimeDir := config.RuntimeDir
	if runtimeDir == "" {
		runtimeDir = DefaultRuntimeDir
	}
	return &Adapter{
		runner:         config.Runner,
		patterns:       patterns,
		limit:          limit,
		runtimeDir:     runtimeDir,
		maxOutputBytes: maxOutput,
	}, nil
}

// Scope reports the registered scope, so a caller can query exactly what was registered.
func (a *Adapter) Scope() adapters.UnitScope {
	return adapters.UnitScope{Patterns: append([]string(nil), a.patterns...), Limit: a.limit}
}

// ListUnits returns the Services and Timers matching the validated scope.
//
// A returned error is one of the adapters sentinels, so the caller can tell an absent
// capability, a restricted environment, a permission problem and a failed query apart. An
// empty, nil-error result means the host answered and no registered pattern matched; it is
// never produced to stand in for a failure.
func (a *Adapter) ListUnits(ctx context.Context, scope adapters.UnitScope) ([]adapters.UnitState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	patterns, err := a.permit(scope)
	if err != nil {
		return nil, err
	}
	if err := a.ensureServiceManager(ctx); err != nil {
		return nil, err
	}

	limit := scope.Limit
	if limit <= 0 || limit > a.limit {
		limit = a.limit
	}

	names, err := a.discover(ctx, patterns, limit)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return []adapters.UnitState{}, nil
	}

	units, err := a.query(ctx, names)
	if err != nil {
		return nil, err
	}
	// A stale list could name a unit that disappeared between the two calls. The `show`
	// output is authoritative, so the result is always the set that answered.
	sort.Slice(units, func(i, j int) bool { return units[i].Name < units[j].Name })
	if len(units) > limit {
		units = units[:limit]
	}
	return units, nil
}

// permit narrows the caller's scope to the registered allowlist.
//
// The caller may ask for a subset but never for more: a pattern that is not registered is
// refused before any host access happens, which is what makes the allowlist a boundary
// rather than a suggestion.
func (a *Adapter) permit(scope adapters.UnitScope) ([]string, error) {
	registered := make(map[string]struct{}, len(a.patterns))
	for _, pattern := range a.patterns {
		registered[pattern] = struct{}{}
	}
	if len(scope.Patterns) == 0 {
		return append([]string(nil), a.patterns...), nil
	}
	if len(scope.Patterns) > maxPatterns {
		return nil, fmt.Errorf("%w: %d requested patterns exceed the registered maximum of %d",
			adapters.ErrDenied, len(scope.Patterns), maxPatterns)
	}
	permitted := make([]string, 0, len(scope.Patterns))
	for _, raw := range scope.Patterns {
		pattern := strings.TrimSpace(raw)
		if _, ok := registered[pattern]; !ok {
			return nil, fmt.Errorf("%w: unit pattern %q is outside the registered scope",
				adapters.ErrDenied, pattern)
		}
		permitted = append(permitted, pattern)
	}
	return permitted, nil
}

// ensureServiceManager reports whether systemd can be observed at all.
//
// The runtime directory is the cheap, non-invasive check. When it is missing the host may
// still ship the tools (a container built from a host image), so one bounded `--version`
// call distinguishes "no systemd here" from "systemd here but confined". That difference is
// exactly what the operator needs to read from the availability state.
func (a *Adapter) ensureServiceManager(ctx context.Context) error {
	info, err := os.Stat(a.runtimeDir)
	switch {
	case err == nil && info.IsDir():
		return nil
	case err == nil:
		return fmt.Errorf("%w: %s is not a directory", adapters.ErrCapabilityUnavailable, a.runtimeDir)
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%w: inspect %s: %w", adapters.ErrQueryFailed, a.runtimeDir, err)
	}
	if _, runErr := a.run(ctx, []string{"--version"}); runErr != nil {
		return a.classify(ctx, runErr)
	}
	// The tools answer but PID 1 is not systemd: a container, a chroot or a minimal image.
	return fmt.Errorf("%w: %s is absent", adapters.ErrCapabilityRestricted, a.runtimeDir)
}

// discover expands the registered patterns into concrete unit names.
func (a *Adapter) discover(ctx context.Context, patterns []string, limit int) ([]string, error) {
	names := make([]string, 0, limit)
	seen := make(map[string]struct{}, limit)
	for _, pattern := range patterns {
		output, err := a.run(ctx, []string{"list-units", "--all", "--no-legend", "--plain", "--", pattern})
		if err != nil {
			return nil, a.classify(ctx, err)
		}
		for _, name := range parseUnitList(output) {
			if !isInventoryUnit(name) {
				continue
			}
			if _, duplicate := seen[name]; duplicate {
				continue
			}
			seen[name] = struct{}{}
			names = append(names, name)
			if len(names) >= limit {
				return names, nil
			}
		}
	}
	return names, nil
}

// query reads the state properties of the discovered units.
//
// Only state is requested. Description, Environment, ExecStart, Documentation and every
// credential-related property are deliberately absent from the request, so no code path
// can leak them even if a later edit starts returning the whole parsed block.
func (a *Adapter) query(ctx context.Context, names []string) ([]adapters.UnitState, error) {
	units := make([]adapters.UnitState, 0, len(names))
	for start := 0; start < len(names); start += unitsPerShowCall {
		end := start + unitsPerShowCall
		if end > len(names) {
			end = len(names)
		}
		argv := make([]string, 0, len(showProperties)+5+end-start)
		argv = append(argv, "show", "--no-pager", "--timestamp=us+utc",
			"--property="+strings.Join(showProperties, ","), "--")
		argv = append(argv, names[start:end]...)
		output, err := a.run(ctx, argv)
		if err != nil {
			return nil, a.classify(ctx, err)
		}
		parsed, err := parseShowOutput(output)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", adapters.ErrQueryFailed, err)
		}
		units = append(units, parsed...)
	}
	return units, nil
}

// run invokes the runner with output bound enforcement.
func (a *Adapter) run(ctx context.Context, argv []string) ([]byte, error) {
	output, err := a.runner.Run(ctx, argv)
	if err != nil {
		return nil, err
	}
	if len(output) > a.maxOutputBytes {
		return nil, &RunError{Kind: FailureOutputTooLarge, Argv: argv, Detail: ""}
	}
	return output, nil
}

// classify maps a runner failure onto the adapters sentinel vocabulary.
//
// A cancelled context is returned unchanged: it is the caller stopping the Agent, not a host
// condition, and reporting it as a query failure would log a shutdown as a fault.
func (a *Adapter) classify(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	var runErr *RunError
	if errors.As(err, &runErr) {
		switch runErr.Kind {
		case FailureNotFound:
			return fmt.Errorf("%w: %w", adapters.ErrCapabilityUnavailable, err)
		case FailurePermission:
			return fmt.Errorf("%w: %w", adapters.ErrPermissionDenied, err)
		case FailureRestricted:
			return fmt.Errorf("%w: %w", adapters.ErrCapabilityRestricted, err)
		case FailureOutputTooLarge, FailureExit:
			return fmt.Errorf("%w: %w", adapters.ErrQueryFailed, err)
		}
	}
	return fmt.Errorf("%w: %w", adapters.ErrQueryFailed, err)
}

// validatePattern accepts only a bounded unit-name glob.
//
// The rules exist to make "no unbounded scan" a property of the parser: a pattern must
// carry a literal prefix before its first wildcard (so `*.service` and `*` are refused), it
// may not start with `-` (which a command-line parser would read as an option), and it may
// not contain a path separator, a traversal segment or whitespace.
func validatePattern(pattern string) error {
	if pattern == "" {
		return errors.New("systemd unit pattern must not be empty")
	}
	if len(pattern) > maxPatternLength {
		return fmt.Errorf("systemd unit pattern exceeds %d characters", maxPatternLength)
	}
	if strings.HasPrefix(pattern, "-") {
		return fmt.Errorf("systemd unit pattern %q must not start with '-'", pattern)
	}
	if !hasLiteralPrefix(pattern) {
		return fmt.Errorf("systemd unit pattern %q must start with a literal prefix, not a wildcard", pattern)
	}
	for _, char := range pattern {
		if isUnitChar(char) || char == '*' || char == '?' {
			continue
		}
		return fmt.Errorf("systemd unit pattern %q contains an unsupported character %q", pattern, char)
	}
	return nil
}

// validateUnitName accepts only a concrete unit name the adapter may pass to `show`.
//
// A name arrives from list output, but it is still external text: validation is repeated
// before it becomes an argv element so a hostile or broken name can never be read as an
// option or a path.
func validateUnitName(name string) error {
	if name == "" {
		return errors.New("unit name must not be empty")
	}
	if len(name) > maxUnitNameLength {
		return fmt.Errorf("unit name exceeds %d characters", maxUnitNameLength)
	}
	if strings.HasPrefix(name, "-") {
		return fmt.Errorf("unit name %q must not start with '-'", name)
	}
	for _, char := range name {
		if !isUnitChar(char) {
			return fmt.Errorf("unit name %q contains an unsupported character %q", name, char)
		}
	}
	if !isInventoryUnit(name) {
		return fmt.Errorf("unit name %q is not a service or timer", name)
	}
	return nil
}

// isUnitChar reports whether char may appear in a unit name or pattern.
func isUnitChar(char rune) bool {
	switch {
	case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9':
		return true
	case char == '.', char == '_', char == '@', char == '-', char == ':':
		return true
	default:
		return false
	}
}

// hasLiteralPrefix reports whether a pattern carries a literal before its first wildcard.
//
// A pattern with no wildcard is a single unit name and is entirely literal, so it qualifies.
// A pattern that starts with a wildcard has no literal prefix and is refused: that is what makes
// `*`, `*.service` and `?` unrepresentable rather than merely discouraged.
func hasLiteralPrefix(pattern string) bool {
	index := strings.IndexAny(pattern, "*?")
	if index < 0 {
		return true
	}
	return index >= 1
}

// isInventoryUnit reports whether the name is a Service or a Timer.
//
// Issue #18 collects Services and Timers only. Sockets, mounts, devices and every other unit
// kind are outside the agreed scope and are dropped rather than reported with a made-up kind.
func isInventoryUnit(name string) bool {
	return strings.HasSuffix(name, ".service") || strings.HasSuffix(name, ".timer")
}

// unitKind maps a unit name onto the stable adapter kind.
func unitKind(name string) string {
	if strings.HasSuffix(name, ".timer") {
		return "timer"
	}
	return "service"
}
