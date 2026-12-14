package systemd

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
)

// Lifecycle is the fixed systemd mutation adapter for Issues #21 and #54.
//
// It shares the read-only adapter's registered unit scope and runner, but exposes only the
// declared verbs for one unit name that already matches that registration: start, stop, restart,
// enable, disable, mask, unmask and daemon-reload. There is no arbitrary property or command-line
// path. Every invocation is a fixed argv, so the only variable part is the validated unit name
// after `--` (daemon-reload takes no operand at all).
type Lifecycle struct {
	reader *Adapter
}

var _ adapters.UnitLifecycle = (*Lifecycle)(nil)

// NewLifecycle validates the same registration the inventory adapter uses.
//
// Reusing the reader's construction is deliberate: an operator configures one unit scope, and a
// lifecycle operation cannot silently widen it by building a second, laxer adapter.
func NewLifecycle(config Config) (*Lifecycle, error) {
	reader, err := New(config)
	if err != nil {
		return nil, err
	}
	return &Lifecycle{reader: reader}, nil
}

// Reader returns the shared read-only adapter. Callers that need a second fixed surface (the
// drop-in store) must build it from the same registration rather than constructing a laxer one.
func (l *Lifecycle) Reader() *Adapter { return l.reader }

// StartUnit starts one registered unit.
func (l *Lifecycle) StartUnit(ctx context.Context, ref adapters.UnitRef) error {
	return l.action(ctx, ref, "start")
}

// StopUnit stops one registered unit.
func (l *Lifecycle) StopUnit(ctx context.Context, ref adapters.UnitRef) error {
	return l.action(ctx, ref, "stop")
}

// RestartUnit restarts one registered unit.
func (l *Lifecycle) RestartUnit(ctx context.Context, ref adapters.UnitRef) error {
	return l.action(ctx, ref, "restart")
}

// EnableUnit enables one registered unit.
func (l *Lifecycle) EnableUnit(ctx context.Context, ref adapters.UnitRef) error {
	return l.action(ctx, ref, "enable")
}

// DisableUnit disables one registered unit.
func (l *Lifecycle) DisableUnit(ctx context.Context, ref adapters.UnitRef) error {
	return l.action(ctx, ref, "disable")
}

// MaskUnit masks one registered unit.
func (l *Lifecycle) MaskUnit(ctx context.Context, ref adapters.UnitRef) error {
	return l.action(ctx, ref, "mask")
}

// UnmaskUnit unmasks one registered unit.
func (l *Lifecycle) UnmaskUnit(ctx context.Context, ref adapters.UnitRef) error {
	return l.action(ctx, ref, "unmask")
}

// DaemonReload reloads the manager configuration. The unit reference is the plan's target and is
// validated against the registered scope, but the fixed argv carries no operand: daemon-reload is
// a manager-wide action, never an arbitrary unit argument.
func (l *Lifecycle) DaemonReload(ctx context.Context, ref adapters.UnitRef) error {
	return l.action(ctx, ref, "daemon-reload")
}

// action validates the unit against the registration and runs one fixed systemctl argv.
func (l *Lifecycle) action(ctx context.Context, ref adapters.UnitRef, verb string) error {
	name := strings.TrimSpace(ref.Name)
	if err := validateUnitName(name); err != nil {
		return fmt.Errorf("%w: %w", adapters.ErrDenied, err)
	}
	if !l.permitted(name) {
		return fmt.Errorf("%w: unit %q is outside the registered lifecycle scope", adapters.ErrDenied, name)
	}
	argv := []string{verb}
	switch verb {
	case "start", "stop", "restart", "enable", "disable", "mask", "unmask":
		argv = append(argv, "--no-ask-password", "--", name)
	case "daemon-reload":
		// No operand and no `--`: the verb itself is the whole command. The unit was validated
		// above so a caller cannot use daemon-reload as an unscoped entry point.
	default:
		return fmt.Errorf("%w: undeclared systemd lifecycle verb", adapters.ErrDenied)
	}
	if err := l.reader.ensureServiceManager(ctx); err != nil {
		return err
	}
	if _, err := l.reader.run(ctx, argv); err != nil {
		return l.classify(ctx, err)
	}
	return nil
}

// permitted reports whether the name matches one registered pattern.
//
// The registration is the allowlist. Patterns are validated at construction (a literal prefix,
// no path separator, no option-looking prefix), so `path.Match` cannot be turned into a broad
// scan or a traversal.
func (l *Lifecycle) permitted(name string) bool {
	for _, pattern := range l.reader.patterns {
		if matched, err := path.Match(pattern, name); err == nil && matched {
			return true
		}
	}
	return false
}

// classify maps the reader's failure vocabulary onto the lifecycle vocabulary.
func (l *Lifecycle) classify(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			return fmt.Errorf("%w: the systemctl call exceeded its deadline", adapters.ErrOperationUncertain)
		}
		return ctxErr
	}
	classified := l.reader.classify(ctx, err)
	switch {
	case errors.Is(classified, adapters.ErrPermissionDenied),
		errors.Is(classified, adapters.ErrCapabilityUnavailable),
		errors.Is(classified, adapters.ErrCapabilityRestricted):
		return classified
	default:
		// A non-zero systemctl exit is a definite refusal: systemd reported that the unit did
		// not reach the requested state. It is not retried automatically.
		return fmt.Errorf("%w: %w", adapters.ErrOperationRejected, err)
	}
}
