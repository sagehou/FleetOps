// Package execrun is the production systemd command runner.
//
// It lives in its own package for two reasons. First, it is the only place in the Agent
// tree that imports os/exec, and keeping that import out of internal/agent means the
// structural test "the Agent runtime has no execution surface" stays meaningful rather than
// being relaxed. Second, it is the one component that needs a real host, so an Issue that
// only observes must never be able to reach it by accident: the adapter takes a
// systemd.Runner interface, and only cmd/fleetops-agent wires this implementation.
//
// The runner executes a fixed argv with no shell. It never concatenates a command string,
// never accepts one from a caller and never interprets the child's stdout.
package execrun

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"strings"

	"github.com/sagehou/FleetOps/internal/host/systemd"
)

// DefaultBinary is the fixed program the runner invokes.
const DefaultBinary = systemd.DefaultSystemctl

// maxStderrBytes bounds the diagnostic text kept from a failed command.
//
// stderr is untrusted external data. A bounded, single-line snippet is enough to tell "no
// bus" from "access denied"; keeping the whole stream would let a hostile or verbose host
// fill the Agent's log.
const maxStderrBytes = 512

// Runner executes systemctl without a shell.
type Runner struct {
	// Binary is the executable path. Empty uses DefaultBinary.
	Binary string
}

var _ systemd.Runner = (*Runner)(nil)

// New validates the runner.
//
// The binary is a fixed path chosen by the operator, not by a request. A value containing a
// path separator is allowed (an absolute path is the normal production form), but a value
// that looks like a command line is refused so the "no shell" property is visible here too.
func New(binary string) (*Runner, error) {
	binary = strings.TrimSpace(binary)
	if binary == "" {
		binary = DefaultBinary
	}
	if strings.ContainsAny(binary, " \t\n;&|$`<>") {
		return nil, errors.New("systemd runner binary must be a single program path, not a command line")
	}
	return &Runner{Binary: binary}, nil
}

// Run implements systemd.Runner.
//
// argv[0] is always replaced by the configured binary, so a caller cannot substitute a
// different program by crafting the argument slice. The context bounds the call, and a
// cancelled context is returned unchanged so shutdown is not recorded as a host fault.
func (r *Runner) Run(ctx context.Context, argv []string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, &systemd.RunError{Kind: systemd.FailureExit, Detail: "empty argument list"}
	}
	full := make([]string, 0, len(argv))
	full = append(full, r.Binary)
	full = append(full, argv...)

	// #nosec G204 -- the program is the configured fixed binary and the arguments are the
	// adapter's validated, fixed argv. There is no shell and no caller-supplied text.
	command := exec.CommandContext(ctx, full[0], full[1:]...)
	var stdout strings.Builder
	var stderr strings.Builder
	// One byte beyond the documented bound is retained so the adapter can tell "exactly at
	// the limit" from "over it" instead of silently truncating a large result.
	command.Stdout = &boundedWriter{target: &stdout, limit: systemd.DefaultMaxOutputBytes + 1}
	command.Stderr = &boundedWriter{target: &stderr, limit: maxStderrBytes}

	runErr := command.Run()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if runErr != nil {
		return nil, classify(full, runErr, stderr.String())
	}
	return []byte(stdout.String()), nil
}

// classify maps an exec failure onto the adapter's failure kinds.
func classify(argv []string, runErr error, stderr string) error {
	detail := sanitize(stderr)
	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) {
		// A failure that is not an exit status means the program could not be started at
		// all, so the failure kind comes from the start error rather than from stderr.
		return &systemd.RunError{Kind: startKind(runErr), Argv: argv, Detail: detail}
	}
	return &systemd.RunError{
		Kind:   classifyStderr(stderr),
		Argv:   argv,
		Status: exitErr.ExitCode(),
		Detail: detail,
	}
}

// startKind classifies a failure to start the program.
func startKind(runErr error) systemd.FailureKind {
	switch {
	case errors.Is(runErr, exec.ErrNotFound), errors.Is(runErr, fs.ErrNotExist):
		return systemd.FailureNotFound
	case errors.Is(runErr, fs.ErrPermission):
		return systemd.FailurePermission
	default:
		return systemd.FailureExit
	}
}

// classifyStderr reads the documented failure messages.
//
// systemctl's own wording is the only signal available without a D-Bus client, and the
// three cases it distinguishes are exactly the ones the adapter must report separately.
func classifyStderr(stderr string) systemd.FailureKind {
	lowered := strings.ToLower(stderr)
	switch {
	case strings.Contains(lowered, "no such file or directory") && strings.Contains(lowered, "systemctl"):
		return systemd.FailureNotFound
	case strings.Contains(lowered, "permission denied"),
		strings.Contains(lowered, "access denied"),
		strings.Contains(lowered, "authentication is required"):
		return systemd.FailurePermission
	case strings.Contains(lowered, "system has not been booted with systemd"),
		strings.Contains(lowered, "failed to connect to bus"),
		strings.Contains(lowered, "no medium found"),
		strings.Contains(lowered, "connection refused"):
		return systemd.FailureRestricted
	default:
		return systemd.FailureExit
	}
}

// sanitize renders a bounded, single-line diagnostic.
func sanitize(stderr string) string {
	text := strings.TrimSpace(stderr)
	if text == "" {
		return ""
	}
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > maxStderrBytes {
		text = text[:maxStderrBytes]
	}
	return text
}

// boundedWriter keeps at most limit bytes and silently discards the rest.
//
// It reports a short write for the discarded tail. exec treats a write error as a pipe
// error and stops copying, which is what bounds memory; the exit status still describes the
// command's own outcome, and the adapter applies its own output-size rule to stdout.
type boundedWriter struct {
	target *strings.Builder
	limit  int
}

// Write implements io.Writer.
func (w *boundedWriter) Write(p []byte) (int, error) {
	remaining := w.limit - w.target.Len()
	if remaining <= 0 {
		return len(p), nil
	}
	if len(p) > remaining {
		w.target.Write(p[:remaining])
		return len(p), nil
	}
	w.target.Write(p)
	return len(p), nil
}

// String renders the runner for a log line.
func (r *Runner) String() string {
	return fmt.Sprintf("execrun(%s)", r.Binary)
}
