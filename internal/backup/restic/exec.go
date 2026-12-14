package restic

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// DefaultMaxOutputBytes bounds the stdout/stderr captured from one restic command. A compromised
// or misconfigured binary must not be able to exhaust Control Plane memory with output.
const DefaultMaxOutputBytes = 1 << 20

// Command is one fixed-argv invocation. The adapter builds Args from constants and validated
// configuration only; there is no shell and no caller-supplied flag list.
type Command struct {
	Name      string
	Args      []string
	Env       []string
	Stdin     io.Reader
	OutputCap int
}

// Execution is the bounded result of one command.
type Execution struct {
	Stdout    []byte
	Stderr    []byte
	ExitCode  int
	Truncated bool
	Duration  time.Duration
}

// Executor runs one command. It is an interface so tests can prove the exact argv and environment
// without installing restic or touching a repository.
type Executor interface {
	Execute(ctx context.Context, command Command) (Execution, error)
}

// OSExecutor starts the configured binary directly with exec.CommandContext. It never invokes a
// shell, never inherits the parent environment and never streams unbounded output.
type OSExecutor struct{}

// Execute runs one command and returns non-zero exits in Execution.ExitCode. A returned error means
// the process could not be started/waited for, or the context ended.
func (OSExecutor) Execute(ctx context.Context, command Command) (Execution, error) {
	started := time.Now()
	limit := command.OutputCap
	if limit <= 0 {
		limit = DefaultMaxOutputBytes
	}
	stdout := newBoundedBuffer(limit)
	stderr := newBoundedBuffer(limit)
	cmd := exec.CommandContext(ctx, command.Name, command.Args...)
	// A non-nil empty slice is deliberate: a nil Cmd.Env would inherit the Control Plane process
	// environment, including any RESTIC_PASSWORD or AWS secret the deployment happens to set.
	cmd.Env = append([]string{}, command.Env...)
	cmd.Stdin = command.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	execution := Execution{
		Stdout:    stdout.Bytes(),
		Stderr:    stderr.Bytes(),
		Truncated: stdout.Truncated() || stderr.Truncated(),
		Duration:  time.Since(started),
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return execution, ctxErr
	}
	if err == nil {
		return execution, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		execution.ExitCode = exitErr.ExitCode()
		return execution, nil
	}
	return execution, err
}

// boundedBuffer keeps at most limit bytes and records that more output arrived. It always reports
// a full write so the child is never blocked by a short write.
type boundedBuffer struct {
	limit     int
	buffer    bytes.Buffer
	truncated bool
}

func newBoundedBuffer(limit int) *boundedBuffer {
	return &boundedBuffer{limit: limit}
}

func (b *boundedBuffer) Write(data []byte) (int, error) {
	remaining := b.limit - b.buffer.Len()
	if remaining > 0 {
		if len(data) <= remaining {
			_, _ = b.buffer.Write(data)
		} else {
			_, _ = b.buffer.Write(data[:remaining])
			b.truncated = true
		}
	} else if len(data) > 0 {
		b.truncated = true
	}
	return len(data), nil
}

func (b *boundedBuffer) Bytes() []byte   { return b.buffer.Bytes() }
func (b *boundedBuffer) Truncated() bool { return b.truncated }

// mergeEnvironment overlays extra values on a small allowlisted base. It sorts the result so a
// test and an operator see a deterministic child environment.
func mergeEnvironment(base, extra []string) []string {
	values := make(map[string]string, len(base)+len(extra))
	for _, entry := range append(append([]string(nil), base...), extra...) {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			continue
		}
		values[key] = value
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	merged := make([]string, 0, len(keys))
	for _, key := range keys {
		merged = append(merged, key+"="+values[key])
	}
	return merged
}
