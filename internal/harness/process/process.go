// Package process supervises the disposable component processes the harness
// starts: the real Control Plane and Agent binaries, and the mock services when
// they run as child processes.
//
// A supervised process is restartable. Restarting stops the current instance,
// waits for it to exit and starts a fresh one with the same arguments, which is
// what the restart fault cases need and what a systemd unit does after a crash.
package process

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/redact"
	"github.com/sagehou/FleetOps/internal/harness/report"
)

// Spec describes one supervised process.
type Spec struct {
	// Name is the stable component name, used for logs and artifacts.
	Name string
	// Binary is the executable path.
	Binary string
	// Args are the arguments passed to the executable.
	Args []string
	// Dir is the working directory.
	Dir string
	// Env is the extra environment, in "KEY=value" form. It is merged onto the
	// parent environment so the child inherits PATH and similar basics.
	Env []string
	// ReadyTimeout bounds how long Start waits for the readiness probe.
	ReadyTimeout time.Duration
	// StopTimeout bounds how long Stop waits for a graceful exit before it
	// sends SIGKILL. Zero uses 10s.
	StopTimeout time.Duration
	// Ready decides whether a started process is usable. A nil probe means the
	// process counts as ready as soon as it starts. The probe receives the
	// captured stdout/stderr files and the start attempt, so a probe cannot be
	// satisfied by output left over from a previous instance.
	Ready func(ctx context.Context, state ReadyState) error
}

// ReadyState is the observable state handed to a readiness probe.
type ReadyState struct {
	Pid int
	// Attempt is this start count, 1 for the first launch. A probe that reads a
	// log file must look for the per-attempt marker, because the file is appended
	// to across restarts.
	Attempt   int
	StdoutLog string
	StderrLog string
}

// AttemptMarker is the line Start writes before launching the process. A
// readiness probe can require it so stale output from an earlier instance can
// never satisfy the probe.
func AttemptMarker(attempt int) string {
	return fmt.Sprintf("--- start attempt %d ", attempt)
}

// Instance is a running process plus the artifacts collected for it.
type Instance struct {
	Name      string
	Pid       int
	StdoutLog string
	StderrLog string
}

// Supervisor starts, observes and restarts a process.
type Supervisor struct {
	spec     Spec
	rep      *report.Recorder
	redactor *redact.Redactor
	dir      string

	mu       sync.Mutex
	cmd      *exec.Cmd
	instance Instance
	starts   int
	stopped  bool
	exited   chan struct{}
	waitErr  error
}

// New creates a supervisor writing its artifacts under dir.
func New(spec Spec, rep *report.Recorder, dir string) (*Supervisor, error) {
	if spec.Name == "" {
		return nil, errors.New("process: empty component name")
	}
	if spec.Binary == "" {
		return nil, fmt.Errorf("process: %s has no binary", spec.Name)
	}
	if _, err := os.Stat(spec.Binary); err != nil {
		return nil, fmt.Errorf("process: %s binary %s: %w", spec.Name, spec.Binary, err)
	}
	if spec.ReadyTimeout <= 0 {
		spec.ReadyTimeout = 20 * time.Second
	}
	if spec.StopTimeout <= 0 {
		spec.StopTimeout = 10 * time.Second
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("process: create artifact directory: %w", err)
	}

	return &Supervisor{
		spec:     spec,
		rep:      rep,
		redactor: rep.Redactor(),
		dir:      dir,
	}, nil
}

// Name reports the component name.
func (s *Supervisor) Name() string {
	return s.spec.Name
}

// Instance reports the currently running instance.
func (s *Supervisor) Instance() Instance {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.instance
}

// Starts reports how many times the process has been started.
func (s *Supervisor) Starts() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.starts
}

// Start launches the process and runs the readiness probe.
//
// Start is safe to call again after Stop or Restart; each call appends to the
// same log files so a restart keeps its history and adds a start marker.
func (s *Supervisor) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()

		return errors.New("process: supervisor is stopped for good")
	}
	s.starts++
	attempt := s.starts
	s.mu.Unlock()

	stdoutPath := filepath.Join(s.dir, s.spec.Name+".stdout.log")
	stderrPath := filepath.Join(s.dir, s.spec.Name+".stderr.log")
	if err := os.MkdirAll(s.dir, 0o750); err != nil {
		return fmt.Errorf("process: %w", err)
	}

	stdoutFile, err := os.OpenFile(stdoutPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("process: open stdout log: %w", err)
	}
	stderrFile, err := os.OpenFile(stderrPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		_ = stdoutFile.Close()

		return fmt.Errorf("process: open stderr log: %w", err)
	}

	s.rep.Log(s.spec.Name, "start attempt %d: %s %v", attempt, s.spec.Binary, s.spec.Args)

	// A restart marker makes the fault cases legible in the collected log and
	// gives the readiness probe a per-attempt anchor.
	_, _ = fmt.Fprintf(stdoutFile, "%s at %s ---\n",
		AttemptMarker(attempt), time.Now().UTC().Format(time.RFC3339Nano))

	cmd := exec.CommandContext(ctx, s.spec.Binary, s.spec.Args...) // #nosec G204 // fixed harness binaries with literal arguments
	cmd.Dir = s.spec.Dir
	cmd.Env = append(os.Environ(), prefixedEnv(s.spec.Name, attempt)...)
	cmd.Env = append(cmd.Env, s.spec.Env...)
	cmd.Stdout = stdoutFile
	cmd.Stderr = stderrFile
	// Own process group so Stop can signal the whole tree; the harness must not
	// leave orphan processes behind.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}

	if err := cmd.Start(); err != nil {
		_ = stdoutFile.Close()
		_ = stderrFile.Close()

		return fmt.Errorf("process: start %s: %w", s.spec.Name, err)
	}

	exited := make(chan struct{})
	go func() {
		waitErr := cmd.Wait()
		_ = stdoutFile.Close()
		_ = stderrFile.Close()

		s.mu.Lock()
		s.waitErr = waitErr
		s.mu.Unlock()

		close(exited)
	}()

	instance := Instance{
		Name:      s.spec.Name,
		Pid:       cmd.Process.Pid,
		StdoutLog: stdoutPath,
		StderrLog: stderrPath,
	}

	s.mu.Lock()
	s.cmd = cmd
	s.instance = instance
	s.exited = exited
	s.mu.Unlock()

	if s.spec.Ready != nil {
		probeCtx, cancel := context.WithTimeout(ctx, s.spec.ReadyTimeout)
		defer cancel()

		err := s.spec.Ready(probeCtx, ReadyState{
			Pid:       instance.Pid,
			Attempt:   attempt,
			StdoutLog: stdoutPath,
			StderrLog: stderrPath,
		})
		if err != nil {
			diagnostics := s.diagnostics()
			_ = s.kill()

			return fmt.Errorf("process: %s not ready: %w (stderr tail: %s)", s.spec.Name, err, diagnostics)
		}
	}

	s.rep.Log(s.spec.Name, "ready: pid %d (start %d)", instance.Pid, attempt)

	return nil
}

func prefixedEnv(name string, attempt int) []string {
	return []string{
		"FLEETOPS_HARNESS_COMPONENT=" + name,
		"FLEETOPS_HARNESS_START=" + strconv.Itoa(attempt),
	}
}

// Alive reports whether the process is still running.
func (s *Supervisor) Alive() bool {
	s.mu.Lock()
	exited := s.exited
	s.mu.Unlock()
	if exited == nil {
		return false
	}

	select {
	case <-exited:
		return false
	default:
		return true
	}
}

// WaitExit waits until the process exits.
func (s *Supervisor) WaitExit(ctx context.Context) error {
	s.mu.Lock()
	exited := s.exited
	s.mu.Unlock()
	if exited == nil {
		return errors.New("process: not started")
	}

	select {
	case <-exited:
		return s.ExitError()
	case <-ctx.Done():
		return fmt.Errorf("process: wait for %s: %w", s.spec.Name, ctx.Err())
	}
}

// ExitError reports the exit error of the last instance, if it has exited.
func (s *Supervisor) ExitError() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.waitErr
}

// Stop asks the process to exit with SIGTERM and kills it if it does not stop
// within the stop timeout.
func (s *Supervisor) Stop() error {
	s.mu.Lock()
	cmd := s.cmd
	exited := s.exited
	timeout := s.spec.StopTimeout
	s.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return nil
	}

	select {
	case <-exited:
		return nil
	default:
	}

	s.rep.Log(s.spec.Name, "sending SIGTERM to pid %d", cmd.Process.Pid)
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("process: signal %s: %w", s.spec.Name, err)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-exited:
		return nil
	case <-timer.C:
	}

	s.rep.Log(s.spec.Name, "SIGTERM timeout after %s; sending SIGKILL to pid %d", timeout, cmd.Process.Pid)
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("process: kill %s: %w", s.spec.Name, err)
	}

	<-exited

	return nil
}

// Kill terminates the process immediately, used for simulating a crash rather
// than a clean shutdown.
func (s *Supervisor) Kill() error {
	return s.kill()
}

func (s *Supervisor) kill() error {
	s.mu.Lock()
	cmd := s.cmd
	exited := s.exited
	s.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return nil
	}

	select {
	case <-exited:
		return nil
	default:
	}

	s.rep.Log(s.spec.Name, "SIGKILL to pid %d", cmd.Process.Pid)
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("process: kill %s: %w", s.spec.Name, err)
	}

	<-exited

	return nil
}

// Restart stops the process and starts a fresh instance.
func (s *Supervisor) Restart(ctx context.Context, hard bool) error {
	var err error
	if hard {
		err = s.Kill()
	} else {
		err = s.Stop()
	}
	if err != nil {
		return err
	}

	s.mu.Lock()
	s.waitErr = nil
	s.cmd = nil
	s.exited = nil
	s.mu.Unlock()

	return s.Start(ctx)
}

// Close stops the process and forbids further restarts.
func (s *Supervisor) Close() {
	_ = s.Stop()

	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
}

// diagnostics returns a redacted tail of the stderr log for failure messages.
func (s *Supervisor) diagnostics() string {
	path := filepath.Join(s.dir, s.spec.Name+".stderr.log")
	file, err := os.Open(path)
	if err != nil {
		return "(no stderr log)"
	}

	defer func() {
		_ = file.Close()
	}()

	const tailBytes = 4096
	info, err := file.Stat()
	if err == nil && info.Size() > tailBytes {
		if _, err := file.Seek(-tailBytes, io.SeekEnd); err != nil {
			return "(stderr log unreadable)"
		}
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return "(stderr log unreadable)"
	}

	return string(s.redactor.Bytes(data))
}
