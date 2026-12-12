package process

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/redact"
	"github.com/sagehou/FleetOps/internal/harness/report"
)

// sleepBinary is a tiny shell script used as a controllable long-running
// process. It prints a readiness marker once, so the readiness probe has
// something honest to wait for.
const sleepBinary = `#!/bin/sh
echo "component starting"
trap 'echo "component stopped"; exit 0' TERM
while true; do sleep 0.05; done
`

func newRecorder(t *testing.T) *report.Recorder {
	t.Helper()

	recorder, err := report.New(report.Options{Dir: t.TempDir(), Redactor: redact.New()})
	if err != nil {
		t.Fatalf("create recorder: %v", err)
	}

	return recorder
}

func writeSleepBinary(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "component")
	if err := os.WriteFile(path, []byte(sleepBinary), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}

	return path
}

func TestStartAndStop(t *testing.T) {
	t.Parallel()

	binary := writeSleepBinary(t)
	dir := t.TempDir()

	supervisor, err := New(Spec{
		Name:   "component",
		Binary: binary,
		Dir:    dir,
		Ready:  WaitForLogLine(filepath.Join(dir, "component.stdout.log"), "component starting"),
	}, newRecorder(t), dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(supervisor.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := supervisor.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !supervisor.Alive() {
		t.Error("the process should be alive after Start")
	}
	if supervisor.Starts() != 1 {
		t.Errorf("starts = %d, want 1", supervisor.Starts())
	}

	output, err := os.ReadFile(filepath.Join(dir, "component.stdout.log"))
	if err != nil {
		t.Fatalf("read stdout log: %v", err)
	}
	if !strings.Contains(string(output), "component starting") {
		t.Errorf("stdout log = %q, want the readiness marker", output)
	}
}

func TestRestartIncrementsStartCount(t *testing.T) {
	t.Parallel()

	binary := writeSleepBinary(t)
	dir := t.TempDir()

	supervisor, err := New(Spec{
		Name:        "component",
		Binary:      binary,
		Dir:         dir,
		Ready:       WaitForLogLine(filepath.Join(dir, "component.stdout.log"), "component starting"),
		StopTimeout: 5 * time.Second,
	}, newRecorder(t), dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(supervisor.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if err := supervisor.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if err := supervisor.Restart(ctx, true); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if supervisor.Starts() != 2 {
		t.Errorf("starts = %d, want 2", supervisor.Starts())
	}

	// Both start markers must be present, which proves the log is appended to
	// rather than truncated on restart.
	output, err := os.ReadFile(filepath.Join(dir, "component.stdout.log"))
	if err != nil {
		t.Fatalf("read stdout log: %v", err)
	}
	if count := strings.Count(string(output), "component starting"); count != 2 {
		t.Errorf("readiness markers = %d, want 2", count)
	}
	if !strings.Contains(string(output), "start attempt 2") {
		t.Error("the restart marker is missing from the log")
	}
}

func TestNewRejectsMissingBinary(t *testing.T) {
	t.Parallel()

	_, err := New(Spec{Name: "component", Binary: filepath.Join(t.TempDir(), "missing")}, newRecorder(t), t.TempDir())
	if err == nil {
		t.Fatal("expected an error for a missing binary")
	}
}

func TestNewRejectsEmptyName(t *testing.T) {
	t.Parallel()

	if _, err := New(Spec{Binary: writeSleepBinary(t)}, newRecorder(t), t.TempDir()); err == nil {
		t.Fatal("expected an error for an empty component name")
	}
}

func TestReadinessTimeoutFailsStart(t *testing.T) {
	t.Parallel()

	binary := writeSleepBinary(t)
	dir := t.TempDir()

	supervisor, err := New(Spec{
		Name:         "component",
		Binary:       binary,
		Dir:          dir,
		ReadyTimeout: 200 * time.Millisecond,
		Ready:        WaitForLogLine(filepath.Join(dir, "component.stdout.log"), "never printed"),
	}, newRecorder(t), dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(supervisor.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	err = supervisor.Start(ctx)
	if err == nil {
		t.Fatal("expected the readiness probe to fail")
	}
	if !strings.Contains(err.Error(), "not ready") {
		t.Errorf("error = %v, want a readiness failure", err)
	}
}

func TestStopForbidsFurtherStarts(t *testing.T) {
	t.Parallel()

	binary := writeSleepBinary(t)
	dir := t.TempDir()

	supervisor, err := New(Spec{Name: "component", Binary: binary, Dir: dir}, newRecorder(t), dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := supervisor.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	supervisor.Close()

	if err := supervisor.Start(ctx); err == nil {
		t.Fatal("a closed supervisor must not start the process again")
	}
}

func TestConcurrentStatusReads(t *testing.T) {
	t.Parallel()

	binary := writeSleepBinary(t)
	dir := t.TempDir()

	supervisor, err := New(Spec{Name: "component", Binary: binary, Dir: dir}, newRecorder(t), dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(supervisor.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := supervisor.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = supervisor.Alive()
				_ = supervisor.Starts()
				_ = supervisor.Instance()
			}
		}()
	}
	wg.Wait()
}
