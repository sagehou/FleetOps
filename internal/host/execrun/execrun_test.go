package execrun

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/host/systemd"
)

// TestNewRejectsACommandLine proves the runner cannot be configured to invoke a shell.
func TestNewRejectsACommandLine(t *testing.T) {
	t.Parallel()

	for _, binary := range []string{"sh -c id", "systemctl; id", "systemctl | tee /tmp/x", "$(id)"} {
		if _, err := New(binary); err == nil {
			t.Errorf("New(%q) succeeded, want a command line refused", binary)
		}
	}
	for _, binary := range []string{"", "systemctl", "/usr/bin/systemctl"} {
		if _, err := New(binary); err != nil {
			t.Errorf("New(%q) = %v, want it accepted", binary, err)
		}
	}
}

// TestRunReportsAMissingBinaryAsNotFound proves a host without the tool is classified as absent,
// which is what lets the adapter report "no systemd" instead of "query failed".
func TestRunReportsAMissingBinaryAsNotFound(t *testing.T) {
	t.Parallel()

	runner, err := New("/nonexistent/systemctl-for-test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, runErr := runner.Run(context.Background(), []string{"--version"})
	var classified *systemd.RunError
	if !errors.As(runErr, &classified) {
		t.Fatalf("error = %v, want a classified RunError", runErr)
	}
	if classified.Kind != systemd.FailureNotFound {
		t.Errorf("kind = %q, want %q", classified.Kind, systemd.FailureNotFound)
	}
}

// TestRunHonoursCancellation proves a cancelled context is returned unchanged, so a shutdown is
// never recorded as a host fault.
func TestRunHonoursCancellation(t *testing.T) {
	t.Parallel()

	runner, err := New("/bin/sh")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, runErr := runner.Run(ctx, []string{"--version"})
	if !errors.Is(runErr, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", runErr)
	}
	var classified *systemd.RunError
	if errors.As(runErr, &classified) {
		t.Error("a cancellation was classified as a host condition")
	}
}

// TestClassifyStderrSeparatesTheHostConditions proves the documented systemctl messages map onto
// the three distinct failure kinds the adapter reports.
func TestClassifyStderrSeparatesTheHostConditions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		stderr string
		want   systemd.FailureKind
	}{
		{"System has not been booted with systemd as init system (PID 1). Can't operate.",
			systemd.FailureRestricted},
		{"Failed to connect to bus: No such file or directory", systemd.FailureRestricted},
		{"Access denied", systemd.FailurePermission},
		{"permission denied while connecting to the bus", systemd.FailurePermission},
		{"Authentication is required to read this unit", systemd.FailurePermission},
		{"Unit nginx.service could not be found.", systemd.FailureExit},
	}
	for _, testCase := range cases {
		if got := classifyStderr(testCase.stderr); got != testCase.want {
			t.Errorf("classifyStderr(%q) = %q, want %q", testCase.stderr, got, testCase.want)
		}
	}
}

// TestSanitizeBoundsAndFlattensDiagnostics proves untrusted stderr cannot fill a log line.
func TestSanitizeBoundsAndFlattensDiagnostics(t *testing.T) {
	t.Parallel()

	noisy := "error:\n\tline one\n\tline two\n" + strings.Repeat("x", maxStderrBytes*2)
	sanitized := sanitize(noisy)
	if len(sanitized) > maxStderrBytes {
		t.Errorf("sanitize kept %d bytes, want at most %d", len(sanitized), maxStderrBytes)
	}
	if containsAny(sanitized, '\n', '\t') {
		t.Errorf("sanitize kept a line break: %q", sanitized)
	}
	if sanitize("   ") != "" {
		t.Error("sanitize did not treat whitespace-only output as empty")
	}
}

// TestBoundedWriterKeepsAtMostTheLimit proves one verbose command cannot exhaust memory.
func TestBoundedWriterKeepsAtMostTheLimit(t *testing.T) {
	t.Parallel()

	var builder strings.Builder
	writer := &boundedWriter{target: &builder, limit: 4}
	if n, err := writer.Write([]byte("abcdefgh")); n != 8 || err != nil {
		t.Fatalf("Write returned %d, %v", n, err)
	}
	if builder.String() != "abcd" {
		t.Errorf("kept %q, want %q", builder.String(), "abcd")
	}
}

// containsAny reports whether value contains any of the runes.
func containsAny(value string, runes ...rune) bool {
	for _, candidate := range runes {
		for _, char := range value {
			if char == candidate {
				return true
			}
		}
	}
	return false
}
