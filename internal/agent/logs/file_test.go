package logs_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	agentlogs "github.com/sagehou/FleetOps/internal/agent/logs"
)

// TestFileSourceReadsTheRegisteredTail proves a registered relative file is read inside its
// root and the result is bounded by the request.
func TestFileSourceReadsTheRegisteredTail(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "nginx"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	path := filepath.Join(root, "nginx", "access.log")
	if err := os.WriteFile(path, []byte("one\ntwo\nthree\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	source, err := agentlogs.NewFileSource(root)
	if err != nil {
		t.Fatalf("new source: %v", err)
	}
	var lines []string
	err = source.Read(context.Background(), adapters.LogReadRequest{
		Source:   adapters.LogSourceFile,
		Target:   "nginx/access.log",
		Lines:    2,
		MaxBytes: 1 << 20,
	}, func(line adapters.LogReadLine) error {
		lines = append(lines, line.Message)
		return nil
	})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if strings.Join(lines, ",") != "two,three" {
		t.Errorf("lines = %v, want the last two bounded lines", lines)
	}
}

// TestFileSourceRejectsTraversalAndSymlink proves the two path attacks the acceptance
// criteria name are refused before a read.
func TestFileSourceRejectsTraversalAndSymlink(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.log")
	if err := os.WriteFile(outside, []byte("secret\n"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link.log")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	source, err := agentlogs.NewFileSource(root)
	if err != nil {
		t.Fatalf("new source: %v", err)
	}
	cases := []string{"../secret.log", "/etc/passwd", "link.log"}
	for _, target := range cases {
		err := source.Read(context.Background(), adapters.LogReadRequest{
			Source: adapters.LogSourceFile, Target: target, Lines: 10, MaxBytes: 1 << 20,
		}, func(adapters.LogReadLine) error { return nil })
		if !errors.Is(err, adapters.ErrDenied) {
			t.Errorf("target %q error = %v, want ErrDenied", target, err)
		}
	}
}

// TestFileSourceFollowStopsOnCancellation proves a followed file watches without an
// unbounded sleep that ignores shutdown.
func TestFileSourceFollowStopsOnCancellation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.log"), []byte("old\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	source, err := agentlogs.NewFileSource(root)
	if err != nil {
		t.Fatalf("new source: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err = source.Read(ctx, adapters.LogReadRequest{
		Source: adapters.LogSourceFile, Target: "app.log", Lines: 10, Follow: true, MaxBytes: 1 << 20,
	}, func(adapters.LogReadLine) error { return nil })
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want the context deadline", err)
	}
}

// TestMultiSourceRoutesAndRefusesAnAbsentAdapter proves a request cannot silently fall
// through to the wrong source.
func TestMultiSourceRoutesAndRefusesAnAbsentAdapter(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeLogSource{Lines: []adapters.LogReadLine{{Stream: adapters.LogStreamStdout, Message: "docker"}}}
	multi := agentlogs.MultiSource{Docker: docker}
	var got []string
	if err := multi.Read(context.Background(), adapters.LogReadRequest{Source: adapters.LogSourceDocker},
		func(line adapters.LogReadLine) error { got = append(got, line.Message); return nil }); err != nil {
		t.Fatalf("docker route: %v", err)
	}
	if len(got) != 1 || got[0] != "docker" {
		t.Errorf("docker lines = %v", got)
	}
	if err := multi.Read(context.Background(), adapters.LogReadRequest{Source: adapters.LogSourceJournal},
		func(adapters.LogReadLine) error { return nil }); !errors.Is(err, adapters.ErrCapabilityUnavailable) {
		t.Errorf("missing journal error = %v, want ErrCapabilityUnavailable", err)
	}
}
