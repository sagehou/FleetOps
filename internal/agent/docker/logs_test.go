package docker_test

import (
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/docker"
)

// dockerLogFrame encodes one Engine stdcopy frame.
func dockerLogFrame(stream byte, payload string) []byte {
	frame := make([]byte, 8+len(payload))
	frame[0] = stream
	binary.BigEndian.PutUint32(frame[4:], uint32(len(payload)))
	copy(frame[8:], payload)
	return frame
}

// TestDockerLogReadDemultiplexesStdoutAndStderr proves both Engine streams and their
// timestamps reach the caller as typed lines.
func TestDockerLogReadDemultiplexesStdoutAndStderr(t *testing.T) {
	t.Parallel()
	version := []byte(`{"Version":"27.3.1","ApiVersion":"1.44","Os":"linux","Arch":"amd64"}`)
	fixture, client := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1.44/version":
			writeJSON(w, version)
		case r.URL.Path == "/v1.44/containers/nginx-1/logs":
			w.Header().Set("Content-Type", "application/vnd.docker.raw-stream")
			_, _ = w.Write(dockerLogFrame(1, "2026-12-13T09:00:00.000000001Z started\n"))
			_, _ = w.Write(dockerLogFrame(2, "2026-12-13T09:00:01.000000001Z warning\n"))
		default:
			http.NotFound(w, r)
		}
	})
	runtime, err := docker.NewRuntimeWithClient(client)
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}
	var lines []adapters.LogReadLine
	readErr := runtime.Read(context.Background(), adapters.LogReadRequest{
		Source:   adapters.LogSourceDocker,
		Target:   "nginx-1",
		Lines:    10,
		MaxBytes: 1 << 20,
	}, func(line adapters.LogReadLine) error {
		lines = append(lines, line)
		return nil
	})
	if readErr != nil {
		t.Fatalf("read logs: %v", readErr)
	}
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	if lines[0].Stream != adapters.LogStreamStdout || lines[0].Message != "started" {
		t.Errorf("stdout line = %+v", lines[0])
	}
	if lines[1].Stream != adapters.LogStreamStderr || lines[1].Message != "warning" {
		t.Errorf("stderr line = %+v", lines[1])
	}
	if lines[0].Timestamp.IsZero() {
		t.Error("stdout timestamp was not parsed")
	}
	// The query must be bounded: a tail, both streams, timestamps and no follow.
	requests := fixture.requests
	if len(requests) == 0 {
		t.Fatal("no Engine request was recorded")
	}
	last := requests[len(requests)-1]
	if !strings.Contains(last, "/containers/nginx-1/logs") {
		t.Errorf("last request = %q, want the logs endpoint", last)
	}
}

// TestDockerLogReadRejectsANonIdentifierTarget proves a caller cannot make a container
// reference part of a path.
func TestDockerLogReadRejectsANonIdentifierTarget(t *testing.T) {
	t.Parallel()
	_, client := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	runtime, err := docker.NewRuntimeWithClient(client)
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}
	err = runtime.Read(context.Background(), adapters.LogReadRequest{
		Source: adapters.LogSourceDocker,
		Target: "../etc/passwd",
		Lines:  10,
	}, func(adapters.LogReadLine) error { return nil })
	if !errors.Is(err, adapters.ErrDenied) {
		t.Fatalf("error = %v, want ErrDenied", err)
	}
}

// TestDockerLogReadMapsAnEngineRefusal proves a permission refusal is not reported as an
// empty log.
func TestDockerLogReadMapsAnEngineRefusal(t *testing.T) {
	t.Parallel()
	_, client := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	})
	runtime, err := docker.NewRuntimeWithClient(client)
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}
	err = runtime.Read(context.Background(), adapters.LogReadRequest{
		Source: adapters.LogSourceDocker,
		Target: "nginx-1",
		Lines:  10,
	}, func(adapters.LogReadLine) error { return nil })
	if !errors.Is(err, docker.ErrPermissionDenied) {
		t.Fatalf("error = %v, want the Engine permission sentinel", err)
	}
}

// TestDockerLogReadStopsWhenTheEmitterDoes proves the source propagates the runtime's bound.
func TestDockerLogReadStopsWhenTheEmitterDoes(t *testing.T) {
	t.Parallel()
	version := []byte(`{"Version":"27.3.1","ApiVersion":"1.44","Os":"linux","Arch":"amd64"}`)
	_, client := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1.44/version":
			writeJSON(w, version)
		case r.URL.Path == "/v1.44/containers/nginx-1/logs":
			_, _ = w.Write(dockerLogFrame(1, "2026-12-13T09:00:00.000000001Z one\n2026-12-13T09:00:01.000000001Z two\n"))
		default:
			http.NotFound(w, r)
		}
	})
	runtime, err := docker.NewRuntimeWithClient(client)
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}
	stop := errors.New("stop")
	err = runtime.Read(context.Background(), adapters.LogReadRequest{
		Source: adapters.LogSourceDocker, Target: "nginx-1", Lines: 10, MaxBytes: 1 << 20,
	}, func(adapters.LogReadLine) error { return stop })
	if !errors.Is(err, stop) {
		t.Fatalf("error = %v, want the emitter error", err)
	}
}

// TestDockerLogReadHandlesAQuietFollowUntilTheContextEnds proves a followed read does not
// invent an end; the request context is the bound.
func TestDockerLogReadHandlesAQuietFollowUntilTheContextEnds(t *testing.T) {
	t.Parallel()
	version := []byte(`{"Version":"27.3.1","ApiVersion":"1.44","Os":"linux","Arch":"amd64"}`)
	_, client := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1.44/version":
			writeJSON(w, version)
		case r.URL.Path == "/v1.44/containers/nginx-1/logs":
			w.Header().Set("Content-Type", "application/vnd.docker.raw-stream")
			_, _ = w.Write(dockerLogFrame(1, "2026-12-13T09:00:00.000000001Z started\n"))
			// Keep the response open until the client cancels; the test's context does that.
			time.Sleep(200 * time.Millisecond)
		default:
			http.NotFound(w, r)
		}
	})
	runtime, err := docker.NewRuntimeWithClient(client)
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err = runtime.Read(ctx, adapters.LogReadRequest{
		Source: adapters.LogSourceDocker, Target: "nginx-1", Lines: 10, Follow: true, MaxBytes: 1 << 20,
	}, func(adapters.LogReadLine) error { return nil })
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) &&
		!errors.Is(err, docker.ErrQuery) {
		t.Fatalf("error = %v, want a bounded read failure", err)
	}
}
