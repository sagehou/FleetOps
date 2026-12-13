package docker_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/docker"
)

// TestLifecycleUsesOnlyFixedPostEndpoints proves the mutation adapter cannot address a caller
// chosen path: the request is one POST to start/stop/restart of the validated container id.
func TestLifecycleUsesOnlyFixedPostEndpoints(t *testing.T) {
	t.Parallel()
	fixture, client := newFixtureServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	lifecycle, err := docker.NewLifecycleWithClient(client)
	if err != nil {
		t.Fatalf("build lifecycle: %v", err)
	}
	ref := adapters.ContainerRef{ID: "abc123def456"}
	if err := lifecycle.StartContainer(context.Background(), ref); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := lifecycle.StopContainer(context.Background(), ref); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := lifecycle.RestartContainer(context.Background(), ref); err != nil {
		t.Fatalf("restart: %v", err)
	}
	want := []string{
		"POST /v1.44/containers/abc123def456/start",
		"POST /v1.44/containers/abc123def456/stop",
		"POST /v1.44/containers/abc123def456/restart",
	}
	if len(fixture.requests) != len(want) {
		t.Fatalf("requests = %v, want %v", fixture.requests, want)
	}
	for index := range want {
		if fixture.requests[index] != want[index] {
			t.Errorf("request %d = %q, want %q", index, fixture.requests[index], want[index])
		}
	}
}

// TestLifecycleRejectsAnInvalidContainerID refuses a traversal or option-shaped id before any
// request is built.
func TestLifecycleRejectsAnInvalidContainerID(t *testing.T) {
	t.Parallel()
	fixture, client := newFixtureServer(t, func(_ http.ResponseWriter, r *http.Request) {
		t.Fatalf("an invalid id reached the Engine: %s", r.URL.Path)
	})
	lifecycle, err := docker.NewLifecycleWithClient(client)
	if err != nil {
		t.Fatalf("build lifecycle: %v", err)
	}
	for _, id := range []string{"", "../info", "-rm", "a/b"} {
		err := lifecycle.RestartContainer(context.Background(), adapters.ContainerRef{ID: id})
		if !errors.Is(err, adapters.ErrDenied) {
			t.Errorf("id %q: err = %v, want ErrDenied", id, err)
		}
	}
	if len(fixture.requests) != 0 {
		t.Fatalf("requests = %v, want none", fixture.requests)
	}
}

// TestLifecycleClassifiesEngineOutcomes maps the Engine's statuses onto the adapter vocabulary.
func TestLifecycleClassifiesEngineOutcomes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		status int
		want   error
	}{
		{"already in state", http.StatusNotModified, nil},
		{"not found", http.StatusNotFound, adapters.ErrTargetNotFound},
		{"refused", http.StatusConflict, adapters.ErrOperationRejected},
		{"server failure", http.StatusInternalServerError, adapters.ErrOperationUncertain},
		{"permission", http.StatusForbidden, adapters.ErrPermissionDenied},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, client := newFixtureServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(testCase.status)
			})
			lifecycle, err := docker.NewLifecycleWithClient(client)
			if err != nil {
				t.Fatalf("build lifecycle: %v", err)
			}
			err = lifecycle.RestartContainer(context.Background(), adapters.ContainerRef{ID: "abc123def456"})
			if testCase.want == nil {
				if err != nil {
					t.Fatalf("err = %v, want success", err)
				}
				return
			}
			if !errors.Is(err, testCase.want) {
				t.Fatalf("err = %v, want %v", err, testCase.want)
			}
		})
	}
}
