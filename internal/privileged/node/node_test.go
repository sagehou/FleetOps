package node_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/docker"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/host/systemd"
	"github.com/sagehou/FleetOps/internal/privileged/helper"
	"github.com/sagehou/FleetOps/internal/privileged/node"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
)

// recordingRunner records every fixed argv the systemd adapter builds.
type recordingRunner struct {
	mu     sync.Mutex
	argvs  [][]string
	output []byte
	err    error
}

// Run implements systemd.Runner.
func (r *recordingRunner) Run(_ context.Context, argv []string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.argvs = append(r.argvs, append([]string(nil), argv...))
	return r.output, r.err
}

// Argvs returns the recorded argument lists.
func (r *recordingRunner) Argvs() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]string(nil), r.argvs...)
}

// unitOperation returns the catalogue entry for one unit verb.
func unitOperation(t *testing.T, verb string) protocol.Operation {
	t.Helper()
	operation, ok := protocol.OperationFor("systemd.unit." + verb)
	if !ok {
		t.Fatalf("no catalogue operation for %s", verb)
	}
	return operation
}

// TestNodeRunsOneFixedArgvPerUnitVerb proves the helper path ends in a fixed argv with no
// shell and no concatenation: the only variable part is the validated unit name after `--`.
func TestNodeRunsOneFixedArgvPerUnitVerb(t *testing.T) {
	runner := &recordingRunner{}
	units, err := systemd.NewLifecycle(systemd.Config{
		Runner:     runner,
		Patterns:   []string{"nginx.*"},
		RuntimeDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("build the unit adapter: %v", err)
	}
	host, err := node.New(node.Config{Units: units})
	if err != nil {
		t.Fatalf("build the host: %v", err)
	}
	ctx := context.Background()
	for _, verb := range []string{"start", "stop", "restart"} {
		if err := host.Execute(ctx, unitOperation(t, verb), "nginx.service"); err != nil {
			t.Fatalf("%s: %v", verb, err)
		}
	}
	want := [][]string{
		{"start", "--no-ask-password", "--", "nginx.service"},
		{"stop", "--no-ask-password", "--", "nginx.service"},
		{"restart", "--no-ask-password", "--", "nginx.service"},
	}
	got := runner.Argvs()
	if len(got) != len(want) {
		t.Fatalf("recorded %d argvs, want %d: %v", len(got), len(want), got)
	}
	for index := range want {
		if strings.Join(got[index], "\x00") != strings.Join(want[index], "\x00") {
			t.Fatalf("argv %d = %q, want %q", index, got[index], want[index])
		}
	}
}

// TestNodeRefusesAnUnregisteredUnitBeforeAnyArgv proves the adapter scope is applied even
// after the helper's own policy.
func TestNodeRefusesAnUnregisteredUnitBeforeAnyArgv(t *testing.T) {
	runner := &recordingRunner{}
	units, err := systemd.NewLifecycle(systemd.Config{
		Runner:     runner,
		Patterns:   []string{"nginx.*"},
		RuntimeDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("build the unit adapter: %v", err)
	}
	host, err := node.New(node.Config{Units: units})
	if err != nil {
		t.Fatalf("build the host: %v", err)
	}
	err = host.Execute(context.Background(), unitOperation(t, "restart"), "postgres.service")
	if !errors.Is(err, protocol.ErrTargetNotAllowed) {
		t.Fatalf("error = %v, want target not allowed", err)
	}
	err = host.Execute(context.Background(), unitOperation(t, "restart"), "nginx.service; reboot")
	if err == nil {
		t.Fatal("an injected unit name was accepted")
	}
	if len(runner.Argvs()) != 0 {
		t.Fatalf("the runner was invoked: %v", runner.Argvs())
	}
}

// TestNodeObservesAContainerThroughTheEngine proves the helper resolves the name itself rather
// than trusting the caller.
func TestNodeObservesAContainerThroughTheEngine(t *testing.T) {
	fake := &adapters.FakeDocker{
		Containers: []adapters.ContainerState{{ID: "abc123", Name: "app-web", Status: "running"}},
	}
	host, err := node.New(node.Config{Containers: fake, Docker: fake})
	if err != nil {
		t.Fatalf("build the host: %v", err)
	}
	name, err := host.Observe(context.Background(), protocol.TargetKindContainer, "abc123")
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	if name != "app-web" {
		t.Fatalf("name = %q", name)
	}
	if _, err := host.Observe(context.Background(), protocol.TargetKindContainer, "missing"); !errors.Is(err, protocol.ErrTargetNotFound) {
		t.Fatalf("missing container error = %v", err)
	}
}

// TestNodeMapsAdapterFailuresOntoTheHelperVocabulary keeps definite and uncertain apart.
func TestNodeMapsAdapterFailuresOntoTheHelperVocabulary(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want error
	}{
		{"uncertain", adapters.ErrOperationUncertain, helper.ErrHostUncertain},
		{"permission", adapters.ErrPermissionDenied, helper.ErrHostPermissionDenied},
		{"target", adapters.ErrTargetNotFound, protocol.ErrTargetNotFound},
		{"denied", adapters.ErrDenied, protocol.ErrTargetNotAllowed},
		{"capability", adapters.ErrCapabilityUnavailable, protocol.ErrCapabilityUnavailable},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			fake := &adapters.FakeDocker{
				Containers:   []adapters.ContainerState{{ID: "abc123", Name: "app-web"}},
				LifecycleErr: testCase.err,
			}
			host, err := node.New(node.Config{Containers: fake, Docker: fake})
			if err != nil {
				t.Fatalf("build the host: %v", err)
			}
			operation, _ := protocol.OperationFor(domain.OperationDockerRestart)
			err = host.Execute(context.Background(), operation, "abc123")
			if !errors.Is(err, testCase.want) {
				t.Fatalf("error = %v, want %v", err, testCase.want)
			}
		})
	}
}

// TestNodeUsesOnlyFixedEngineEndpoints proves the container path issues exactly the lifecyle
// POST the Engine API defines, and nothing else.
func TestNodeUsesOnlyFixedEngineEndpoints(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		mu.Lock()
		calls = append(calls, request.Method+" "+request.URL.Path)
		mu.Unlock()
		writer.Header().Set("Content-Type", "application/json")
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/v1.44/version":
			_, _ = writer.Write([]byte(`{"Version":"27.3.1","ApiVersion":"1.44","Os":"linux","Arch":"amd64"}`))
		case request.Method == http.MethodGet && request.URL.Path == "/v1.44/containers/json":
			_, _ = writer.Write([]byte(`[{"Id":"abc123","Names":["/app-web"],"State":"running","Status":"Up"}]`))
		case request.Method == http.MethodGet && request.URL.Path == "/v1.44/containers/abc123/json":
			_, _ = writer.Write([]byte(`{"Id":"abc123","Name":"/app-web","State":{"Status":"running"},` +
				`"Config":{"Image":"nginx:1"},"Image":"sha256:abc"}`))
		case request.Method == http.MethodPost && request.URL.Path == "/v1.44/containers/abc123/restart":
			writer.WriteHeader(http.StatusNoContent)
		default:
			writer.WriteHeader(http.StatusTeapot)
		}
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse the server URL: %v", err)
	}
	client, err := docker.New(docker.Config{
		Transport: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
			request.URL.Scheme = "http"
			request.URL.Host = parsed.Host
			return http.DefaultClient.Do(request)
		}),
	})
	if err != nil {
		t.Fatalf("build the Engine client: %v", err)
	}
	lifecycle, err := docker.NewLifecycleWithClient(client)
	if err != nil {
		t.Fatalf("build the lifecycle adapter: %v", err)
	}
	runtime, err := docker.NewRuntimeWithClient(client)
	if err != nil {
		t.Fatalf("build the runtime adapter: %v", err)
	}
	host, err := node.New(node.Config{Containers: lifecycle, Docker: runtime})
	if err != nil {
		t.Fatalf("build the host: %v", err)
	}
	name, err := host.Observe(context.Background(), protocol.TargetKindContainer, "abc123")
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	if name != "app-web" {
		t.Fatalf("name = %q", name)
	}
	operation, _ := protocol.OperationFor(domain.OperationDockerRestart)
	if err := host.Execute(context.Background(), operation, "abc123"); err != nil {
		t.Fatalf("execute: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{
		"GET /v1.44/version",
		"GET /v1.44/containers/json",
		"GET /v1.44/containers/abc123/json",
		"POST /v1.44/containers/abc123/restart",
	}
	if fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Fatalf("Engine calls = %v, want %v", calls, want)
	}
}

// roundTripperFunc adapts a function into an http.RoundTripper.
type roundTripperFunc func(*http.Request) (*http.Response, error)

// RoundTrip implements http.RoundTripper.
func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }
