package docker_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/docker"
)

// fixtureServer serves canned Engine responses over an httptest server.
//
// The Engine API is HTTP over a unix socket; a test replaces only the transport, so the
// request path, query encoding, status handling and JSON decoding under test are the same
// code that runs against a real daemon. No test in this package needs Docker installed.
type fixtureServer struct {
	server   *httptest.Server
	requests []string
	handler  func(w http.ResponseWriter, r *http.Request)
}

// newFixtureServer starts a server and returns a client pointed at it.
func newFixtureServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (*fixtureServer, *docker.Client) {
	t.Helper()

	fixture := &fixtureServer{handler: handler}
	fixture.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.requests = append(fixture.requests, r.Method+" "+r.URL.Path)
		fixture.handler(w, r)
	}))
	t.Cleanup(fixture.server.Close)

	client, err := docker.New(docker.Config{
		Transport: fixture.server.Client().Transport,
		// The pinned version is part of the request path, so the test asserts on the
		// real prefix rather than a test-only one.
		APIVersion: "1.44",
		Now:        func() time.Time { return time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}
	// The fixture server's transport dials its own address, so the placeholder host in the
	// request URL is replaced rather than ignored by a unix dialer.
	client, err = docker.New(docker.Config{
		Transport:  rewriteTransport{base: fixture.server.Client().Transport, target: fixture.server.URL},
		APIVersion: "1.44",
		Now:        func() time.Time { return time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("build rewriting client: %v", err)
	}
	return fixture, client
}

// rewriteTransport points a request at the fixture server.
//
// The client builds requests against a placeholder host because production dials a unix
// socket. Redirecting the URL here keeps that production shape intact instead of adding a
// test-only base-URL option to the client.
type rewriteTransport struct {
	base   http.RoundTripper
	target string
}

func (t rewriteTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	rewritten := request.Clone(request.Context())
	url := *request.URL
	url.Scheme = "http"
	url.Host = strings.TrimPrefix(t.target, "http://")
	rewritten.URL = &url
	return t.base.RoundTrip(rewritten)
}

// readFixture reads a recorded Engine response.
func readFixture(t *testing.T, name string) []byte {
	t.Helper()

	path := filepath.Join("testdata", name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return raw
}

// TestListContainersParsesRealInspectShape decodes a recorded `docker inspect` document and
// asserts every field #17 must collect, including the ones that are easy to lose.
func TestListContainersParsesRealInspectShape(t *testing.T) {
	t.Parallel()

	version := readFixture(t, "version.json")
	info := readFixture(t, "info.json")
	list := readFixture(t, "containers.json")
	inspectWeb := readFixture(t, "inspect_web.json")
	inspectDB := readFixture(t, "inspect_db.json")

	_, client := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1.44/version":
			writeJSON(w, version)
		case r.URL.Path == "/v1.44/info":
			writeJSON(w, info)
		case r.URL.Path == "/v1.44/containers/json":
			writeJSON(w, list)
		case strings.HasPrefix(r.URL.Path, "/v1.44/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1.44/containers/"), "/json")
			switch {
			case strings.HasPrefix(id, "aaa"):
				writeJSON(w, inspectWeb)
			case strings.HasPrefix(id, "bbb"):
				writeJSON(w, inspectDB)
			default:
				http.NotFound(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	})

	runtime, err := docker.NewRuntimeWithClient(client)
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}
	containers, err := runtime.ListContainers(context.Background())
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(containers) != 2 {
		t.Fatalf("containers = %d, want 2", len(containers))
	}

	web := containers[0]
	if web.ID != "aaa111" {
		t.Errorf("id = %q, want aaa111", web.ID)
	}
	if web.Name != "shop-web-1" {
		t.Errorf("name = %q, want shop-web-1", web.Name)
	}
	if web.Image != "nginx:1.27" {
		t.Errorf("image = %q, want nginx:1.27", web.Image)
	}
	if web.ImageDigest != "sha256:1111111111111111111111111111111111111111111111111111111111111111" {
		t.Errorf("digest = %q", web.ImageDigest)
	}
	if web.Status != "running" {
		t.Errorf("status = %q, want running", web.Status)
	}
	if web.Health != "healthy" {
		t.Errorf("health = %q, want healthy", web.Health)
	}
	if web.ComposeProject != "shop" || web.ComposeService != "web" {
		t.Errorf("compose = %q/%q, want shop/web", web.ComposeProject, web.ComposeService)
	}
	if web.ComposeWorkingDir != "/srv/shop" {
		t.Errorf("working dir = %q, want /srv/shop", web.ComposeWorkingDir)
	}
	wantFiles := []string{"/srv/shop/compose.yaml", "/srv/shop/compose.override.yaml"}
	if !reflect.DeepEqual(web.ComposeConfigFiles, wantFiles) {
		t.Errorf("config files = %v, want %v", web.ComposeConfigFiles, wantFiles)
	}
	if len(web.Ports) != 1 || web.Ports[0] != "8080:80/tcp" {
		t.Errorf("ports = %v, want 8080:80/tcp", web.Ports)
	}
	if web.Limits.MemoryBytes != 536870912 {
		t.Errorf("memory limit = %d, want 536870912", web.Limits.MemoryBytes)
	}
	if web.Limits.NanoCPUs != 500000000 {
		t.Errorf("nano cpus = %d, want 500000000", web.Limits.NanoCPUs)
	}
	if web.Limits.PidsLimit == nil || *web.Limits.PidsLimit != 100 {
		t.Errorf("pids limit = %v, want 100", web.Limits.PidsLimit)
	}
	// Three mounts, sorted by destination. The secrets mount is reported as metadata only:
	// its destination and read-only flag are visible, its content never is.
	if len(web.Mounts) != 3 {
		t.Fatalf("mounts = %+v, want 3", web.Mounts)
	}
	if web.Mounts[0].Destination != "/run/secrets/app_env" || !web.Mounts[0].ReadOnly {
		t.Errorf("mount 0 = %+v, want the read-only secrets mount", web.Mounts[0])
	}
	if web.Mounts[1].Destination != "/usr/share/nginx/html" || web.Mounts[1].ReadOnly {
		t.Errorf("mount 1 = %+v, want the read-write html bind", web.Mounts[1])
	}
	if web.Mounts[2].Type != "volume" || web.Mounts[2].Name != "shop_cache" {
		t.Errorf("mount 2 = %+v, want the named volume", web.Mounts[2])
	}

	// The second container has no health check and no Compose labels, so the fields must be
	// empty rather than a fabricated "none" or an inherited project.
	db := containers[1]
	if db.Health != "" {
		t.Errorf("health = %q, want empty for a container without a health check", db.Health)
	}
	if db.ComposeProject != "" || db.ComposeService != "" {
		t.Errorf("compose = %q/%q, want empty for a standalone container", db.ComposeProject, db.ComposeService)
	}
	if len(db.Ports) != 0 {
		t.Errorf("ports = %v, want none because the port is unpublished", db.Ports)
	}
}

// TestSensitiveFieldsAreNeverCollected is the acceptance criterion "sensitive fields never
// reach the API or a log" as an executable check.
//
// The fixtures contain a real `Config.Env` array, a Compose `.env` reference and a secrets
// mount. None of those values may appear in the collected state, because the adapter's
// decode structs do not have fields that could carry them.
func TestSensitiveFieldsAreNeverCollected(t *testing.T) {
	t.Parallel()

	version := readFixture(t, "version.json")
	info := readFixture(t, "info.json")
	list := readFixture(t, "containers.json")
	inspectWeb := readFixture(t, "inspect_web.json")
	inspectDB := readFixture(t, "inspect_db.json")

	_, client := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1.44/version":
			writeJSON(w, version)
		case r.URL.Path == "/v1.44/info":
			writeJSON(w, info)
		case r.URL.Path == "/v1.44/containers/json":
			writeJSON(w, list)
		default:
			if strings.HasPrefix(r.URL.Path, "/v1.44/containers/") && strings.HasSuffix(r.URL.Path, "/json") {
				if strings.Contains(r.URL.Path, "aaa") {
					writeJSON(w, inspectWeb)
					return
				}
				writeJSON(w, inspectDB)
				return
			}
			http.NotFound(w, r)
		}
	})

	runtime, err := docker.NewRuntimeWithClient(client)
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}
	containers, err := runtime.ListContainers(context.Background())
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}

	// The secrets the fixtures contain. Each one is a value the Engine really returns from
	// inspect, so a decode struct that grew a field would surface it here.
	secrets := []string{
		"DB_PASSWORD",
		"s3cr3t-database-password",
		"STRIPE_API_KEY",
		"sk_live_do_not_collect",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"/srv/shop/.env",
		"/run/secrets/db_password",
	}
	encoded, err := json.Marshal(containers)
	if err != nil {
		t.Fatalf("encode containers: %v", err)
	}
	serialized := string(encoded)
	for _, secret := range secrets {
		if strings.Contains(serialized, secret) {
			t.Errorf("collected state contains %q; a sensitive field reached inventory", secret)
		}
	}

	// The mount source path is also withheld: it discloses the host layout and is not
	// needed to identify the mount.
	if strings.Contains(serialized, "/home/deploy/shop") {
		t.Error("collected state contains a bind-mount source path")
	}
	if strings.Contains(serialized, "Source") {
		t.Error("collected state serialises a Source field")
	}
}

// TestUnavailableStatesAreDistinct is the acceptance criterion "Docker unavailable,
// insufficient permission and incompatible version are stated explicitly".
//
// The three deployment states must be distinguishable, because they call for different
// action: nothing, fix the service account, or accept the restriction.
func TestUnavailableStatesAreDistinct(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		handler   func(w http.ResponseWriter, r *http.Request)
		transport http.RoundTripper
		wantErr   error
		wantState string
	}{
		{
			name: "docker not installed",
			// A host without Docker has no socket, so the dial itself fails.
			transport: dialFailure{"dial unix /var/run/docker.sock: connect: no such file or directory"},
			wantErr:   docker.ErrNotInstalled,
			wantState: docker.StateNotInstalled,
		},
		{
			name: "socket present but unreadable",
			// The socket exists and the kernel refuses the open: the service-account case.
			transport: dialFailure{"dial unix /var/run/docker.sock: connect: permission denied"},
			wantErr:   docker.ErrPermissionDenied,
			wantState: docker.StatePermissionDenied,
		},
		{
			name: "permission denied by the engine",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
			wantErr:   docker.ErrPermissionDenied,
			wantState: docker.StatePermissionDenied,
		},
		{
			name: "restricted by a socket proxy",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
			},
			wantErr:   docker.ErrRestricted,
			wantState: docker.StateRestricted,
		},
		{
			name: "proxy answers without an API version",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, []byte(`{"message":"read-only proxy"}`))
			},
			wantErr:   docker.ErrRestricted,
			wantState: docker.StateRestricted,
		},
		{
			name: "unsupported engine api version",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, []byte(`{"Version":"19.03.0","ApiVersion":"2.0","Os":"linux"}`))
			},
			wantErr:   docker.ErrUnsupportedAPI,
			wantState: docker.StateUnsupported,
		},
		{
			name: "daemon error",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			wantErr:   docker.ErrQuery,
			wantState: docker.StateQueryFailed,
		},
		{
			name: "available",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, readFixture(t, "version.json"))
			},
			wantState: docker.StateAvailable,
		},
	}

	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var client *docker.Client
			if testCase.transport != nil {
				var err error
				client, err = docker.New(docker.Config{Transport: testCase.transport, APIVersion: "1.44"})
				if err != nil {
					t.Fatalf("build client: %v", err)
				}
			} else {
				_, client = newFixtureServer(t, testCase.handler)
			}

			runtime, err := docker.NewRuntimeWithClient(client)
			if err != nil {
				t.Fatalf("build runtime: %v", err)
			}
			info, infoErr := runtime.Info(context.Background())
			if testCase.wantErr == nil {
				if infoErr != nil {
					t.Fatalf("unexpected error: %v", infoErr)
				}
			} else {
				if !errors.Is(infoErr, testCase.wantErr) {
					t.Fatalf("error = %v, want %v", infoErr, testCase.wantErr)
				}
				// A failed probe still reports its state, so health can name the reason.
				if info.State != testCase.wantState {
					t.Errorf("state = %q, want %q", info.State, testCase.wantState)
				}
			}
			if testCase.wantState == docker.StateAvailable && info.State != docker.StateAvailable {
				t.Errorf("state = %q, want %q", info.State, docker.StateAvailable)
			}
		})
	}
}

// dialFailure is a transport that always fails at the dial stage.
//
// It stands in for the kernel refusing or missing a unix socket, which is exactly what a
// host without Docker and a host with an unreadable socket produce. Using it keeps the
// three-state distinction testable without a daemon or a privileged account.
type dialFailure struct {
	message string
}

func (d dialFailure) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, &net.OpError{
		Op:   "dial",
		Net:  "unix",
		Addr: &net.UnixAddr{Name: "/var/run/docker.sock", Net: "unix"},
		Err:  errors.New(d.message),
	}
}

// TestNotInstalledIsDistinguishableFromPermissionDenied pins the three deployment states
// against the adapter taxonomy, which is what a collector actually branches on.
func TestNotInstalledIsDistinguishableFromPermissionDenied(t *testing.T) {
	t.Parallel()

	// "Not installed" is an unavailable capability: a normal host with nothing to fix.
	if !errors.Is(docker.ErrNotInstalled, adapters.ErrCapabilityUnavailable) {
		t.Error("ErrNotInstalled must classify as an unavailable capability")
	}
	// "Permission denied" is a denial, not an absence: it needs an operator.
	if !errors.Is(docker.ErrPermissionDenied, adapters.ErrPermissionDenied) {
		t.Error("ErrPermissionDenied must classify as a permission denial")
	}
	if errors.Is(docker.ErrPermissionDenied, adapters.ErrCapabilityUnavailable) {
		t.Error("a permission denial must not be reported as an absent capability")
	}
	if errors.Is(docker.ErrNotInstalled, adapters.ErrPermissionDenied) {
		t.Error("an absent Docker must not be reported as a permission denial")
	}
	// A restricted deployment is its own state, not a silent absence.
	if !errors.Is(docker.ErrRestricted, adapters.ErrCapabilityUnavailable) {
		t.Error("ErrRestricted must classify as an unavailable capability")
	}
	if !errors.Is(docker.ErrUnsupportedAPI, adapters.ErrUnsupportedVersion) {
		t.Error("ErrUnsupportedAPI must classify as an unsupported version")
	}
}

// TestMalformedResponsesFailClosed checks that a proxy or a daemon returning junk produces a
// classified error rather than a partially populated container.
func TestMalformedResponsesFailClosed(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"truncated json":   `{"Id":"aaa","Names":["/web"]`,
		"not an object":    `["unexpected"]`,
		"empty body":       ``,
		"wrong field type": `{"Id":42,"Names":"web"}`,
	}

	for name, body := range cases {
		body := body
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, client := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1.44/version" {
					writeJSON(w, []byte(`{"Version":"27.0.0","ApiVersion":"1.44","Os":"linux"}`))
					return
				}
				if r.URL.Path == "/v1.44/info" {
					writeJSON(w, []byte(`{"ServerVersion":"27.0.0","Containers":0}`))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, body)
			})
			runtime, err := docker.NewRuntimeWithClient(client)
			if err != nil {
				t.Fatalf("build runtime: %v", err)
			}
			containers, err := runtime.ListContainers(context.Background())
			if err == nil {
				t.Fatalf("expected an error, got %d containers", len(containers))
			}
			if !errors.Is(err, adapters.ErrQueryFailed) {
				t.Errorf("error = %v, want a classified query failure", err)
			}
		})
	}
}

// TestVersionReportsPinnedAPIVersion proves the version probe returns the negotiated value.
func TestVersionReportsPinnedAPIVersion(t *testing.T) {
	t.Parallel()

	_, client := newFixtureServer(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, readFixture(t, "version.json"))
	})
	runtime, err := docker.NewRuntimeWithClient(client)
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}
	version, err := runtime.Version(context.Background())
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if version != "1.44" {
		t.Errorf("version = %q, want 1.44", version)
	}
}

// TestRequestsAreReadOnly pins the "discovery never modifies a container" criterion at the
// wire level: every request the adapter issues is a GET, and none names a mutating endpoint.
func TestRequestsAreReadOnly(t *testing.T) {
	t.Parallel()

	version := readFixture(t, "version.json")
	info := readFixture(t, "info.json")
	list := readFixture(t, "containers.json")
	inspect := readFixture(t, "inspect_web.json")

	fixture, client := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1.44/version":
			writeJSON(w, version)
		case r.URL.Path == "/v1.44/info":
			writeJSON(w, info)
		case r.URL.Path == "/v1.44/containers/json":
			writeJSON(w, list)
		default:
			writeJSON(w, inspect)
		}
	})

	runtime, err := docker.NewRuntimeWithClient(client)
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}
	if _, err := runtime.ListContainers(context.Background()); err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(fixture.requests) == 0 {
		t.Fatal("no requests were issued; the check would pass vacuously")
	}

	mutating := []string{"/start", "/stop", "/restart", "/kill", "/pause", "/unpause",
		"/exec", "/create", "/rm", "/update", "/rename", "/attach", "/wait", "/resize"}
	for _, request := range fixture.requests {
		method, path, found := strings.Cut(request, " ")
		if !found {
			t.Fatalf("malformed recorded request %q", request)
		}
		if method != http.MethodGet {
			t.Errorf("request %q is not a GET; discovery must be read-only", request)
		}
		for _, segment := range mutating {
			if strings.Contains(path, segment) {
				t.Errorf("request %q targets a mutating endpoint", request)
			}
		}
	}
}

// TestPortMappingsSortAndDeduplicate pins deterministic output, so two collections of an
// unchanged container produce identical reports and the inventory diff stays meaningful.
func TestPortMappingsSortAndDeduplicate(t *testing.T) {
	t.Parallel()

	list := []byte(`[{
		"Id": "ccc333",
		"Names": ["/web"],
		"Image": "nginx:1.27",
		"ImageID": "sha256:333",
		"State": "running",
		"Ports": [
			{"PrivatePort": 443, "PublicPort": 8443, "Type": "tcp"},
			{"PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
			{"PrivatePort": 8080, "PublicPort": 8080, "Type": "tcp"}
		]
	}]`)
	inspect := []byte(`{"Id":"ccc333","Name":"/web","State":{"Status":"running"},
		"Config":{"Image":"nginx:1.27","Labels":{}},
		"NetworkSettings":{"Ports":{}}}`)

	_, client := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1.44/version" {
			writeJSON(w, []byte(`{"Version":"27.0.0","ApiVersion":"1.44","Os":"linux"}`))
			return
		}
		if r.URL.Path == "/v1.44/containers/json" {
			writeJSON(w, list)
			return
		}
		writeJSON(w, inspect)
	})
	runtime, err := docker.NewRuntimeWithClient(client)
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}
	containers, err := runtime.ListContainers(context.Background())
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(containers) != 1 {
		t.Fatalf("containers = %d, want 1", len(containers))
	}
	want := []string{"8080:80/tcp", "8080:8080/tcp", "8443:443/tcp"}
	if !reflect.DeepEqual(containers[0].Ports, want) {
		t.Errorf("ports = %v, want %v", containers[0].Ports, want)
	}
}

// TestClientRejectsInvalidConfiguration keeps a misconfiguration from becoming a silent
// default that reaches the wrong socket or an unpinned API version.
func TestClientRejectsInvalidConfiguration(t *testing.T) {
	t.Parallel()

	for _, version := range []string{"1", "1.", ".44", "v1.44", "1.44.1", "1.44x"} {
		if _, err := docker.New(docker.Config{APIVersion: version}); err == nil {
			t.Errorf("API version %q was accepted", version)
		}
	}
}

// TestDefaultSocketPathIsTheStandardOne pins the deployment assumption an operator reads in
// the documentation, so a change is deliberate rather than incidental.
func TestDefaultSocketPathIsTheStandardOne(t *testing.T) {
	t.Parallel()

	if docker.DefaultSocketPath != "/var/run/docker.sock" {
		t.Errorf("default socket = %q", docker.DefaultSocketPath)
	}
}

// writeJSON writes one fixture document.
func writeJSON(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}
