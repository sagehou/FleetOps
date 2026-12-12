package integration

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/process"
	"github.com/sagehou/FleetOps/internal/harness/topology"
)

// startEchoServer starts a small HTTP service the fault proxy can sit in front
// of, so a network-fault case has a real peer without depending on a feature
// module that is not merged yet.
func startEchoServer(t *testing.T) string {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"path":%q,"method":%q}`, r.URL.Path, r.Method)
	}))
	t.Cleanup(server.Close)

	return server.URL
}

// httpProbe is a minimal client used by network-fault cases.
type httpProbe struct {
	base string
}

func newHTTPProbe(base string) *httpProbe {
	return &httpProbe{base: base}
}

// probeClient is the client the network-fault cases use.
//
// Keep-alive is disabled on purpose. When a proxy resets an already-pooled
// connection, net/http silently retries the request on a fresh connection and
// the caller sees success, which would hide the injected fault. With a new
// connection per request, a reset is unambiguous.
func probeClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}
}

// get performs one GET and returns the status code.
func (p *httpProbe) get(ctx context.Context, path string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+path, nil)
	if err != nil {
		return 0, err
	}

	resp, err := probeClient().Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	_, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if readErr != nil {
		// A truncated body is a transport failure, not an HTTP status.
		return 0, readErr
	}

	return resp.StatusCode, nil
}

// binariesDir reports the directory holding the built binaries, if the run
// provided one.
func binariesDir() string {
	return os.Getenv("FLEETOPS_HARNESS_BINARIES")
}

// startProcessTopology starts a topology with the real binaries and registers
// cleanup.
func startProcessTopology(ctx context.Context, t *testing.T, binaries string) *topology.Topology {
	t.Helper()

	return startTopology(ctx, t, topology.Options{
		BinariesDir:   binaries,
		StartBinaries: true,
	})
}

// supervisorAdapter adapts the process supervisor to the fault injector's narrow
// restarter interface, so the injector does not depend on the process package.
type supervisorAdapter struct {
	supervisor *process.Supervisor
}

// Name reports the supervised component name.
func (a supervisorAdapter) Name() string { return a.supervisor.Name() }

// Restart restarts the supervised component, gracefully or by crash.
func (a supervisorAdapter) Restart(ctx context.Context, hard bool) error {
	return a.supervisor.Restart(ctx, hard)
}

// Alive reports whether the supervised component is running.
func (a supervisorAdapter) Alive() bool { return a.supervisor.Alive() }

// Starts reports how many times the component has been started.
func (a supervisorAdapter) Starts() int { return a.supervisor.Starts() }
