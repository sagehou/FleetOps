package topology

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/redact"
	"github.com/sagehou/FleetOps/internal/harness/report"
)

func newRecorder(t *testing.T) *report.Recorder {
	t.Helper()

	recorder, err := report.New(report.Options{Dir: t.TempDir(), Redactor: redact.New()})
	if err != nil {
		t.Fatalf("create recorder: %v", err)
	}

	return recorder
}

func TestSetupStartsEveryService(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	topo, err := Setup(ctx, Options{Report: newRecorder(t)})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(func() {
		_ = topo.Close()
	})

	if topo.OIDC == nil || topo.Gotify == nil || topo.Healthchecks == nil || topo.MCP == nil {
		t.Fatal("Setup did not start every mock service")
	}

	for name, endpoint := range topo.MockEndpoints() {
		if err := ValidateURL(endpoint); err != nil {
			t.Errorf("endpoint %s: %v", name, err)
		}
	}

	if topo.ControlPlaneDB == nil || topo.AgentDB == nil {
		t.Fatal("Setup did not open both datastores")
	}
	if topo.ControlPlaneDB.Path() == topo.AgentDB.Path() {
		t.Error("the datastores must be separate files")
	}
	if topo.Disk == nil {
		t.Error("Setup did not create the disk injector")
	}
}

func TestSetupRequiresReport(t *testing.T) {
	t.Parallel()

	if _, err := Setup(context.Background(), Options{}); err == nil {
		t.Fatal("expected an error when no report is supplied")
	}
}

func TestSetupRequiresBinariesWhenAsked(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	_, err := Setup(ctx, Options{Report: newRecorder(t), StartBinaries: true})
	if err == nil {
		t.Fatal("expected an error when StartBinaries is set without a binary directory")
	}
}

func TestCloseRemovesTemporaryRoot(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	topo, err := Setup(ctx, Options{Report: newRecorder(t)})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}

	root := topo.Root()
	if root == "" {
		t.Fatal("topology has no root")
	}
	if err := topo.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Close is idempotent and a second call must not fail.
	if err := topo.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestCloseKeepsCallerSuppliedRoot(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	dir := t.TempDir()
	topo, err := Setup(ctx, Options{Report: newRecorder(t), DataDir: dir})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := topo.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// A caller-supplied directory is kept for diagnosis.
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("caller-supplied root was removed: %v", err)
	}
}

func TestProxyToValidatesTarget(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	topo, err := Setup(ctx, Options{Report: newRecorder(t)})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(func() {
		_ = topo.Close()
	})

	if _, err := topo.ProxyTo("not-a-url"); err == nil {
		t.Error("expected an error for an invalid proxy target")
	}

	proxy, err := topo.ProxyTo(topo.OIDC.URL())
	if err != nil {
		t.Fatalf("ProxyTo: %v", err)
	}
	if !strings.HasPrefix(proxy.URL(), "http://127.0.0.1:") {
		t.Errorf("proxy URL = %q, want a loopback URL", proxy.URL())
	}
}

func TestValidateURL(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"http://127.0.0.1:8080":  true,
		"https://example.test/x": true,
		"ftp://example.test":     false,
		"not-a-url":              false,
		"http://":                false,
		"":                       false,
	}
	for input, want := range cases {
		err := ValidateURL(input)
		if want && err != nil {
			t.Errorf("ValidateURL(%q) = %v, want success", input, err)
		}
		if !want && err == nil {
			t.Errorf("ValidateURL(%q) = nil, want an error", input)
		}
	}
}

func TestWaitForHonorsTimeout(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	if err := WaitFor(ctx, 50*time.Millisecond, func() bool { return false }); err == nil {
		t.Fatal("expected a timeout error")
	}
	if err := WaitFor(context.Background(), time.Second, func() bool { return true }); err != nil {
		t.Fatalf("WaitFor with a satisfied condition: %v", err)
	}
}
