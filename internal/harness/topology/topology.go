// Package topology assembles the disposable integration topology: a Control
// Plane, an Agent, their separate databases, the mock external services and the
// fault-injection seams around them.
//
// It is the reusable foundation Issue #53 promises. Every later functional issue
// calls Setup and registers its own scenarios against the returned environment;
// no feature issue writes process startup, port allocation or cleanup again.
//
// A topology is disposable: all state lives under one temporary directory that
// is removed on Close, nothing binds a fixed port and nothing writes into the
// repository tree.
//
// Scope note: the Control Plane and Agent binaries are still the Issue #2
// skeletons, so they start, log and stop but expose no listener yet. Setup
// therefore starts them as supervised processes and gives them separate data
// directories, while the HTTP seams (mock services and the fault proxy) are
// already live. When #5 and #9 add listeners, they are wired here and the
// existing cases keep working.
package topology

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/fault"
	"github.com/sagehou/FleetOps/internal/harness/mock"
	"github.com/sagehou/FleetOps/internal/harness/process"
	"github.com/sagehou/FleetOps/internal/harness/report"
	"github.com/sagehou/FleetOps/internal/harness/store"
)

// Options configures a topology.
type Options struct {
	// BinariesDir holds the built fleetops-controlplane and fleetops-agent
	// binaries. The workflow builds them with `make go-build`.
	BinariesDir string
	// Report receives redacted logs and artifacts.
	Report *report.Recorder
	// DataDir keeps the topology state at a known location instead of a
	// temporary directory. Tests use it; the workflow leaves it empty so a run
	// always starts clean.
	DataDir string
	// StartBinaries runs the real Control Plane and Agent processes. A case that
	// only needs the HTTP surface can leave it false.
	StartBinaries bool
	// StoreOptions configures both databases.
	StoreOptions store.Options
	// DiskCapacityBytes is the simulated disk size. Zero uses 256 MiB.
	DiskCapacityBytes int64
}

// Topology is one running integration environment.
type Topology struct {
	opts Options
	rep  *report.Recorder
	root string
	// ControlPlane and Agent are nil when StartBinaries is false.
	ControlPlane *process.Supervisor
	Agent        *process.Supervisor
	// Mock external services.
	OIDC         *mock.OIDC
	Gotify       *mock.Gotify
	Healthchecks *mock.Healthchecks
	MCP          *mock.MCP
	// Databases. They are separate files on purpose: the Control Plane and the
	// Agent must never share a live WAL database.
	ControlPlaneDB *store.DB
	AgentDB        *store.DB
	// Disk is the simulated filesystem the harness charges artifact and evidence
	// writes against.
	Disk *fault.Disk
	// proxies keeps every fault proxy alive for the topology lifetime.
	proxies []*fault.Network

	scratch string

	cleanupOnce sync.Once
	closers     []func() error
}

// Setup builds and starts a topology.
func Setup(ctx context.Context, opts Options) (*Topology, error) {
	if opts.Report == nil {
		return nil, errors.New("topology: a report is required")
	}

	root := opts.DataDir
	var err error
	if root == "" {
		root, err = os.MkdirTemp("", "fleetops-topology-")
		if err != nil {
			return nil, fmt.Errorf("topology: create temporary root: %w", err)
		}
	} else if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, fmt.Errorf("topology: create data directory: %w", err)
	}

	t := &Topology{opts: opts, rep: opts.Report, root: root}
	t.scratch = filepath.Join(root, "scratch")
	for _, dir := range []string{
		filepath.Join(root, "controlplane"),
		filepath.Join(root, "agent"),
		filepath.Join(root, "mocks"),
		t.scratch,
		filepath.Join(root, "disk"),
	} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			_ = t.Close()

			return nil, fmt.Errorf("topology: create %s: %w", dir, err)
		}
	}

	if err := t.startMocks(); err != nil {
		_ = t.Close()

		return nil, err
	}
	if err := t.startStores(); err != nil {
		_ = t.Close()

		return nil, err
	}
	if err := t.startDisk(); err != nil {
		_ = t.Close()

		return nil, err
	}
	if opts.StartBinaries {
		if err := t.startBinaries(ctx); err != nil {
			_ = t.Close()

			return nil, err
		}
	}

	t.rep.Log("topology", "ready: root=%s mocks=%d", root, 4)

	return t, nil
}

// Root reports the topology root directory.
func (t *Topology) Root() string {
	return t.root
}

// ScratchDir reports the directory for harness-owned temporary files, which is
// inside the disposable root and outside the repository.
func (t *Topology) ScratchDir() string {
	return t.scratch
}

// Log writes a topology-level line to the redacted harness log.
func (t *Topology) Log(format string, args ...any) {
	t.rep.Log("topology", format, args...)
}

func (t *Topology) startMocks() error {
	oidc, err := mock.StartOIDC(mock.OIDCOptions{}, t.rep)
	if err != nil {
		return fmt.Errorf("topology: start mock OIDC: %w", err)
	}
	t.OIDC = oidc
	t.closers = append(t.closers, oidc.Close)

	gotify, err := mock.StartGotify(mock.GotifyOptions{}, t.rep)
	if err != nil {
		return fmt.Errorf("topology: start mock Gotify: %w", err)
	}
	t.Gotify = gotify
	// The app token is a credential: it is registered before any log line can
	// contain it.
	t.rep.Redactor().Register(gotify.Token())
	t.closers = append(t.closers, gotify.Close)

	healthchecks, err := mock.StartHealthchecks(t.rep)
	if err != nil {
		return fmt.Errorf("topology: start mock Healthchecks: %w", err)
	}
	t.Healthchecks = healthchecks
	t.closers = append(t.closers, healthchecks.Close)

	mcp, err := mock.StartMCP(t.rep)
	if err != nil {
		return fmt.Errorf("topology: start mock MCP: %w", err)
	}
	t.MCP = mcp
	t.closers = append(t.closers, mcp.Close)

	return nil
}

func (t *Topology) startStores() error {
	controlPlaneDB, err := store.Open(filepath.Join(t.root, "controlplane", "controlplane.db"), t.opts.StoreOptions)
	if err != nil {
		return fmt.Errorf("topology: open Control Plane datastore: %w", err)
	}
	t.ControlPlaneDB = controlPlaneDB

	agentDB, err := store.Open(filepath.Join(t.root, "agent", "agent.db"), t.opts.StoreOptions)
	if err != nil {
		_ = controlPlaneDB.Close()

		return fmt.Errorf("topology: open Agent datastore: %w", err)
	}
	t.AgentDB = agentDB

	// The two databases must be separate live files, never one shared database.
	if filepath.Clean(t.ControlPlaneDB.Path()) == filepath.Clean(t.AgentDB.Path()) {
		return errors.New("topology: Control Plane and Agent must not share a datastore")
	}

	t.closers = append(t.closers, t.AgentDB.Close, t.ControlPlaneDB.Close)

	return nil
}

func (t *Topology) startDisk() error {
	capacity := t.opts.DiskCapacityBytes
	if capacity <= 0 {
		capacity = 256 << 20
	}

	disk, err := fault.NewDisk(filepath.Join(t.root, "disk"), capacity)
	if err != nil {
		return fmt.Errorf("topology: create disk injector: %w", err)
	}
	t.Disk = disk

	return nil
}

func (t *Topology) startBinaries(ctx context.Context) error {
	if t.opts.BinariesDir == "" {
		return errors.New("topology: StartBinaries needs BinariesDir")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("topology: start binaries: %w", err)
	}

	controlPlane, err := t.newSupervisor(componentSpec{
		name:    "controlplane",
		binary:  "fleetops-controlplane",
		workDir: filepath.Join(t.root, "controlplane"),
		// The Control Plane needs an explicit local state directory (its default,
		// /var/lib/fleetops, is not writable for an unprivileged runner), so the
		// harness keeps the database, backups and setup token inside the disposable
		// topology root. It also binds an ephemeral port so parallel restart cases
		// cannot collide.
		args: []string{
			"-data-dir", filepath.Join(t.root, "controlplane", "state"),
			"-listen", "127.0.0.1:0",
		},
	})
	if err != nil {
		return err
	}
	if err := controlPlane.Start(ctx); err != nil {
		return err
	}

	agent, err := t.newSupervisor(componentSpec{
		name:    "agent",
		binary:  "fleetops-agent",
		workDir: filepath.Join(t.root, "agent"),
		// The Agent's local state directory is a required flag since #5: without
		// it the process falls back to /var/lib/fleetops-agent, which an
		// unprivileged runner cannot create. Passing an explicit path is also what
		// keeps every component's state inside the disposable root.
		args: []string{"-data-dir", filepath.Join(t.root, "agent", "state")},
	})
	if err != nil {
		return err
	}
	if err := agent.Start(ctx); err != nil {
		return err
	}

	return nil
}

// componentSpec describes one supervised product binary.
type componentSpec struct {
	// name is the component name used for logs, probes and the topology field.
	name string
	// binary is the file name inside BinariesDir.
	binary string
	// workDir is the process working directory, inside the topology root.
	workDir string
	// args are component-specific flags, appended after the shared log flag.
	args []string
}

func (t *Topology) newSupervisor(spec componentSpec) (*process.Supervisor, error) {
	path := filepath.Join(t.opts.BinariesDir, spec.binary)
	// The supervisor owns the log files, so the readiness probe reads exactly
	// the file the child writes.
	probePath := filepath.Join(t.scratch, spec.name+".stdout.log")

	args := append([]string{"-log-format", "json"}, spec.args...)

	supervisor, err := process.New(process.Spec{
		Name:   spec.name,
		Binary: path,
		Args:   args,
		Dir:    spec.workDir,
		Ready:  process.WaitForLogLine(probePath, spec.name+" starting"),
	}, t.rep, t.scratch)
	if err != nil {
		return nil, fmt.Errorf("topology: prepare %s: %w", spec.name, err)
	}

	t.closers = append(t.closers, func() error {
		supervisor.Close()

		return nil
	})

	switch spec.name {
	case "controlplane":
		t.ControlPlane = supervisor
	case "agent":
		t.Agent = supervisor
	default:
		return nil, fmt.Errorf("topology: unknown component %q", spec.name)
	}

	return supervisor, nil
}

// ProxyTo starts a fault-injecting proxy in front of endpoint. Cases point their
// own client at the returned URL to interrupt the network without stopping the
// service behind it.
func (t *Topology) ProxyTo(endpoint string) (*fault.Network, error) {
	if err := ValidateURL(endpoint); err != nil {
		return nil, fmt.Errorf("topology: proxy target: %w", err)
	}

	proxy, err := fault.NewNetwork(endpoint)
	if err != nil {
		return nil, err
	}

	t.proxies = append(t.proxies, proxy)
	t.closers = append(t.closers, proxy.Close)

	return proxy, nil
}

// AgentDataDir reports the Agent's local state directory inside the topology.
//
// It exists so a case can ask the product binary to reopen the same directory, for
// example `fleetops-agent -check`, instead of assuming the state survived.
func (t *Topology) AgentDataDir() string {
	if t.opts.BinariesDir == "" {
		return ""
	}

	return filepath.Join(t.root, "agent", "state")
}

// MCPEndpoint reports the mock MCP endpoint URL.
func (t *Topology) MCPEndpoint() string {
	return t.MCP.URL()
}

// MockEndpoints reports every external endpoint the topology exposes, for a case
// that asserts component configuration.
func (t *Topology) MockEndpoints() map[string]string {
	return map[string]string{
		"oidcIssuer":   t.OIDC.Issuer(),
		"gotify":       t.Gotify.URL(),
		"healthchecks": t.Healthchecks.URL(),
		"mcp":          t.MCP.URL(),
	}
}

// Close tears the topology down: processes first, then proxies and mocks, then
// databases, then the temporary tree.
//
// It is idempotent. Cleanup errors are logged to the harness report instead of
// being returned, because a cleanup problem must be visible without masking the
// case result that already ran.
func (t *Topology) Close() error {
	var firstErr error
	t.cleanupOnce.Do(func() {
		// Reverse order, so a process stops before the proxy and mock it uses.
		for i := len(t.closers) - 1; i >= 0; i-- {
			if err := t.closers[i](); err != nil {
				t.rep.Log("topology", "cleanup error: %v", err)
				if firstErr == nil {
					firstErr = err
				}
			}
		}
		t.closers = nil
		t.proxies = nil

		// A caller-supplied DataDir is kept for diagnosis; a temporary root is
		// always removed so a run leaves no state behind.
		if t.root != "" && t.opts.DataDir == "" {
			if err := os.RemoveAll(t.root); err != nil {
				t.rep.Log("topology", "remove temporary root: %v", err)
				if firstErr == nil {
					firstErr = err
				}
			}
		}
		t.rep.Log("topology", "closed")
	})

	return firstErr
}

// ValidateURL checks that raw is an absolute http(s) URL.
func ValidateURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("invalid URL %q: want an http(s) scheme", raw)
	}
	if parsed.Host == "" {
		return fmt.Errorf("invalid URL %q: missing host", raw)
	}

	return nil
}

// WaitFor is a bounded poll used by cases that wait for an asynchronous effect,
// for example a notification arriving at the mock.
func WaitFor(ctx context.Context, timeout time.Duration, condition func() bool) error {
	deadline := time.Now().Add(timeout)
	for {
		if condition() {
			return nil
		}
		if !time.Now().Before(deadline) {
			return errors.New("topology: condition not met within the timeout")
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}
