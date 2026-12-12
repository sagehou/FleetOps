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
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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
	// StartControlPlane and StartAgent start only one component. A vertical case
	// needs the Control Plane first, creates a node and enrollment, and starts the
	// Agent afterwards; StartBinaries still starts both for the restart cases.
	StartControlPlane bool
	StartAgent        bool
	// ControlPlaneArgs and AgentArgs are appended to the harness-owned flags. A
	// later occurrence of a flag wins, so a case can override the generated
	// listen address or the Agent server URL without rebuilding the topology.
	ControlPlaneArgs []string
	AgentArgs        []string
	// ControlPlaneEnv and AgentEnv are extra environment entries for the child.
	ControlPlaneEnv []string
	AgentEnv        []string
	// WebDir is the built Web application served by the Control Plane. Empty leaves the
	// API-only root handler in place.
	WebDir string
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
	// ControlPlane and Agent are nil when the corresponding component was not started.
	ControlPlane *process.Supervisor
	Agent        *process.Supervisor
	// controlPlaneURL is the loopback origin reserved for the Control Plane.
	controlPlaneURL string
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
	if opts.StartBinaries || opts.StartControlPlane {
		if err := t.StartControlPlane(ctx); err != nil {
			_ = t.Close()

			return nil, err
		}
	}
	if opts.StartBinaries || opts.StartAgent {
		if err := t.StartAgent(ctx); err != nil {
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

// StartControlPlane starts the real Control Plane binary on a reserved loopback port.
//
// The port is reserved by binding and closing a listener before the child starts. That
// leaves a small race with another process on the runner, but it keeps the child's own
// arguments deterministic and lets a case build the origin before the process has logged
// its address. The topology is disposable and binds only 127.0.0.1.
func (t *Topology) StartControlPlane(ctx context.Context) error {
	if t.ControlPlane != nil {
		return errors.New("topology: Control Plane is already started")
	}
	if t.opts.BinariesDir == "" {
		return errors.New("topology: starting the Control Plane needs BinariesDir")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("topology: start Control Plane: %w", err)
	}
	if err := t.reserveControlPlaneURL(); err != nil {
		return err
	}
	args := []string{
		"-data-dir", t.ControlPlaneDataDir(),
		"-listen", strings.TrimPrefix(t.controlPlaneURL, "http://"),
	}
	if t.opts.WebDir != "" {
		args = append(args, "-web-dir", t.opts.WebDir)
	}
	args = append(args, t.opts.ControlPlaneArgs...)
	controlPlane, err := t.newSupervisor(componentSpec{
		name:    "controlplane",
		binary:  "fleetops-controlplane",
		workDir: filepath.Join(t.root, "controlplane"),
		args:    args,
		env:     t.opts.ControlPlaneEnv,
	})
	if err != nil {
		return err
	}
	if err := controlPlane.Start(ctx); err != nil {
		return err
	}
	return nil
}

// StartAgent starts the real Agent binary against the running Control Plane.
//
// The Agent stores the server URL during enrollment, but passing it explicitly keeps a
// restarted harness deterministic and exercises the same path a systemd override uses.
func (t *Topology) StartAgent(ctx context.Context) error {
	if t.Agent != nil {
		return errors.New("topology: Agent is already started")
	}
	if t.opts.BinariesDir == "" {
		return errors.New("topology: starting the Agent needs BinariesDir")
	}
	if t.controlPlaneURL == "" {
		return errors.New("topology: the Control Plane must be started before the Agent")
	}
	args := []string{
		"-data-dir", t.AgentDataDir(),
		"-server", t.controlPlaneURL,
	}
	if strings.HasPrefix(t.controlPlaneURL, "http://") {
		// The harness uses a loopback origin. The client still refuses a non-loopback
		// plain-HTTP URL; this flag only admits the local test endpoint.
		args = append(args, "-allow-insecure-http")
	}
	args = append(args, t.opts.AgentArgs...)
	agent, err := t.newSupervisor(componentSpec{
		name:    "agent",
		binary:  "fleetops-agent",
		workDir: filepath.Join(t.root, "agent"),
		args:    args,
		env:     t.opts.AgentEnv,
	})
	if err != nil {
		return err
	}
	if err := agent.Start(ctx); err != nil {
		return err
	}
	return nil
}

// reserveControlPlaneURL binds and releases an ephemeral loopback port.
func (t *Topology) reserveControlPlaneURL() error {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("topology: reserve Control Plane port: %w", err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		return fmt.Errorf("topology: release Control Plane port: %w", err)
	}
	t.controlPlaneURL = "http://" + address
	return nil
}

// AppendControlPlaneArgs adds flags before the Control Plane is started.
//
// It exists for values that depend on a mock bound during Setup (the Gotify URL and its
// token file), which cannot be known when the caller builds Options.
func (t *Topology) AppendControlPlaneArgs(args ...string) {
	t.opts.ControlPlaneArgs = append(t.opts.ControlPlaneArgs, args...)
}

// AppendAgentArgs adds flags before the Agent is started.
func (t *Topology) AppendAgentArgs(args ...string) {
	t.opts.AgentArgs = append(t.opts.AgentArgs, args...)
}

// ControlPlaneURL reports the reserved loopback origin, or the empty string before start.
func (t *Topology) ControlPlaneURL() string {
	return t.controlPlaneURL
}

// ControlPlaneDataDir reports the Control Plane state directory inside the topology.
func (t *Topology) ControlPlaneDataDir() string {
	return filepath.Join(t.root, "controlplane", "state")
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
	// env is extra process environment, in KEY=value form.
	env []string
}

func (t *Topology) newSupervisor(spec componentSpec) (*process.Supervisor, error) {
	path := filepath.Join(t.opts.BinariesDir, spec.binary)
	// The supervisor owns the log files, so the readiness probe reads exactly
	// the file the child writes.
	probePath := filepath.Join(t.scratch, spec.name+".stdout.log")

	args := append([]string{"-log-format", "json"}, spec.args...)

	readyMarker := spec.name + " starting"
	if spec.name == "agent" {
		// The runtime logs "agent starting" before it opens local state; "agent runtime
		// started" proves the scheduler and the injected transport were built.
		readyMarker = "agent runtime started"
	}
	supervisor, err := process.New(process.Spec{
		Name:   spec.name,
		Binary: path,
		Args:   args,
		Dir:    spec.workDir,
		Env:    spec.env,
		Ready:  process.WaitForLogLine(probePath, readyMarker),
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

// GotifyTokenFile writes the mock Gotify app token to a 0600 file and returns its path.
//
// The product reads the token from a file so it can be rotated without a restart and never
// appears in argv. Handing the mock token to the real binary through the same file path is
// therefore part of the acceptance rather than a shortcut around it.
func (t *Topology) GotifyTokenFile() (string, error) {
	if t.Gotify == nil {
		return "", errors.New("topology: no Gotify mock is running")
	}
	path := filepath.Join(t.scratch, "gotify-token")
	if err := os.WriteFile(path, []byte(t.Gotify.Token()+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("topology: write Gotify token file: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return "", fmt.Errorf("topology: restrict Gotify token file: %w", err)
	}
	return path, nil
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
