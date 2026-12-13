// Command fleetops-agent is the FleetOps Linux Agent entrypoint.
//
// The process is a thin shell around internal/agent: it parses flags, configures
// structured logging, builds the runtime and performs an ordered shutdown. Scheduler
// loops, local SQLite state and capability adapters live in their own packages, so
// this file stays small enough to read in one sitting.
//
// The Agent is unprivileged by design. It opens one local database, initiates only
// outbound connections, and has no inbound listener: there is no flag, environment
// variable or configuration field that runs a command.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/collector"
	"github.com/sagehou/FleetOps/internal/agent/docker"
	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/i18n"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/logging"
)

const serviceName = "fleetops-agent"

// defaultDataDir is the state directory created by the systemd unit and the install
// layout. It is owned by the service account and is the only writable path the
// Agent needs.
const defaultDataDir = "/var/lib/fleetops-agent"

// checkTimeout bounds the -check diagnostic, so a wedged disk reports an error
// instead of hanging a systemd ExecStartPost.
const checkTimeout = 15 * time.Second

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).
			Error("agent exited with error", slog.String("service", serviceName), slog.Any("error", err))
		os.Exit(1)
	}
}

// run is the testable entrypoint.
//
// It keeps the two-argument shape established by Issue #2 (args plus one writer), so
// the existing contract tests keep working unchanged. The writer receives both the
// machine-readable report and the structured log stream, which is what a systemd unit
// captures anyway.
func run(args []string, stdout io.Writer) error {
	if len(args) > 0 && args[0] == "enroll" {
		return runEnroll(args[1:], stdout)
	}
	fs := flag.NewFlagSet(serviceName, flag.ContinueOnError)
	fs.SetOutput(stdout)
	showVersion := fs.Bool("version", false, "print build information as JSON and exit")
	logFormat := fs.String("log-format", logging.FormatJSON, "structured log format: json or text")
	lang := fs.String("lang", "auto", "language for human-readable output: auto, en-US or zh-CN")
	versionFormat := fs.String("version-format", i18n.FormatJSON, "version report format: json or human")
	dataDir := fs.String("data-dir", defaultDataDir, "directory holding the Agent's local SQLite state")
	server := fs.String("server", "", "Control Plane origin for telemetry and configuration delivery (default: the URL stored by enroll)")
	allowInsecureHTTP := fs.Bool("allow-insecure-http", false, "allow a loopback plain-HTTP Control Plane URL (integration harness only)")
	tlsMode := fs.String("tls-mode", string(identity.DefaultTLSMode), "TLS policy: strict (require X25519MLKEM768) or fallback (hybrid preferred)")
	check := fs.Bool("check", false, "open local state, print a health report as JSON and exit")

	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	if _, err := identity.ParseTLSMode(*tlsMode); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if err := i18n.ValidateVersionFormat(*versionFormat); err != nil {
		return err
	}
	// Resolve once, before either output path: a mistyped `--lang` must fail even when the caller
	// asked for the machine-readable report, so the typo is never silently ignored.
	locale, err := i18n.ResolveLocale(*lang, os.Getenv, nil)
	if err != nil {
		return err
	}

	if *showVersion {
		if *versionFormat == i18n.FormatHuman {
			return i18n.WriteHumanVersion(stdout, locale)
		}
		// Machine-readable output stays byte-stable in every language: no locale reaches it, so
		// deploy scripts and release tooling can keep parsing the same field names.
		if err := i18n.WriteJSON(stdout, buildinfo.Current()); err != nil {
			return fmt.Errorf("write build information: %w", err)
		}
		return nil
	}

	handler, err := logging.NewHandler(*logFormat, stdout)
	if err != nil {
		return err
	}
	logger := slog.New(handler).With(slog.String("service", serviceName))

	if *check {
		return runCheck(*dataDir, logger, stdout)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	host, err := systemHost(hostOptions{})
	if err != nil {
		return err
	}
	runtime, err := agent.New(ctx, agent.Options{
		DataDir:           *dataDir,
		Logger:            logger,
		Host:              host,
		ServerURL:         *server,
		AllowInsecureHTTP: *allowInsecureHTTP,
		TLSMode:           *tlsMode,
	})
	if err != nil {
		return err
	}

	logger.Info("agent starting", slog.Any("build", buildinfo.Current()))

	err = runtime.Run(ctx)
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	logger.Info("agent stopped", slog.String("reason", "signal received"))
	return nil
}

// systemHost builds the read-only host adapters the runtime uses.
//
// The procfs collector is both the metrics source and the platform-identity source. It opens
// no socket and writes nothing; collection itself starts only once an authenticated telemetry
// transport is injected (#9/#30), but the capabilities are present from process start so a
// missing adapter is visible in health and the first collection cycle has a real source.
//
// Docker discovery (#17) is attached on every host, including one without Docker. That is
// deliberate: "Docker is not installed" is a fact the Agent must *report*, not a reason to
// omit the adapter. Omitting it would leave the Control Plane unable to tell a host without
// Docker from a host whose containers were never read. Constructing the adapter reads
// nothing; the socket is probed on the first collection and the client can only issue GET
// requests, so a host without an Engine simply reports `not_installed`.
func systemHost(options hostOptions) (adapters.Host, error) {
	source, err := collector.NewProcCollector(collector.Config{})
	if err != nil {
		return adapters.Host{}, fmt.Errorf("build procfs collector: %w", err)
	}

	socketPath := options.DockerSocketPath
	if socketPath == "" {
		socketPath = docker.DefaultSocketPath
	}
	runtime, err := docker.NewRuntime(docker.Config{SocketPath: socketPath})
	if err != nil {
		return adapters.Host{}, fmt.Errorf("build docker adapter: %w", err)
	}
	// A host without an Engine is not a build failure and not an absent capability: the
	// adapter reports `not_installed` from Capability, which is what reaches the Control Plane.
	return adapters.Host{OS: source, Metrics: source, Docker: runtime}, nil
}

// hostOptions carries the deployment choices the host adapters need.
//
// They are explicit arguments rather than package variables so a test can point the adapter
// at a fixture socket without changing process-wide state.
type hostOptions struct {
	// DockerSocketPath overrides the Engine socket path. Empty uses the standard one.
	DockerSocketPath string
}

// runCheck opens local state, prints a health report and exits.
//
// It is the diagnostic a systemd unit or an operator runs to answer "is this Agent
// healthy" without starting the loops. It exits non-zero when the report is not ok,
// so a unit file can depend on the exit status alone.
func runCheck(dataDir string, logger *slog.Logger, stdout io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()

	runtime, err := agent.New(ctx, agent.Options{DataDir: dataDir, Logger: logger})
	if err != nil {
		return err
	}

	report := runtime.Health()
	// Shutdown closes the database opened for the check. The report is already a
	// value, so it survives the close.
	shutdownErr := runtime.Shutdown(ctx)

	if err := json.NewEncoder(stdout).Encode(report); err != nil {
		return fmt.Errorf("write health report: %w", err)
	}
	if shutdownErr != nil {
		return fmt.Errorf("close local state after check: %w", shutdownErr)
	}
	if report.State != "ok" {
		return fmt.Errorf("agent health is %s", report.State)
	}
	return nil
}
