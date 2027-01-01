// Command fleetops-agent is the FleetOps Linux Agent entrypoint.
//
// The process is a thin shell around internal/agent: it parses flags, configures
// structured logging, builds the runtime and performs an ordered shutdown. Scheduler
// loops, local SQLite state and capability adapters live in their own packages, so
// this file stays small enough to read in one sitting.
//
// The Agent is unprivileged by design. It opens one local database, initiates only
// outbound connections, and has no inbound listener. The only process execution in the
// binary is the systemd adapter's fixed-argv query, wired here at the entrypoint behind a
// typed runner: there is no flag, environment variable or configuration field that runs a
// caller-supplied command.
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
	"strings"
	"syscall"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/collector"
	"github.com/sagehou/FleetOps/internal/agent/docker"
	"github.com/sagehou/FleetOps/internal/agent/files"
	agentlogs "github.com/sagehou/FleetOps/internal/agent/logs"
	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/drift"
	"github.com/sagehou/FleetOps/internal/host/execrun"
	"github.com/sagehou/FleetOps/internal/host/journal"
	packageadapter "github.com/sagehou/FleetOps/internal/host/packages"
	"github.com/sagehou/FleetOps/internal/host/systemd"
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
	systemdUnits := fs.String("systemd-units", "",
		"comma-separated unit-name patterns the Agent may collect, for example "+
			"`nginx.*,certbot.timer`; empty disables systemd inventory because an unbounded scan "+
			"is deliberately not expressible")
	systemdLimit := fs.Int("systemd-limit", 64, "maximum systemd units one collection may return")
	dockerOperations := fs.Bool("docker-operations", false,
		"enable the fixed Docker container start/stop/restart adapter (Issue #21)")
	systemdOperations := fs.Bool("systemd-operations", false,
		"enable the fixed systemd unit start/stop/restart adapter for the registered unit scope")
	deniedUnits := fs.String("operation-denied-units", "",
		"additional protected systemd unit names; the built-in safety denylist cannot be removed")
	deniedContainers := fs.String("operation-denied-containers", "",
		"additional protected Docker container names; the built-in safety denylist cannot be removed")
	operationStepTimeout := fs.Duration("operation-step-timeout", 2*time.Minute,
		"maximum duration of one lifecycle host call")
	helperSocket := fs.String("privileged-helper", "",
		"socket of the restricted privileged helper; empty keeps lifecycle operations in this process")
	helperMode := fs.String("privileged-helper-mode", agent.PrivilegedHelperModeRequired,
		"restricted helper policy: required refuses without it, preferred keeps the agent's own adapters")
	helperTimeout := fs.Duration("privileged-helper-timeout", 2*time.Minute,
		"maximum duration of one restricted-helper round trip")
	taskPolling := fs.Bool("task-polling", false,
		"claim approved tasks through the stored signed Agent identity; keep off until the per-write confirmation of issue #291 is deployed")
	driftFiles := fs.String("drift-files", "",
		"comma-separated absolute paths whose configuration the Agent may fingerprint; empty "+
			"disables file collection")
	driftContent := fs.String("drift-file-content", "",
		"comma-separated subset of -drift-files allowed to produce a bounded redacted text diff")
	driftWindow := fs.Duration("drift-window", agent.DefaultDriftWindow,
		"how long an unplanned configuration change must persist before it is announced")
	driftThreshold := fs.Int("drift-threshold", agent.DefaultDriftThreshold,
		"minimum observations of an unplanned configuration change before it is announced")
	driftMaxLines := fs.Int("drift-max-diff-lines", drift.MaxDiffLines,
		"maximum content lines in one configuration diff")
	driftMaxBytes := fs.Int("drift-max-diff-bytes", drift.MaxDiffBytes,
		"maximum encoded content bytes in one configuration diff")
	packageLimit := fs.Int("package-limit", 500, "maximum package updates one detection cycle may return")
	packageUpgrades := fs.Bool("package-upgrades", false,
		"enable the fixed apt-get/dnf upgrade executor for approved package plans; detection stays read-only")
	packageUpgradeBatch := fs.Int("package-upgrade-batch", 10,
		"maximum packages one upgrade command may carry (1-50)")
	packageUpgradeTimeout := fs.Duration("package-upgrade-timeout", 10*time.Minute,
		"maximum duration of one package upgrade command")
	packageUpgradeHealthTimeout := fs.Duration("package-upgrade-health-timeout", 30*time.Second,
		"maximum duration of one post-upgrade health probe")
	packageUpgradeMinFreeMB := fs.Int64("package-upgrade-min-free-mb", 512,
		"minimum free space in MiB required before a package upgrade starts")
	logRoot := fs.String("log-root", "/var/log",
		"root directory for registered log files; registrations are relative to it and "+
			"absolute paths, traversal and symlinks are refused")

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
	driftRegistrations, err := files.ParseRegistrations(splitCommaList(*driftFiles),
		splitCommaList(*driftContent))
	if err != nil {
		return fmt.Errorf("parse drift file registration: %w", err)
	}
	if *driftWindow <= 0 {
		return fmt.Errorf("drift window must be positive, got %s", *driftWindow)
	}
	if *driftThreshold < 1 {
		return fmt.Errorf("drift threshold must be at least 1, got %d", *driftThreshold)
	}
	if *driftMaxLines < 1 {
		return fmt.Errorf("drift max diff lines must be at least 1, got %d", *driftMaxLines)
	}
	if *driftMaxBytes < 1 {
		return fmt.Errorf("drift max diff bytes must be at least 1, got %d", *driftMaxBytes)
	}
	if *packageUpgrades {
		if *packageUpgradeBatch < 1 || *packageUpgradeBatch > 50 {
			return fmt.Errorf("package upgrade batch must be between 1 and 50, got %d", *packageUpgradeBatch)
		}
		if *packageUpgradeTimeout < time.Second || *packageUpgradeTimeout > 30*time.Minute {
			return fmt.Errorf("package upgrade timeout must be between 1s and 30m, got %s", *packageUpgradeTimeout)
		}
		if *packageUpgradeHealthTimeout < time.Second || *packageUpgradeHealthTimeout > 5*time.Minute {
			return fmt.Errorf("package upgrade health timeout must be between 1s and 5m, got %s", *packageUpgradeHealthTimeout)
		}
		if *packageUpgradeMinFreeMB < 0 || *packageUpgradeMinFreeMB > 10240 {
			return fmt.Errorf("package upgrade minimum free space must be between 0 and 10240 MiB, got %d", *packageUpgradeMinFreeMB)
		}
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
		return runCheck(agent.Options{
			DataDir:           *dataDir,
			Logger:            logger,
			ServerURL:         *server,
			AllowInsecureHTTP: *allowInsecureHTTP,
			TLSMode:           *tlsMode,
			TaskPolling:       *taskPolling,
		}, stdout)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	scope := adapters.UnitScope{Patterns: splitPatterns(*systemdUnits), Limit: *systemdLimit}
	hosting := hostOptions{
		DockerOperations:  *dockerOperations,
		SystemdOperations: *systemdOperations,
		PackageUpgrades:   *packageUpgrades,
		LogRoot:           *logRoot,
	}
	helperOptions, err := parsePrivilegedHelper(*helperSocket, *helperMode, *helperTimeout)
	if err != nil {
		return err
	}
	host, err := systemHost(scope, hosting)
	if err != nil {
		return err
	}
	dockerLifecycle, systemdLifecycle, systemdDropin, err := lifecycleAdapters(scope, hosting)
	if err != nil {
		return err
	}
	runtime, err := agent.New(ctx, agent.Options{
		DataDir:                        *dataDir,
		Logger:                         logger,
		Host:                           host,
		SystemdScope:                   scope,
		DriftFiles:                     driftRegistrations,
		DriftWindow:                    *driftWindow,
		DriftThreshold:                 *driftThreshold,
		DriftMaxDiffLines:              *driftMaxLines,
		DriftMaxDiffBytes:              *driftMaxBytes,
		PackageLimit:                   *packageLimit,
		PackageUpgrades:                *packageUpgrades,
		PackageUpgradeBatchSize:        *packageUpgradeBatch,
		PackageUpgradeStepTimeout:      *packageUpgradeTimeout,
		PackageUpgradeHealthTimeout:    *packageUpgradeHealthTimeout,
		PackageUpgradeMinDiskFreeBytes: uint64(*packageUpgradeMinFreeMB) << 20,
		ServerURL:                      *server,
		AllowInsecureHTTP:              *allowInsecureHTTP,
		TLSMode:                        *tlsMode,
		DockerLifecycle:                dockerLifecycle,
		SystemdLifecycle:               systemdLifecycle,
		SystemdDropin:                  systemdDropin,
		PrivilegedHelper:               helperOptions,
		TaskPolling:                    *taskPolling,
		DeniedOperationUnits:           splitPatterns(*deniedUnits),
		DeniedOperationContainers:      splitPatterns(*deniedContainers),
		OperationStepTimeout:           *operationStepTimeout,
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

// parsePrivilegedHelper validates the restricted-helper flags (Issue #52).
//
// It only assembles the options: the rule that required mode forbids the Agent's own lifecycle
// adapters is enforced by the runtime constructor, so an embedding caller through agent.Options
// cannot bypass it. This function exists to reject a typo before the Agent opens any state.
func parsePrivilegedHelper(socket, mode string, timeout time.Duration) (*agent.PrivilegedHelperOptions, error) {
	socket = strings.TrimSpace(socket)
	if socket == "" {
		if mode != agent.PrivilegedHelperModeRequired && mode != agent.PrivilegedHelperModePreferred {
			return nil, fmt.Errorf("unknown -privileged-helper-mode %q", mode)
		}
		return nil, nil
	}
	options := &agent.PrivilegedHelperOptions{SocketPath: socket, Mode: strings.TrimSpace(mode), Timeout: timeout}
	if err := options.Validate(); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		return nil, fmt.Errorf("-privileged-helper-timeout must be positive")
	}
	if options.Mode == "" {
		options.Mode = agent.PrivilegedHelperModeRequired
	}
	return options, nil
}

// splitPatterns parses the comma-separated unit-pattern flag.
//
// Empty entries are dropped so a trailing comma does not look like an empty pattern, which the
// adapter would reject. The result is unordered: the adapter de-duplicates and validates, so this
// function does not need to become a second registration parser.
func splitPatterns(raw string) []string { return splitCommaList(raw) }

// splitCommaList parses a comma-separated flag value.
func splitCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	patterns := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		patterns = append(patterns, trimmed)
	}
	return patterns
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
//
// The systemd adapter (#18) is attached only when a unit scope was registered: an unbounded
// "every unit on this host" read is not expressible, so no scope means no collector.
func systemHost(scope adapters.UnitScope, options hostOptions) (adapters.Host, error) {
	source, err := collector.NewProcCollector(collector.Config{})
	if err != nil {
		return adapters.Host{}, fmt.Errorf("build procfs collector: %w", err)
	}
	host := adapters.Host{OS: source, Metrics: source}

	// Docker discovery is attached even when no Engine exists: the state is reported, not the
	// adapter omitted.
	socketPath := options.DockerSocketPath
	if socketPath == "" {
		socketPath = docker.DefaultSocketPath
	}
	dockerRuntime, err := docker.NewRuntime(docker.Config{SocketPath: socketPath})
	if err != nil {
		return adapters.Host{}, fmt.Errorf("build docker adapter: %w", err)
	}
	host.Docker = dockerRuntime

	// Log sources are attached even when no systemd scope was registered: Docker and a
	// registered file are independent capabilities, and a host without journald simply fails
	// that source at read time instead of removing the whole surface.
	journalRunner, err := execrun.New("journalctl")
	if err != nil {
		return adapters.Host{}, fmt.Errorf("build journal command runner: %w", err)
	}
	journalSource, err := journal.New(journal.Config{Runner: journalRunner})
	if err != nil {
		return adapters.Host{}, fmt.Errorf("build journal adapter: %w", err)
	}
	logRoot := options.LogRoot
	if logRoot == "" {
		logRoot = "/var/log"
	}
	fileSource, err := agentlogs.NewFileSource(logRoot)
	if err != nil {
		return adapters.Host{}, fmt.Errorf("build file log source: %w", err)
	}
	host.LogSource = agentlogs.MultiSource{
		Docker:  dockerRuntime,
		Journal: journalSource,
		Files:   fileSource,
	}

	// Package detection is attached on every Linux host, including one with no supported
	// manager: "apt/dnf is absent" is a state the Agent must report, not a reason to omit the
	// adapter. The runner executes only the adapter's fixed argv with an absolute binary path.
	packagesAdapter, err := packageadapter.New(packageadapter.Config{
		Runner:   execrun.NewPackageRunner(),
		Limit:    options.PackageLimit,
		Upgrades: options.PackageUpgrades,
	})
	if err != nil {
		return adapters.Host{}, fmt.Errorf("build package adapter: %w", err)
	}
	host.Packages = packagesAdapter

	if len(scope.Patterns) == 0 {
		// No registered scope means no systemd collector at all: an unbounded "every unit on this
		// host" read is not expressible, and an adapter with no scope would fail at construction.
		return host, nil
	}
	// The production runner is the only component in the Agent that executes a process. It is
	// wired here, at the process entrypoint, so the read-only core keeps no execution surface.
	runner, err := execrun.New(execrun.DefaultBinary)
	if err != nil {
		return adapters.Host{}, fmt.Errorf("build systemd command runner: %w", err)
	}
	units, err := systemd.New(systemd.Config{
		Runner:   runner,
		Patterns: scope.Patterns,
		Limit:    scope.Limit,
	})
	if err != nil {
		return adapters.Host{}, fmt.Errorf("build systemd adapter: %w", err)
	}
	host.Systemd = units
	return host, nil
}

// hostOptions carries the deployment choices the host adapters need.
//
// They are explicit arguments rather than package variables so a test can point the adapter
// at a fixture socket without changing process-wide state.
type hostOptions struct {
	// DockerSocketPath overrides the Engine socket path. Empty uses the standard one.
	DockerSocketPath string
	// DockerOperations enables the fixed container lifecycle adapter.
	DockerOperations bool
	// SystemdOperations enables the fixed unit lifecycle adapter.
	SystemdOperations bool
	// LogRoot is the root a registered file path is resolved against. Empty uses /var/log.
	LogRoot string
	// PackageLimit caps one package-update detection cycle.
	PackageLimit int
	// PackageUpgrades enables the fixed upgrade adapter on the shared package adapter.
	PackageUpgrades bool
}

// lifecycleAdapters builds the mutating adapters only when the operator enabled them.
//
// The read-only adapters are always present so an unavailable Engine or an unregistered
// systemd scope is reported as a capability state. A mutating adapter is different: it is
// wired only on an explicit flag, and its absence means the Agent does not advertise or claim
// a lifecycle task at all.
func lifecycleAdapters(scope adapters.UnitScope, options hostOptions) (adapters.ContainerLifecycle, adapters.UnitLifecycle, adapters.UnitDropin, error) {
	socketPath := options.DockerSocketPath
	if socketPath == "" {
		socketPath = docker.DefaultSocketPath
	}
	var container adapters.ContainerLifecycle
	if options.DockerOperations {
		lifecycle, err := docker.NewLifecycle(docker.Config{SocketPath: socketPath})
		if err != nil {
			return nil, nil, nil, fmt.Errorf("build docker lifecycle adapter: %w", err)
		}
		container = lifecycle
	}
	var unit adapters.UnitLifecycle
	var dropin adapters.UnitDropin
	if options.SystemdOperations {
		if len(scope.Patterns) == 0 {
			return nil, nil, nil, errors.New("systemd operations require a non-empty -systemd-units registration")
		}
		runner, err := execrun.New(execrun.DefaultBinary)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("build systemd lifecycle runner: %w", err)
		}
		lifecycle, err := systemd.NewLifecycle(systemd.Config{
			Runner:   runner,
			Patterns: scope.Patterns,
			Limit:    scope.Limit,
		})
		if err != nil {
			return nil, nil, nil, fmt.Errorf("build systemd lifecycle adapter: %w", err)
		}
		analyzeRunner, err := execrun.New(systemd.DefaultAnalyzeBinary)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("build systemd-analyze runner: %w", err)
		}
		store, err := systemd.NewDropinStore(systemd.DropinConfig{
			Reader:   lifecycle.Reader(),
			Verifier: &systemd.AnalyzeVerifier{Runner: analyzeRunner},
		})
		if err != nil {
			return nil, nil, nil, fmt.Errorf("build systemd drop-in store: %w", err)
		}
		unit = lifecycle
		dropin = store
	}
	return container, unit, dropin, nil
}

// runCheck opens local state, prints a health report and exits.
//
// It is the diagnostic a systemd unit or an operator runs to answer "is this Agent
// healthy" without starting the loops. It exits non-zero when the report is not ok,
// so a unit file can depend on the exit status alone.
func runCheck(options agent.Options, stdout io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()

	report, err := agent.CheckLocal(ctx, options)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(stdout).Encode(report); err != nil {
		return fmt.Errorf("write health report: %w", err)
	}
	if report.State != "ok" {
		return fmt.Errorf("agent health is %s", report.State)
	}
	return nil
}
