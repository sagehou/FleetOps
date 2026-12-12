// Command fleetops-controlplane is the FleetOps Control Plane entrypoint.
//
// Issue #2 only establishes the process skeleton: argument parsing, structured
// startup logging and a machine-readable version report. Business modules are
// added by later issues under internal/controlplane and must be wired in here.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/i18n"
	"github.com/sagehou/FleetOps/internal/logging"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

const serviceName = "fleetops-controlplane"

// defaultDataDir is the state directory created by the install layout. It is owned by the
// service account and is the only writable path the Control Plane needs.
const defaultDataDir = "/var/lib/fleetops-controlplane"

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		// Structured failure output goes to stderr so it can be collected by the
		// service manager without being mixed with normal command output.
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).
			Error("controlplane exited with error", slog.String("service", serviceName), slog.Any("error", err))
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet(serviceName, flag.ContinueOnError)
	fs.SetOutput(stdout)
	showVersion := fs.Bool("version", false, "print build information as JSON and exit")
	logFormat := fs.String("log-format", logging.FormatJSON, "structured log format: json or text")
	lang := fs.String("lang", "auto", "language for human-readable output: auto, en-US or zh-CN")
	versionFormat := fs.String("version-format", i18n.FormatJSON, "version report format: json or human")
	dataDir := fs.String("data-dir", defaultDataDir, "directory holding the Control Plane's local SQLite state")
	livenessInterval := fs.Duration("liveness-interval", time.Minute, "cadence of the missing-heartbeat sweep")

	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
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

	// No inbound HTTP listener exists yet, but the telemetry ingestion service and its
	// missing-heartbeat sweep are real: the process opens its local store, migrates it and
	// runs the sweep on a fixed cadence. The sweep owns its goroutine and is stopped before
	// the store closes.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *livenessInterval <= 0 {
		return fmt.Errorf("liveness interval must be positive, got %s", *livenessInterval)
	}
	return runService(ctx, logger, *dataDir, *livenessInterval)
}

// runService opens the Control Plane store, starts the liveness sweep and blocks until the
// context is cancelled.
//
// Shutdown order matters: the sweep stops first so no evaluation can race the store, then
// the database closes. Both are explicit; there is no detached goroutine left behind.
func runService(ctx context.Context, logger *slog.Logger, dataDir string, livenessInterval time.Duration) (err error) {
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:            filepath.Join(dataDir, "controlplane.sqlite"),
		BackupDirectory: filepath.Join(dataDir, "backups"),
	})
	if err != nil {
		return fmt.Errorf("open control plane store: %w", err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close control plane store: %w", closeErr))
		}
	}()
	if _, err := store.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate control plane store: %w", err)
	}

	service, err := telemetry.New(telemetry.Config{Repository: store.Telemetry()})
	if err != nil {
		return fmt.Errorf("build telemetry service: %w", err)
	}
	sweeper, err := telemetry.NewSweeper(telemetry.SweeperConfig{
		Service:  service,
		Interval: livenessInterval,
		Logger:   logger,
	})
	if err != nil {
		return fmt.Errorf("build liveness sweep: %w", err)
	}
	if err := sweeper.Start(ctx); err != nil {
		return fmt.Errorf("start liveness sweep: %w", err)
	}
	defer sweeper.Stop()

	logger.Info("controlplane starting",
		slog.Any("build", buildinfo.Current()),
		slog.String("data_dir", dataDir),
		slog.Duration("liveness_interval", livenessInterval))
	<-ctx.Done()
	logger.Info("controlplane stopped", slog.String("reason", "signal received"))
	return nil
}
