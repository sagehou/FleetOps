// Command fleetops-controlplane is the FleetOps Control Plane entrypoint.
//
// Issue #2 only establishes the process skeleton: argument parsing, structured
// startup logging and a machine-readable version report. Business modules are
// added by later issues under internal/controlplane and must be wired in here.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/i18n"
	"github.com/sagehou/FleetOps/internal/logging"
)

const serviceName = "fleetops-controlplane"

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

	// No long-running subsystems exist yet. Wait for a termination signal so the
	// process lifecycle, signal handling and structured logs are already proven
	// before later issues add modules.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Info("controlplane starting", slog.Any("build", buildinfo.Current()))
	<-ctx.Done()
	logger.Info("controlplane stopped", slog.String("reason", "signal received"))

	return nil
}
