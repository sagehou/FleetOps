// Command fleetops-controlplane is the FleetOps Control Plane entrypoint.
//
// Issue #2 only establishes the process skeleton: argument parsing, structured
// startup logging and a machine-readable version report. Business modules are
// added by later issues under internal/controlplane and must be wired in here.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/sagehou/FleetOps/internal/buildinfo"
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
	logFormat := fs.String("log-format", "json", "structured log format: json or text")

	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	if *showVersion {
		// Machine-readable output stays byte-stable regardless of log format so
		// deploy scripts and release tooling can parse it.
		if err := json.NewEncoder(stdout).Encode(buildinfo.Current()); err != nil {
			return fmt.Errorf("write build information: %w", err)
		}

		return nil
	}

	handler, err := newLogHandler(*logFormat, stdout)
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

func newLogHandler(format string, w io.Writer) (slog.Handler, error) {
	switch format {
	case "json":
		return slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}), nil
	case "text":
		return slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}), nil
	default:
		return nil, fmt.Errorf("unsupported log format %q: want json or text", format)
	}
}
