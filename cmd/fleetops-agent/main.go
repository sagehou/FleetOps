// Command fleetops-agent is the FleetOps Linux Agent entrypoint.
//
// Issue #2 only establishes the process skeleton: argument parsing, structured
// startup logging and a machine-readable version report. Scheduler loops,
// local SQLite state and capability adapters are added by later issues under
// internal/agent and must be wired in here.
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

	"github.com/sagehou/FleetOps/internal/buildinfo"
)

const serviceName = "fleetops-agent"

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).
			Error("agent exited with error", slog.String("service", serviceName), slog.Any("error", err))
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
		// scripts and release tooling can parse it.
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

	// No scheduler loops exist yet. Wait for a termination signal so systemd
	// supervision, signal handling and structured logs are proven before the
	// collection and task-polling loops land.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Info("agent starting", slog.Any("build", buildinfo.Current()))
	<-ctx.Done()
	logger.Info("agent stopped", slog.String("reason", "signal received"))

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
