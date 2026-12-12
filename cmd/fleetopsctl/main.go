// Command fleetopsctl is the FleetOps command-line client.
//
// The binary is a thin shell: it resolves the on-disk paths and the process environment and
// hands both to internal/cli/command, so every command stays testable without a real process.
// The CLI is an adapter: it calls the REST API v1 and never bypasses authorization or audit.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/cli/command"
	"github.com/sagehou/FleetOps/internal/cli/config"
	"github.com/sagehou/FleetOps/internal/cli/creds"
)

func main() {
	// The version is the released identifier only; the commit belongs in `--version`, which
	// prints the full build document shared with the other FleetOps binaries.
	command.Version = buildinfo.Current().Version

	env, err := buildEnvironment()
	if err != nil {
		// No command can run without its paths, and a credential must never be printed, so a
		// structured error on stderr plus the configuration exit code is the honest answer.
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).
			Error("fleetopsctl could not resolve its configuration paths", slog.Any("error", err))
		os.Exit(3)
	}

	// Ctrl-C or SIGTERM cancels an in-flight request so the exit path stays immediate.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := command.Run(ctx, env, os.Args[1:])
	// The stop function is called before exiting rather than deferred: `os.Exit` skips
	// deferred calls, so a defer here would never run.
	stop()
	os.Exit(code)
}

// buildEnvironment resolves the process-level paths once.
func buildEnvironment() (command.Environment, error) {
	configPath, err := config.Path()
	if err != nil {
		return command.Environment{}, fmt.Errorf("resolve config path: %w", err)
	}
	credentialsPath, err := config.CredentialsPath()
	if err != nil {
		return command.Environment{}, fmt.Errorf("resolve credential path: %w", err)
	}

	return command.Environment{
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
		Env:             os.Environ(),
		CredentialStore: creds.NewStore(credentialsPath),
		ConfigPath:      configPath,
	}, nil
}
