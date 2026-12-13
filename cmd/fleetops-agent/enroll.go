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
	"strings"
	"syscall"

	"github.com/sagehou/FleetOps/internal/agent/enroll"
	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/identity"
)

// runEnroll is the `fleetops-agent enroll` subcommand.
//
// The token is read from stdin or a 0600 file. It is never accepted as a command-line
// argument, because process arguments are visible to other local users and are commonly
// captured by shell history and process accounting.
func runEnroll(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet(serviceName+" enroll", flag.ContinueOnError)
	fs.SetOutput(stdout)
	server := fs.String("server", "", "Control Plane origin, for example https://fleetops.example.com")
	tokenFile := fs.String("token-file", "", "file containing the one-time bootstrap token (mode 0600)")
	dataDir := fs.String("data-dir", defaultDataDir, "Agent state and key directory")
	caFile := fs.String("ca-file", "", "optional PEM CA certificate for the Control Plane")
	tlsMode := fs.String("tls-mode", string(identity.DefaultTLSMode), "TLS policy: strict (require X25519MLKEM768) or fallback (hybrid preferred)")
	timeout := fs.Duration("timeout", enroll.DefaultTimeout, "preflight and enrollment timeout")
	dryRun := fs.Bool("dry-run", false, "run environment and clock checks only")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse enroll flags: %w", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if strings.TrimSpace(*server) == "" {
		return fmt.Errorf("--server is required")
	}
	if _, err := identity.ParseTLSMode(*tlsMode); err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With(slog.String("service", serviceName))
	options := enroll.Options{
		ServerURL:  *server,
		DataDir:    *dataDir,
		CACertFile: *caFile,
		TLSMode:    *tlsMode,
		Timeout:    *timeout,
		Logger:     logger,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *dryRun {
		report, err := enroll.PreflightOnly(ctx, options)
		if err != nil {
			return err
		}
		return writeEnrollJSON(stdout, report)
	}

	token, err := readBootstrapToken(*tokenFile)
	if err != nil {
		return err
	}
	// Reassigning a string cannot erase immutable bytes, but it shortens the lifetime of
	// this reference. The token was never logged or placed in argv.
	options.Token = token
	defer func() { options.Token = "" }()

	result, err := enroll.Run(ctx, options)
	if err != nil {
		return err
	}
	if result.AlreadyEnrolled {
		logger.Info("Agent is already enrolled; existing identity and key were kept",
			slog.String("agent_id", result.AgentID),
			slog.String("node_id", result.NodeID))
	} else {
		logger.Info("Agent enrolled",
			slog.String("agent_id", result.AgentID),
			slog.String("node_id", result.NodeID),
			slog.String("version", buildinfo.Current().Version))
	}
	return writeEnrollJSON(stdout, result)
}

func readBootstrapToken(path string) (string, error) {
	if path != "" {
		return enroll.ReadTokenFile(path)
	}
	info, err := os.Stdin.Stat()
	if err != nil {
		return "", fmt.Errorf("inspect stdin: %w", err)
	}
	if info.Mode()&os.ModeCharDevice != 0 {
		return "", fmt.Errorf("refusing to prompt for the bootstrap token; pipe it via stdin or pass --token-file with mode 0600")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	if err != nil {
		return "", fmt.Errorf("read bootstrap token from stdin: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("the bootstrap token from stdin is empty")
	}
	return token, nil
}

func writeEnrollJSON(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return fmt.Errorf("write enrollment result: %w", err)
	}
	return nil
}
