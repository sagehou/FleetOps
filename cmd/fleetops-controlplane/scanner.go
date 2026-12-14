package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/redaction"
)

// scannerConfig is the operator-supplied ClamAV configuration.
type scannerConfig struct {
	SocketPath  string
	Address     string
	AllowRemote bool
	Timeout     time.Duration
	StaleAfter  time.Duration
	// VersionCacheTTL bounds how long a VERSION reply is reused; zero uses the adapter default.
	VersionCacheTTL time.Duration
}

// buildScanner returns the configured scanner, or nil when scanning is disabled.
//
// Two rules matter here. First, "not configured" is a valid state and returns nil rather than an
// error, because the pipeline reports `disabled` explicitly instead of skipping the check silently.
// Second, a partially configured scanner is an operator error: one of the two endpoints is enough,
// but an unreachable address must not be mistaken for "scanning is off" at export time.
func buildScanner(config scannerConfig) (redaction.Scanner, error) {
	socket := config.SocketPath != ""
	address := config.Address != ""
	switch {
	case !socket && !address:
		return nil, nil
	case socket && address:
		return nil, errors.New("--clamav-socket and --clamav-address are mutually exclusive")
	}
	scanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		SocketPath:          config.SocketPath,
		Address:             config.Address,
		AllowRemote:         config.AllowRemote,
		Timeout:             config.Timeout,
		SignatureStaleAfter: config.StaleAfter,
		VersionCacheTTL:     config.VersionCacheTTL,
	})
	if err != nil {
		return nil, fmt.Errorf("clamav: %w", err)
	}
	return scanner, nil
}
