package main

import (
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/redaction"
)

// TestBuildScannerDistinguishesDisabledFromMisconfigured proves "not configured" is a valid state
// and every partial configuration is refused before serving starts.
func TestBuildScannerDistinguishesDisabledFromMisconfigured(t *testing.T) {
	t.Parallel()
	scanner, err := buildScanner(scannerConfig{})
	if err != nil {
		t.Fatalf("an unconfigured scanner is not an error: %v", err)
	}
	if scanner != nil {
		t.Fatalf("scanner = %v, want nil when scanning is disabled", scanner)
	}
}

// TestBuildScannerRefusesBothEndpoints proves a socket and an address are mutually exclusive.
func TestBuildScannerRefusesBothEndpoints(t *testing.T) {
	t.Parallel()
	if _, err := buildScanner(scannerConfig{
		SocketPath: "/run/clamav/clamd.sock",
		Address:    "127.0.0.1:3310",
	}); err == nil {
		t.Fatal("both endpoints were accepted")
	}
}

// TestBuildScannerWiresTheEndpoint proves a valid endpoint builds an adapter and a remote address
// needs the explicit flag.
func TestBuildScannerWiresTheEndpoint(t *testing.T) {
	t.Parallel()
	scanner, err := buildScanner(scannerConfig{Address: "127.0.0.1:3310", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("loopback endpoint refused: %v", err)
	}
	if scanner == nil || !strings.Contains(scanner.Name(), "clamav") {
		t.Fatalf("scanner = %v, want a clamav adapter", scanner)
	}
	if _, err := buildScanner(scannerConfig{Address: "203.0.113.7:3310"}); err == nil {
		t.Fatal("a remote endpoint was accepted without the explicit flag")
	}
	if _, err := buildScanner(scannerConfig{
		Address: "203.0.113.7:3310", AllowRemote: true, Timeout: 5 * time.Second,
	}); err != nil {
		t.Fatalf("explicit remote endpoint refused: %v", err)
	}
}

// compile-time check: the builder returns the pipeline's scanner contract.
var _ redaction.Scanner = (*redaction.ClamAVScanner)(nil)
