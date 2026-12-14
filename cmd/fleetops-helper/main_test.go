package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/identity"
)

// TestHelperCommandPrintsBuildInformation keeps the cross-build gate working: every FleetOps
// binary answers -version with the same JSON document.
func TestHelperCommandPrintsBuildInformation(t *testing.T) {
	var output bytes.Buffer
	if err := run([]string{"-version"}, &output); err != nil {
		t.Fatalf("run: %v", err)
	}
	var info buildinfo.Info
	if err := json.Unmarshal(output.Bytes(), &info); err != nil {
		t.Fatalf("decode the build document: %v", err)
	}
	if info.GOARCH == "" || info.GOOS == "" {
		t.Fatalf("incomplete build document: %+v", info)
	}
}

// TestHelperCommandRefusesAnUnsafeConfiguration proves a helper cannot be started half
// configured: every refused shape below would either lock out the Agent or leave an
// unauthenticated privileged socket reachable.
func TestHelperCommandRefusesAnUnsafeConfiguration(t *testing.T) {
	directory := t.TempDir()
	key, err := identity.MLDSA65Provider{}.Generate()
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	keyFile := filepath.Join(directory, "agent.pub")
	if err := os.WriteFile(keyFile, []byte(key.PublicKeyBase64()+"\n"), 0o600); err != nil {
		t.Fatalf("write the key: %v", err)
	}
	base := []string{
		"-agent-uid", strconv.Itoa(os.Getuid()),
		"-agent-id", "agent-1",
		"-node-id", "node-1",
		"-agent-key-file", keyFile,
		"-allow-unit", "nginx.*",
		"-audit-log", filepath.Join(directory, "audit.jsonl"),
		"-socket", filepath.Join(directory, "socket", "helper.sock"),
	}
	cases := []struct {
		name string
		args []string
	}{
		{"no caller uid", without(base, "-agent-uid")},
		{"no key file", without(base, "-agent-key-file")},
		{"no allowlist", without(base, "-allow-unit")},
		{"world-accessible socket", append(append([]string{}, base...), "-socket-mode", "0777")},
		{"unparsable uid", append(append([]string{}, without(base, "-agent-uid")...), "-agent-uid", "agent")},
		{"unparsable mode", append(append([]string{}, base...), "-socket-mode", "rwx")},
		{"zero operation timeout", append(append([]string{}, base...), "-operation-timeout", "0s")},
		{"missing key file", append(append([]string{}, without(base, "-agent-key-file")...),
			"-agent-key-file", filepath.Join(directory, "absent.pub"))},
		{"positional argument", append(append([]string{}, base...), "extra")},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if err := run(testCase.args, &bytes.Buffer{}); err == nil {
				t.Fatal("the configuration was accepted")
			}
		})
	}
}

// TestHelperCommandCheckReportsTheServedCatalogue proves -check is the fail-closed preflight
// the systemd unit runs: it reports exactly the operations the helper would serve.
func TestHelperCommandCheckReportsTheServedCatalogue(t *testing.T) {
	directory := t.TempDir()
	key, err := identity.MLDSA65Provider{}.Generate()
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	keyFile := filepath.Join(directory, "agent.pub")
	if err := os.WriteFile(keyFile, []byte("# pinned agent key\n"+key.PublicKeyBase64()+"\n"), 0o600); err != nil {
		t.Fatalf("write the key: %v", err)
	}
	var output bytes.Buffer
	err = run([]string{
		"-check",
		"-agent-uid", strconv.Itoa(os.Getuid()),
		"-agent-id", "agent-1",
		"-node-id", "node-1",
		"-agent-key-file", keyFile,
		"-allow-unit", "nginx.*,certbot.timer",
		"-audit-log", filepath.Join(directory, "logs", "audit.jsonl"),
		"-socket", filepath.Join(directory, "socket", "helper.sock"),
	}, &output)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	var report checkReport
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatalf("decode the report: %v", err)
	}
	if report.AgentID != "agent-1" || report.NodeID != "node-1" {
		t.Fatalf("report = %+v", report)
	}
	if len(report.Capabilities) != 3 {
		t.Fatalf("capabilities = %+v, want the three unit operations", report.Capabilities)
	}
	for _, capability := range report.Capabilities {
		if capability.TargetKind != "systemd_unit" {
			t.Fatalf("capability = %+v", capability)
		}
	}
	if len(report.KeyFingerprints) != 1 || report.KeyFingerprints[0] != key.Fingerprint {
		t.Fatalf("key fingerprints = %v", report.KeyFingerprints)
	}
	if _, err := os.Stat(filepath.Join(directory, "logs", "audit.jsonl")); err != nil {
		t.Fatalf("the check did not open the journal: %v", err)
	}
}

// without returns args with one flag and its value removed.
func without(args []string, flagName string) []string {
	trimmed := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		if args[index] == flagName {
			index++
			continue
		}
		trimmed = append(trimmed, args[index])
	}
	return trimmed
}
