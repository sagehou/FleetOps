package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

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
	wantOperations := []string{
		"systemd.unit.start", "systemd.unit.stop", "systemd.unit.restart",
		"systemd.unit.enable", "systemd.unit.disable", "systemd.unit.mask",
		"systemd.unit.unmask", "systemd.daemon.reload", "systemd.unit.dropin.apply",
	}
	if len(report.Capabilities) != len(wantOperations) {
		t.Fatalf("capabilities = %+v, want the %d declared unit operations", report.Capabilities, len(wantOperations))
	}
	for index, capability := range report.Capabilities {
		if capability.TargetKind != "systemd_unit" || capability.Operation != wantOperations[index] {
			t.Fatalf("capability[%d] = %+v, want %s", index, capability, wantOperations[index])
		}
	}
	if len(report.KeyFingerprints) != 1 || report.KeyFingerprints[0] != key.Fingerprint {
		t.Fatalf("key fingerprints = %v", report.KeyFingerprints)
	}
	if _, err := os.Stat(filepath.Join(directory, "logs", "audit.jsonl")); err != nil {
		t.Fatalf("the check did not open the journal: %v", err)
	}
}

// TestHelperCommandReloadsThePinnedKeyFile proves a key change is effective without a restart.
//
// The key file is root-owned; editing it is how an operator revokes or rotates the Agent key. The
// source re-reads it when the file changes, so the helper never keeps trusting a key that was
// removed and never refuses a key that was added.
func TestHelperCommandReloadsThePinnedKeyFile(t *testing.T) {
	directory := t.TempDir()
	first, err := identity.MLDSA65Provider{}.Generate()
	if err != nil {
		t.Fatalf("first key: %v", err)
	}
	second, err := identity.MLDSA65Provider{}.Generate()
	if err != nil {
		t.Fatalf("second key: %v", err)
	}
	path := filepath.Join(directory, "agent.pub")
	writeKeyFile(t, path, first.PublicKeyBase64())
	source, err := newKeyFileSource(path)
	if err != nil {
		t.Fatalf("build the source: %v", err)
	}
	keys, err := source.Keys()
	if err != nil {
		t.Fatalf("read the source: %v", err)
	}
	if len(keys) != 1 || keys[0].Fingerprint != first.Fingerprint {
		t.Fatalf("keys = %+v, want the first key", keys)
	}

	// Rotation: the file now holds the second key only. The same source must see it.
	time.Sleep(5 * time.Millisecond)
	writeKeyFile(t, path, second.PublicKeyBase64())
	keys, err = source.Keys()
	if err != nil {
		t.Fatalf("re-read the source: %v", err)
	}
	if len(keys) != 1 || keys[0].Fingerprint != second.Fingerprint {
		t.Fatalf("keys = %+v, want the second key", keys)
	}

	// Revocation: an empty key file is not "trust nobody by omission", it is an unusable store.
	time.Sleep(5 * time.Millisecond)
	if err := os.WriteFile(path, []byte("# no keys\n"), 0o600); err != nil {
		t.Fatalf("empty the key file: %v", err)
	}
	if _, err := source.Keys(); err == nil {
		t.Fatal("an empty key file was accepted")
	}
}

// writeKeyFile writes one pinned key document.
func writeKeyFile(t *testing.T, path, key string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("# pinned agent key\n"+key+"\n"), 0o600); err != nil {
		t.Fatalf("write the key file: %v", err)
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
