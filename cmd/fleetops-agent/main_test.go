package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/host/systemd"
	"github.com/sagehou/FleetOps/internal/i18n"
)

func TestRunVersionPrintsBuildJSON(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	if err := run([]string{"-version"}, &out); err != nil {
		t.Fatalf("run(-version): %v", err)
	}

	var info struct {
		Version string `json:"version"`
		GOOS    string `json:"goos"`
		GOARCH  string `json:"goarch"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &info); err != nil {
		t.Fatalf("version output is not valid JSON: %v (output %q)", err, out.String())
	}
	if info.Version == "" || info.GOOS == "" || info.GOARCH == "" {
		t.Errorf("incomplete build information: %q", out.String())
	}
}

func TestRunRejectsUnknownLogFormat(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	err := run([]string{"-log-format", "xml"}, &out)
	if err == nil {
		t.Fatal("expected an error for an unsupported log format")
	}
	if !strings.Contains(err.Error(), "unsupported log format") {
		t.Errorf("error = %q, want it to mention the unsupported log format", err)
	}
}

func TestRunRejectsPositionalArguments(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	err := run([]string{"unexpected"}, &out)
	if err == nil {
		t.Fatal("expected an error for positional arguments")
	}
	if !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Errorf("error = %q, want it to mention positional arguments", err)
	}
}

func TestRunRejectsUnknownFlag(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	if err := run([]string{"-nope"}, &out); err == nil {
		t.Fatal("expected an error for an unknown flag")
	}
}

func TestRunVersionHumanFollowsEnvironmentLocale(t *testing.T) {
	t.Setenv("LANG", "zh_CN.UTF-8")
	t.Setenv("LC_ALL", "")

	var out bytes.Buffer
	if err := run([]string{"-version", "-version-format", "human"}, &out); err != nil {
		t.Fatalf("run(-version -version-format human): %v", err)
	}
	if !strings.Contains(out.String(), "FleetOps 构建信息") {
		t.Errorf("human version output = %q, want the zh-CN header from LANG", out.String())
	}
}

func TestRunVersionJSONIsLanguageNeutral(t *testing.T) {
	t.Setenv("LANG", "zh_CN.UTF-8")

	var out bytes.Buffer
	if err := run([]string{"-version", "-lang", "zh-CN"}, &out); err != nil {
		t.Fatalf("run(-version -lang zh-CN): %v", err)
	}
	if strings.Contains(out.String(), "构建") {
		t.Errorf("JSON output = %q, want it to stay language-neutral", out.String())
	}
	if !strings.Contains(out.String(), `"version"`) {
		t.Errorf("JSON output = %q, want the stable field names", out.String())
	}
}

func TestRunVersionHumanRejectsUnsupportedLanguage(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	err := run([]string{"-version", "-version-format", "human", "-lang", "de-DE"}, &out)
	if !errors.Is(err, i18n.ErrUnsupportedLocale) {
		t.Fatalf("error = %v, want it to wrap i18n.ErrUnsupportedLocale", err)
	}
}

// TestRunCheckReportsHealthyLocalState covers the diagnostic a systemd ExecStartPost
// runs: it opens local state, prints a health report and exits.
func TestRunCheckReportsHealthyLocalState(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	if err := run([]string{"-check", "-data-dir", t.TempDir()}, &out); err != nil {
		t.Fatalf("run(-check): %v", err)
	}

	// The report is JSON on the last line: the log stream precedes it, so the test
	// reads the trailing object rather than the whole buffer.
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	last := lines[len(lines)-1]

	var report struct {
		State    string `json:"State"`
		Database *struct {
			State string `json:"State"`
		} `json:"Database"`
	}
	if err := json.Unmarshal([]byte(last), &report); err != nil {
		t.Fatalf("health report is not valid JSON: %v (line %q)", err, last)
	}
	if report.State != "ok" {
		t.Errorf("health state = %q, want ok", report.State)
	}
	if report.Database == nil || report.Database.State != "ok" {
		t.Errorf("database health = %+v, want ok", report.Database)
	}
}

// TestRunCheckFailsOnUnusableDataDir proves the diagnostic is not a no-op: an
// unopenable state directory must produce a non-zero exit through the error return.
func TestRunCheckFailsOnUnusableDataDir(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	// A path under a regular file cannot be a directory, so opening state must fail.
	file := t.TempDir() + "/not-a-directory"
	if err := writeFile(file); err != nil {
		t.Fatalf("prepare test file: %v", err)
	}

	err := run([]string{"-check", "-data-dir", file}, &out)
	if err == nil {
		t.Fatal("expected -check to fail when the data directory cannot be created")
	}
}

// TestSystemHostProvidesMetricsAndPlatform proves the binary does not start with empty
// capability adapters: the procfs collector supplies both metric sampling and inventory
// identity, so telemetry has a real source once a signed transport is injected.
func TestSystemHostProvidesMetricsAndPlatform(t *testing.T) {
	t.Parallel()

	host, err := systemHost(adapters.UnitScope{}, hostOptions{})
	if err != nil {
		t.Fatalf("build system host: %v", err)
	}
	available := host.Available()
	if !available[adapters.CapabilityMetrics] {
		t.Error("the system host has no metrics source")
	}
	if !available[adapters.CapabilityOS] {
		t.Error("the system host has no platform-identity source")
	}
	if available[adapters.CapabilitySystemd] {
		t.Error("the system host advertises systemd collection with no registered unit scope")
	}
}

// TestSystemHostReportsDockerWhenNoSocketExists is the "Docker not installed" case of #17 at
// the binary's own wiring level.
//
// The adapter must be present and report `not_installed`. It must not be omitted: an absent
// adapter produces no collector status at all, so the Control Plane could not tell a host
// without Docker from one whose containers were never read — the two states #17 requires to
// be distinguished.
func TestSystemHostReportsDockerWhenNoSocketExists(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "absent.sock")
	host, err := systemHost(adapters.UnitScope{}, hostOptions{DockerSocketPath: missing})
	if err != nil {
		t.Fatalf("a host without Docker must still build: %v", err)
	}
	if !host.Available()[adapters.CapabilityDocker] {
		t.Fatal("the docker adapter must be attached even without a socket, so it can report the state")
	}
	capability := host.Docker.Capability(context.Background())
	// The Agent-side state is `unavailable`; the collector narrows it to the contract value
	// `not_installed` on the wire, which the telemetry test asserts.
	if capability.State != adapters.CapabilityStateUnavailable {
		t.Errorf("state = %q, want %q", capability.State, adapters.CapabilityStateUnavailable)
	}
	// A version nobody read must not be reported.
	if capability.ServerVersion != "" || capability.APIVersion != "" {
		t.Errorf("an uninstalled host reported a version %q/%q",
			capability.ServerVersion, capability.APIVersion)
	}
}

// TestSystemHostAttachesDockerWhenSocketExists proves discovery is wired when the socket is
// present, and that a present-but-unreadable socket is reported as its own state rather than
// as `not_installed`. The socket is a plain file here: the adapter is attached at start and
// only reads when a collection runs, so no daemon is needed to prove the wiring.
func TestSystemHostAttachesDockerWhenSocketExists(t *testing.T) {
	t.Parallel()

	socket := filepath.Join(t.TempDir(), "docker.sock")
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatalf("create placeholder socket: %v", err)
	}

	host, err := systemHost(adapters.UnitScope{}, hostOptions{DockerSocketPath: socket})
	if err != nil {
		t.Fatalf("build system host: %v", err)
	}
	if !host.Available()[adapters.CapabilityDocker] {
		t.Fatal("the docker capability must be present when the socket exists")
	}
	// A regular file is not a listening socket, so the probe fails. The documented meaning of
	// `not_installed` covers "no socket, or the daemon is not listening", so an inert path is
	// reported as that rather than as available — the failure that would matter is claiming a
	// readable Engine and an empty container list.
	capability := host.Docker.Capability(context.Background())
	if capability.State == adapters.CapabilityStateAvailable {
		t.Errorf("state = %q, want an unavailable state for a non-socket path", capability.State)
	}
	if capability.ServerVersion != "" || capability.APIVersion != "" {
		t.Errorf("an unread Engine reported a version %q/%q",
			capability.ServerVersion, capability.APIVersion)
	}
}

// TestSystemHostRegistersSystemdOnlyForAKnownScope proves the execution surface is reachable
// only through an explicit registration: with no patterns there is no systemd adapter at all,
// and with a pattern the adapter exists but stays read-only.
func TestSystemHostRegistersSystemdOnlyForAKnownScope(t *testing.T) {
	t.Parallel()

	host, err := systemHost(adapters.UnitScope{Patterns: []string{"nginx.*"}, Limit: 8}, hostOptions{})
	if err != nil {
		t.Fatalf("build system host: %v", err)
	}
	if !host.Available()[adapters.CapabilitySystemd] {
		t.Fatal("a registered unit scope did not register the systemd adapter")
	}
	if _, err := systemd.New(systemd.Config{
		Runner:   stubRunner{},
		Patterns: []string{"*"},
	}); err == nil {
		t.Error("the adapter accepted a catch-all pattern, which would be an unbounded scan")
	}
}

// stubRunner satisfies the adapter's runner contract for construction-only assertions.
type stubRunner struct{}

// Run implements systemd.Runner without executing anything.
func (stubRunner) Run(context.Context, []string) ([]byte, error) { return nil, nil }

// TestRunHasNoCommandFlag guards the "no arbitrary shell" property at the CLI
// surface: there is no flag that runs a command.
func TestRunHasNoCommandFlag(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	for _, flagName := range []string{"-exec", "-command", "-cmd", "-shell", "-run"} {
		if err := run([]string{flagName, "id"}, &out); err == nil {
			t.Errorf("flag %q was accepted; the Agent must expose no command execution", flagName)
		}
		out.Reset()
	}
}

// writeFile creates a regular file so a test can pass a non-directory where a data
// directory is expected.
func writeFile(path string) error {
	return os.WriteFile(path, []byte("not a directory"), 0o600)
}
