package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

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

func TestRunRejectsBothAuditCheckpointTriggersZero(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	if err := run([]string{"-audit-checkpoint-events", "0", "-audit-checkpoint-interval", "0"}, &out); err == nil {
		t.Fatal("expected an error when both checkpoint triggers are zero")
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

func TestRunVersionHumanFollowsLocale(t *testing.T) {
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

func TestRunVersionHumanExplicitLanguage(t *testing.T) {
	t.Setenv("LANG", "zh_CN.UTF-8")
	t.Setenv("LC_ALL", "")

	var out bytes.Buffer
	if err := run([]string{"-version", "-version-format", "human", "-lang", "en-US"}, &out); err != nil {
		t.Fatalf("run(-lang en-US): %v", err)
	}
	if !strings.Contains(out.String(), "FleetOps build information") {
		t.Errorf("human version output = %q, want the explicit en-US header", out.String())
	}
}

func TestRunVersionHumanRejectsUnsupportedLanguage(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	err := run([]string{"-version", "-version-format", "human", "-lang", "de-DE"}, &out)
	if err == nil {
		t.Fatal("expected an error for an unsupported language")
	}
	if !errors.Is(err, i18n.ErrUnsupportedLocale) {
		t.Errorf("error = %v, want it to wrap i18n.ErrUnsupportedLocale", err)
	}
}

func TestRunVersionJSONIsIdenticalInEveryLanguage(t *testing.T) {
	t.Setenv("LANG", "zh_CN.UTF-8")

	var english, chinese bytes.Buffer
	if err := run([]string{"-version", "-lang", "en-US"}, &english); err != nil {
		t.Fatalf("run(-lang en-US): %v", err)
	}
	if err := run([]string{"-version", "-lang", "zh-CN"}, &chinese); err != nil {
		t.Fatalf("run(-lang zh-CN): %v", err)
	}
	// Byte-identical: the JSON report takes no locale, so a language flag cannot change the
	// machine contract scripts parse.
	if english.String() != chinese.String() {
		t.Errorf("JSON output differs by locale:\n en: %s\n zh: %s", english.String(), chinese.String())
	}
	for _, field := range []string{`"version"`, `"commit"`, `"buildTime"`, `"goVersion"`, `"goos"`, `"goarch"`} {
		if !strings.Contains(chinese.String(), field) {
			t.Errorf("JSON output %q is missing the stable field %s", chinese.String(), field)
		}
	}
}

func TestRunVersionJSONRejectsUnsupportedLanguage(t *testing.T) {
	t.Parallel()

	// The flag is validated before either output path, so a typo cannot be silently ignored just
	// because the machine-readable report does not use the locale.
	var out bytes.Buffer
	err := run([]string{"-version", "-lang", "de-DE"}, &out)
	if !errors.Is(err, i18n.ErrUnsupportedLocale) {
		t.Fatalf("error = %v, want it to wrap i18n.ErrUnsupportedLocale", err)
	}
}

func TestRunRejectsUnknownVersionFormat(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	err := run([]string{"-version", "-version-format", "yaml"}, &out)
	if err == nil {
		t.Fatal("expected an error for an unsupported version format")
	}
	if !strings.Contains(err.Error(), "unsupported version format") {
		t.Errorf("error = %q, want it to mention the unsupported version format", err)
	}
}

func TestRunRejectsNegativeRetentionInterval(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	err := run([]string{"-retention-interval", "-1s"}, &out)
	if err == nil {
		t.Fatal("expected an error for a negative retention interval")
	}
	if !strings.Contains(err.Error(), "retention interval") {
		t.Errorf("error = %q, want it to mention the retention interval", err)
	}
}

func TestRunRejectsNegativeBackupInterval(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	err := run([]string{"-backup-interval", "-1s"}, &out)
	if err == nil {
		t.Fatal("expected an error for a negative backup interval")
	}
	if !strings.Contains(err.Error(), "backup interval") {
		t.Errorf("error = %q, want it to mention the backup interval", err)
	}
}

func TestRunRejectsInvalidBackupRetain(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	err := run([]string{"-backup-retain", "101"}, &out)
	if err == nil {
		t.Fatal("expected an error for an out-of-range backup retain count")
	}
	if !strings.Contains(err.Error(), "backup retain") {
		t.Errorf("error = %q, want it to mention backup retain", err)
	}
}

func TestRunRejectsSubSecondObservationRetention(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	err := run([]string{"-retention-notification-observations", "500ms"}, &out)
	if err == nil {
		t.Fatal("expected an error for a sub-second observation retention")
	}
	if !strings.Contains(err.Error(), "observation retention") {
		t.Errorf("error = %q, want it to mention observation retention", err)
	}
}

func TestRunRejectsResticInitWithoutBackend(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	err := run([]string{"-restic-init"}, &out)
	if err == nil {
		t.Fatal("expected an error when --restic-init has no backend")
	}
	if !strings.Contains(err.Error(), "--restic-backend is required") {
		t.Errorf("error = %q, want it to require a restic backend", err)
	}
}

func TestRunRejectsResticOptionsWithoutBackend(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	err := run([]string{"-restic-local-path", "/var/lib/fleetops/restic"}, &out)
	if err == nil {
		t.Fatal("expected an error when a restic option has no backend")
	}
	if !strings.Contains(err.Error(), "--restic-backend is required") {
		t.Errorf("error = %q, want it to require a restic backend", err)
	}
}

func TestRunRejectsResticInitAndCheckTogether(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	err := run([]string{"-restic-backend", "local", "-restic-init", "-restic-check"}, &out)
	if err == nil {
		t.Fatal("expected an error when both restic one-shot commands are set")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("error = %q, want it to mention mutual exclusion", err)
	}
}

func TestRunAcceptsExportCleanupFlags(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	err := run([]string{
		"--data-dir", t.TempDir(),
		"--export-cleanup-base-delay", "2s",
		"--export-cleanup-max-delay", "3s",
		"--export-cleanup-max-attempts", "4",
		"--mcp-max-body-bytes", "0",
	}, &out)
	if err == nil {
		t.Fatal("expected the later MCP body validation to stop the run")
	}
	if !strings.Contains(err.Error(), "MCP maximum body size") {
		t.Fatalf("error = %q, want the later MCP body validation", err)
	}
}

func TestRunRejectsInvalidExportCleanupFlags(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		args []string
		want string
	}{
		{name: "base delay below one second", args: []string{"--export-cleanup-base-delay", "0"}, want: "export cleanup base delay"},
		{name: "max delay below base", args: []string{"--export-cleanup-base-delay", "2s", "--export-cleanup-max-delay", "1s"}, want: "export cleanup max delay"},
		{name: "max attempts zero", args: []string{"--export-cleanup-max-attempts", "0"}, want: "export cleanup max attempts"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			args := append([]string{"--data-dir", t.TempDir()}, tc.args...)
			err := run(args, &out)
			if err == nil {
				t.Fatal("expected the invalid cleanup flag to be refused")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}
