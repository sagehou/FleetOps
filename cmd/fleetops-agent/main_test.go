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
